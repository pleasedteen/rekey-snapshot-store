# 设计说明：崩溃安全与安全不变量

本文档记录 snaplib 为满足各项约束所采用的关键机制与正确性论证。

## 1. 提交点与崩溃恢复

### 1.1 快照提交

创建快照分两阶段：

1. **暂存**：数据块先写到 `tmp/` 再 `os.replace` 到内容寻址路径；
   快照 DEK 放在权限 0600 的 `tmp/dek-*` 文件中。此阶段任何崩溃都不会
   产生清单文件，因此重开仓库看不到该版本，残留由 `_sweep_tmp` 清除。
2. **提交**：清单信封（含 KEK 包装的 DEK 与 DEK 加密的清单正文）通过
   临时文件 + `os.replace` 原子落盘到 `manifests/<sid>.json`。
   **该 rename 是唯一的版本提交点**。崩溃后只要清单存在就必然完整，
   不存在“半个版本”。

### 1.2 恢复原子性

恢复在目标路径**同级**建立 `.snaplib-restore-<pid>-...` 暂存目录，逐文件
写入并对每个块做 AEAD 认证 + 明文 SHA256 复核：

- 任一块缺失/认证失败/摘要不符 → 抛 `CorruptedPayload`，`except` 中
  `shutil.rmtree` 整个暂存目录，目标路径从头到尾不存在，不留残缺目录。
- 全部成功后才 `os.replace(staging, target)` 整体上线。
- 崩溃遗留的暂存目录按命名中的 pid 判定进程已死，在下次打开或 CLI
  恢复前由 `sweep_stale_restores` 清理。

## 2. 换钥协议（两阶段 + journal）

换钥涉及多个文件的逻辑一致切换，采用“先 sidecar 后改名”的两阶段提交。

### 2.1 正常流程

```
写 journal/rotation.json（含新旧 key_id、新旧 verifier）
生成 keys/<new_kid>.json           （新 KEK 包装新 CMK）
对每个旧 CMK 记录写 .json.new      （新 KEK 重包，CMK 明文不变）
对每个清单写 .json.new             （新 KEK 重包 DEK，sealed_manifest 原样）
新密钥文件原子落盘
逐个 os.replace(.new -> 正式名)    —— 越过此点即不可回滚
更新 config（active_key_id + verifier）
删除 journal
```

数据块 `chunks/` 在整个过程中**不被读取或重写**；被重包的只有体积很小的
CMK 记录与清单信封（元数据）。

### 2.2 崩溃点与恢复语义

| 崩溃位置 | 持旧密钥打开 | 持新密钥打开 |
| --- | --- | --- |
| journal 后 | 回滚：删 sidecar 与新 CMK 记录、删 journal | 前滚（无 sidecar 时只切 config） |
| sidecar 生成后、改名前 | 回滚（原文件未动，仓库完全回到旧态） | 用 sidecar 完成改名后前滚 |
| 新密钥文件落盘后 | 仍可回滚（config 未切换） | 前滚 |
| 改名后、config 切换前 | **拒绝**：清单已是新包装，旧 KEK 解不开，提示用新密钥 | 前滚并切换 config |
| config 切换后 | verifier 不匹配，拒绝 | 清理 journal，完成 |

关键正确性点：

- config 的 verifier 决定“当前生效密钥”。改名完成前旧 KEK 仍能解开全部
  清单，回滚安全；改名后旧 KEK 物理上失效，强制只能前滚，避免出现
  “回滚后清单解不开”的不一致仓库。
- 新密钥文件在改名前落盘，保证任何不可回滚崩溃发生时新密钥一定已可用。

## 3. 安全不变量

### 3.1 三层密钥

- KEK：用户持有，仓库仅存 `HKDF(KEK, verifier-info)`，无法反推 KEK。
- CMK：每代一把，KEK 包装存储；旧 CMK 在换钥时用新 KEK 重包，
  因此一把新 KEK 即可解开所有历史代次的块。
- 块密钥：`HKDF(CMK, "chunk-key"/chunk_id)`，与内容 id 绑定。

### 3.2 “旧副本 + 旧密钥 + 新仓库文件”攻击

换钥后首次发布的**新内容**进入新代次目录，由新 CMK 派生的块密钥加密。
攻击者掌握的旧仓库副本只包含旧 CMK（且是旧 KEK 包装形态）：

- 新 KEK、新 CMK 均不在旧副本中；
- 旧 CMK 与新 CMK 相互独立（各自 `os.urandom`），无法由旧推新；
- 因此新内容块对攻击者等价于无密钥的随机密文，AEAD 认证必然失败。

测试 `test_rotation` 显式枚举旧副本中的每个 CMK 尝试解密新块，断言全部失败。

### 3.3 去重与机密性的协调

块密钥由 `(CMK, chunk_id)` 确定性派生，使相同明文在同代次内密文相同，
从而内容寻址去重；跨代次则密文不同并分目录存放。AAD 绑定
`snaplib/chunk/<chunk_id>`，密文无法被搬到其它 id 下通过认证。

### 3.4 在途备份跨越换钥

备份进程的块用活动代次 CMK 密封后即可被换钥流程统一重包 CMK 元数据；
清单 DEK 独立暂存，提交时 `_commit_manifest` 重新读取 config，
用**当前** KEK 包装（必要时从密钥文件重读新 KEK）。因此换钥前开始、
换钥后提交的备份能成功发布，且备份进程不需要预先知道新密钥。

## 4. 并发与空间回收

- 单把 `flock(LOCK_EX)` 串行化所有元数据变更，跨进程生效；
  打开失败（如 WrongKey）也确保释放锁，避免同进程自死锁。
- 恢复开始时把所需块 id 集合原子写入 `pins/<uuid>.json`，结束才删除。
- GC 的受保护集合 = 所有清单引用 ∪ 所有 pin 内容：
  - 删除清单立即让新恢复请求 `SnapshotNotFound`；
  - 已受理恢复的 pin 保证其块不会被任何并发 GC 删除；
  - pin 在持有者进程死亡后于下次打开时清扫（原子 rename 产生，内容可信）。
- 空间统计与回收均按 `st_blocks * 512` 计实际磁盘占用，回收在“最后一处
  使用结束”（无清单引用且无 pin）后发生。

## 5. AEAD 构造

无第三方库时采用可分析的标准组合：

- 密钥流：`HMAC-SHA512(data_key, nonce || counter)`，CTR 模式；
- 认证：`HMAC-SHA256(mac_key, nonce || ciphertext || aad)`，
  Encrypt-then-MAC，常量时间比较；
- data_key/mac_key 由 HKDF-SHA256 以不同 info 从同一把密钥派生；
- nonce 为每次密封新生成的 16 字节 `os.urandom`，与密钥对一一对应。
