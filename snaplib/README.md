# snaplib —— 本地加密快照库

给离线工位保存每次校准生成的目录。纯 Python 标准库实现，无任何第三方依赖、
无需独立服务。所有落盘内容均经过 AEAD 加密与认证。

## 能力一览

| 需求 | 实现方式 |
| --- | --- |
| 创建 / 列出 / 恢复 / 删除快照 | 清单（manifest）即版本真相，原子 rename 提交 |
| 归档内容加密落盘 | 每代内容主密钥 CMK 派生块密钥，AEAD（HMAC-CTR 流密码 + Encrypt-then-MAC） |
| 载荷损坏查出所有受影响版本 | `verify` 逐块认证，按清单反向定位每个受影响的保留版本 |
| 恢复失败不留残缺目录 | 先写同级临时目录，全部块校验通过后整体原子改名 |
| 回收闲置空间 | `gc` 存活集 = 全部清单引用 ∪ 在途 pin，按 `st_blocks` 回收实际占用 |
| 备份 / 恢复 / 回收并行 | 单把 `flock` 串行化元数据；pin 保护在途块不被 GC 误删 |
| 删除后立即拒绝新恢复，已受理恢复完成 | 清单删除即生效；进行中的恢复持 pin 直到结束 |
| 换钥不碰已发布载荷 | 只重包清单 DEK 与 CMK 元数据；`chunks/` 数据块不读不写 |
| 换钥前后版本都能用新密钥恢复 | 旧 CMK 用新 KEK 重包；旧块原样保留并按代次目录索引 |
| 旧密钥打不开当前仓库 | config 只存 KEK 的 HKDF 校验值，换钥后旧 KEK 校验失败 |
| 攻击者持旧副本+旧密钥+新文件 | 换钥后新内容由新 CMK 加密，旧密钥体系无法获得新 CMK |
| 换钥前开始的备份换钥后发布 | DEK 暂存 0600 文件，提交时按“当前”KEK 包装 |
| 进程被强制终止后重开 | journal + sidecar 两阶段换钥；崩溃残留自动清扫，只可见完整版本 |

## 仓库布局

```
<repo>/
├── config.json            # 格式、活动密钥代次 id、KEK 校验值
├── lock                   # 跨进程互斥锁（flock）
├── keys/<key_id>.json     # 各代 CMK，用当前 KEK 以 AEAD 包装
├── manifests/<sid>.json   # 每个快照一个信封：KEK 包装的 DEK + DEK 加密的清单
├── chunks/<key_id>/<xx>/<chunk_id>   # 内容寻址的加密数据块（按密钥代次分目录）
├── pins/*.json            # 在途操作（如恢复）登记的块保护
├── journal/rotation.json  # 换钥日志（正常结束后删除）
└── tmp/                   # 暂存，崩溃后重开自动清空
```

### 密钥体系（三层）

1. **KEK（主密钥）**：用户持有的 32 字节密钥文件，每代一把，永不落盘到仓库，
   仓库里只存它的 HKDF 派生校验值用于识别。
2. **CMK（内容主密钥）**：每个密钥代次一把，用 KEK 包装后存于 `keys/`。
3. **块密钥**：`HKDF(CMK, chunk_id)` 确定性派生。相同明文内容在同一代次内
   产生相同密文 → 跨快照内容去重；不同代次分目录存放，互不影响。

每个快照清单另有独立随机 DEK 保护清单正文（文件路径、权限、块引用）。

### 去重与 4 MiB 增量预算

明文按固定 64 KiB 分块，`chunk_id = SHA256(明文块)`。64 MiB 文件原位覆盖连续
64 KiB 后，仅一个块发生变化，第二版只新增约 68 KiB 密文（块体 + nonce + 认证标签），
实测增量约 68 KiB，远低于 4 MiB 上限。

## 快速开始

### 命令行

```bash
# 初始化仓库（自动生成主密钥文件，默认在仓库同级 <仓库名>.key）
python3 -m snaplib init /data/repo

# 保存一次校准目录
python3 -m snaplib create /data/repo /work/calib-2026-12-01

# 列出所有版本
python3 -m snaplib list /data/repo

# 按版本恢复到目标目录（目标必须不存在或为空）
python3 -m snaplib restore /data/repo <snapshot-id> /work/restored

# 完整性校验：报告每个版本的受损块与所有受影响版本
python3 -m snaplib verify /data/repo

# 删除版本并回收空间
python3 -m snaplib delete /data/repo <snapshot-id>
python3 -m snaplib gc /data/repo

# 换主密钥（旧密钥立即失效；数据载荷不被读取或重写）
python3 -m snaplib rotate-key /data/repo --new-key-file /data/repo.key.new

# 查看数据块实际磁盘占用
python3 -m snaplib du /data/repo
```

> 若未安装为包，请在项目根目录执行 `PYTHONPATH=. python3 -m snaplib ...`，
> 或直接运行 `python3 tests/cli_runner.py ...`（内部已设置路径）。

### Python API

```python
from snaplib import init_repo, open_repo

key_file = init_repo("/data/repo")                 # 一次性
with open_repo("/data/repo", key_file) as repo:
    info = repo.create_snapshot("/work/calib")     # 创建
    for s in repo.list_snapshots():                # 列出
        print(s.snapshot_id, s.payload_bytes)
    repo.restore_snapshot(info.snapshot_id, "/work/out")  # 恢复
    result = repo.verify()                         # 校验
    print(result.affected_versions)                # 受损版本 id 列表
    repo.delete_snapshot(info.snapshot_id)         # 删除
    repo.gc()                                      # 回收
    repo.rotate_key()                              # 换钥
```

## 运行测试

一条命令，无需独立服务，约 10 秒（要求 80 秒内）：

```bash
./run_tests.sh
# 或
python3 -I tests/test_snaplib.py
```

测试自带可重复生成的不可压缩数据（HMAC-SHA256 密钥流），覆盖：
CRUD、64 MiB 去重预算、损坏定位、GC/pin、换钥攻击场景、在途备份、
多线程与真实多进程并行、四个换钥注入点的强制终止恢复、CLI 冒烟。

## 安全说明

- AEAD 为 HMAC-SHA512 CTR 流密码 + HMAC-SHA256 Encrypt-then-MAC，
  AAD 绑定块/清单/CMK 的身份标识，防止密文搬运重放。
- 每次加密使用独立随机 nonce（`os.urandom`），不存在 nonce 复用。
- 主密钥文件权限 0600；请离线备份，丢失即无法恢复任何快照。
- 换钥后请妥善销毁旧密钥文件；旧 KEK 无法通过当前仓库校验。
