"""本地加密快照库核心实现。

密钥与存储架构
==============

* 主密钥 KEK：用户持有的 32 字节密钥文件，每代一把；config.json 只存其
  HKDF 派生校验值（verifier），不存密钥本身。
* 内容主密钥 CMK：每个密钥代次一把，保存在 keys/<key_id>.json 中，
  以当前 KEK 通过 AEAD 包装。数据块密钥由 CMK 与内容 id 确定性派生：
      chunk_key = HKDF(CMK, chunk_id)
  因此相同明文内容在同一代次内产生完全相同的密文文件，天然支持跨快照
  内容去重；不同代次的块分目录存放（chunks/<key_id>/...）。
* 快照清单：每快照一个随机 DEK，清单正文用 DEK 做 AEAD；DEK 用当前
  KEK 包装。换钥只需重包 DEK 与各代 CMK（均为小型元数据），
  已发布的数据块载荷一律不读不写。

崩溃安全
========

* 清单文件原子 rename 落盘即“提交点”；崩溃重开只看得到完整清单版本。
* 换钥写 journal，清单/密钥元数据先写 .new sidecar 再原子改名：
  旧密钥打开可回滚（删 sidecar/journal），新密钥打开可前滚。
* flock 串行化元数据变更；恢复持 pin 登记在途块，GC 存活集 =
  全部清单引用 ∪ 全部 pin，最后一处使用结束后才回收实际磁盘占用。
* 恢复先写同级临时目录，全部块认证通过后整体改名，失败不留残缺目标。
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import shutil
import stat
import tempfile
import time
import uuid
from pathlib import Path
from typing import Iterator

from . import crypto
from .errors import (
    CorruptedPayload,
    GarbageCollectionBlocked,
    InvalidRepository,
    RotationInProgress,
    SnapshotIncomplete,
    SnapshotNotFound,
    SnaplibError,
    WrongKey,
)

REPO_FORMAT = 1
CHUNK_SIZE = 64 * 1024  # 64 KiB 固定分块
KEY_LEN = crypto.KEY_LEN
STAGING_PREFIX = ".snaplib-restore-"


def _crashpoint(tag: str) -> None:
    """测试钩子：SNAPLIB_CRASH 命中即模拟进程被强制终止（os._exit，不清理）。"""
    wanted = os.environ.get("SNAPLIB_CRASH", "")
    if wanted and tag in wanted.split(","):
        os._exit(137)


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class SnapshotInfo:
    snapshot_id: str
    source: str
    created_at: float
    file_count: int
    chunk_count: int
    payload_bytes: int
    key_id: str


@dataclasses.dataclass
class VerifyResult:
    ok: bool
    snapshots: dict[str, list[str]]          # snapshot_id -> 错误信息列表
    missing_chunks: list[str]
    orphan_chunks: list[str]
    unreadable_manifests: list[tuple[str, str]]

    @property
    def affected_versions(self) -> list[str]:
        return sorted(sid for sid, errs in self.snapshots.items() if errs)


@dataclasses.dataclass
class GCResult:
    removed_chunks: int
    reclaimed_bytes: int
    pinned_chunks: int


# ---------------------------------------------------------------------------
# 初始化 / 打开
# ---------------------------------------------------------------------------


def init_repo(path: str | os.PathLike[str], key_file: str | os.PathLike[str] | None = None) -> str:
    """创建空仓库并生成主密钥，返回密钥文件路径。"""
    repo = Path(path)
    repo.mkdir(parents=True, exist_ok=True)
    if (repo / "config.json").exists():
        raise InvalidRepository(f"仓库已存在：{repo}")
    for name in ("chunks", "manifests", "keys", "tmp", "pins", "journal"):
        (repo / name).mkdir()

    kek = crypto.random_bytes(KEY_LEN)
    key_id = uuid.uuid4().hex
    cmk = crypto.random_bytes(KEY_LEN)
    if key_file is None:
        key_file = repo.parent / f"{repo.name}.key"
    key_path = Path(key_file)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(key_path, kek, mode=0o600)

    config = {
        "format": REPO_FORMAT,
        "active_key_id": key_id,
        "verifier": crypto.derive_verifier(kek).hex(),
        "chunk_size": CHUNK_SIZE,
        "created_at": time.time(),
    }
    _atomic_write_json(repo / "config.json", config)
    _atomic_write_json(
        repo / "keys" / f"{key_id}.json",
        _cmk_record(key_id, kek, cmk),
    )
    return str(key_path)


def open_repo(
    path: str | os.PathLike[str],
    key_file: str | os.PathLike[str] | None = None,
) -> "Repository":
    """打开仓库并校验密钥；自动清理崩溃残留并收尾未完成的换钥。"""
    repo = Path(path)
    if not (repo / "config.json").exists():
        raise InvalidRepository(f"不是有效的快照仓库（缺少 config.json）：{repo}")
    if key_file is None:
        key_file = repo.parent / f"{repo.name}.key"
    key_path = Path(key_file)
    kek = key_path.read_bytes()
    if len(kek) != KEY_LEN:
        raise WrongKey(f"密钥文件内容长度应为 {KEY_LEN} 字节：{key_file}")

    lock_fd = os.open(repo / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except OSError:
        os.close(lock_fd)
        raise

    r = Repository(repo, lock_fd, key_path)
    try:
        r._sweep_tmp()
        r._sweep_pins()
        r._recover_rotation(kek)   # 处理换钥日志；可能在此拒绝旧密钥
        r._sweep_orphan_sidecars()
        r._check_verifier(kek)     # 常规 verifier 校验
    except BaseException:
        # 校验失败（如旧密钥）也必须释放锁，否则同进程再次打开会自死锁
        with contextlib.suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        raise
    r.kek = kek
    r._refresh_config()
    return r


class Repository:
    def __init__(self, root: Path, lock_fd: int, key_path: Path):
        self.root = root
        self._lock_fd = lock_fd
        self._key_path = key_path
        self.config = _read_json(root / "config.json")
        self.kek: bytes | None = None
        self._my_pins: set[str] = set()
        self._cmk_cache: dict[str, bytes] = {}
        self._closed = False

    def __enter__(self) -> "Repository":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for pin_id in list(self._my_pins):
            with contextlib.suppress(FileNotFoundError):
                (self.root / "pins" / pin_id).unlink()
        with contextlib.suppress(OSError):
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
        os.close(self._lock_fd)

    # -- 基础工具 --------------------------------------------------------

    @property
    def active_key_id(self) -> str:
        return self.config["active_key_id"]

    def _refresh_config(self) -> None:
        self.config = _read_json(self.root / "config.json")

    def _tmp_path(self, prefix: str) -> Path:
        fd, name = tempfile.mkstemp(prefix=prefix, dir=self.root / "tmp")
        os.close(fd)
        return Path(name)

    def _chunk_path(self, key_id: str, chunk_id: str) -> Path:
        return self.root / "chunks" / key_id / chunk_id[:2] / chunk_id

    def _find_chunk(self, chunk_id: str) -> Path | None:
        """内容寻址：同一 chunk id 可能存在于任一密钥代次目录。"""
        for shard_parent in (self.root / "chunks").iterdir():
            candidate = shard_parent / chunk_id[:2] / chunk_id
            if candidate.exists():
                return candidate
        return None

    def _manifest_path(self, snapshot_id: str) -> Path:
        return self.root / "manifests" / f"{snapshot_id}.json"

    def _check_verifier(self, kek: bytes) -> None:
        expected = bytes.fromhex(self.config["verifier"])
        if not crypto.hmac.compare_digest(crypto.derive_verifier(kek), expected):
            raise WrongKey(
                "密钥校验失败：该密钥不属于当前仓库（或已是被轮换掉的旧密钥）"
            )

    # -- 代次内容主密钥（CMK） -------------------------------------------

    def _load_cmk(self, key_id: str) -> bytes:
        if key_id in self._cmk_cache:
            return self._cmk_cache[key_id]
        record_path = self.root / "keys" / f"{key_id}.json"
        if not record_path.exists():
            raise InvalidRepository(f"缺少密钥代次 {key_id} 的 CMK 记录")
        record = _read_json(record_path)
        try:
            cmk = crypto.open_sealed(
                self.kek,
                bytes.fromhex(record["wrapped_cmk"]),
                aad=f"snaplib/cmk/{key_id}".encode(),
            )
        except ValueError as exc:
            raise CorruptedPayload(f"CMK 记录无法认证：{key_id}") from exc
        self._cmk_cache[key_id] = cmk
        return cmk

    def _chunk_key(self, key_id: str, chunk_id: str) -> bytes:
        cmk = self._load_cmk(key_id)
        return crypto.hkdf(
            cmk, KEY_LEN, info=f"snaplib/chunk-key/v1/{chunk_id}".encode()
        )

    # -- 崩溃残留清理 ----------------------------------------------------

    def _sweep_tmp(self) -> None:
        """清理上次进程崩溃留下的暂存块 / DEK 暂存文件 / 暂存目录。"""
        for entry in (self.root / "tmp").iterdir():
            try:
                if entry.is_dir():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
            except FileNotFoundError:
                pass

    def _sweep_pins(self) -> None:
        """删除持有者进程已不存在的 pin（pin 文件原子 rename 产生，内容完整）。"""
        for entry in (self.root / "pins").iterdir():
            try:
                data = _read_json(entry)
            except (OSError, json.JSONDecodeError):
                entry.unlink(missing_ok=True)
                continue
            if not _pid_alive(int(data.get("pid", -1))):
                entry.unlink(missing_ok=True)

    @staticmethod
    def sweep_stale_restores(search_roots: list[Path]) -> None:
        """清理崩溃进程遗留在目标目录旁的恢复暂存目录。"""
        for base in search_roots:
            if not base.exists():
                continue
            for entry in base.glob(f"{STAGING_PREFIX}*"):
                marker = entry.name[len(STAGING_PREFIX):].split("-")
                pid = int(marker[0]) if marker and marker[0].isdigit() else -1
                if not _pid_alive(pid):
                    shutil.rmtree(entry, ignore_errors=True)

    def _sweep_orphan_sidecars(self) -> None:
        """无换钥日志时，残留的 .new sidecar 不可能再需要，直接清理。"""
        if (self.root / "journal" / "rotation.json").exists():
            return
        for pattern in ("manifests/*.json.new", "keys/*.json.new"):
            for side in self.root.glob(pattern):
                side.unlink(missing_ok=True)

    # -- 换钥 ------------------------------------------------------------

    def rotate_key(self, new_key_file: str | os.PathLike[str] | None = None) -> str:
        """轮换主密钥。

        生成新一代 KEK/CMK；重包所有旧 CMK 记录与清单 DEK（均为元数据）。
        chunks/ 下的数据载荷不读不写；换钥后新内容用新 CMK 加密。
        """
        assert self.kek is not None
        old_kid = self.active_key_id
        new_kek = crypto.random_bytes(KEY_LEN)
        new_cmk = crypto.random_bytes(KEY_LEN)
        new_kid = uuid.uuid4().hex
        if new_key_file is None:
            new_key_file = self.root.parent / f"{self.root.name}.key"
        key_path = Path(new_key_file)

        journal = {
            "old_key_id": old_kid,
            "new_key_id": new_kid,
            "old_verifier": self.config["verifier"],
            "new_verifier": crypto.derive_verifier(new_kek).hex(),
            "started_at": time.time(),
        }
        _atomic_write_json(self.root / "journal" / "rotation.json", journal)
        _crashpoint("rotate_journal")

        sides: list[tuple[Path, Path]] = []

        # 新一代 CMK 记录（新 KEK 包装新 CMK）
        new_key_record = self.root / "keys" / f"{new_kid}.json"
        _atomic_write_json(new_key_record, _cmk_record(new_kid, new_kek, new_cmk))

        # 旧代次 CMK 用新 KEK 重包（sidecar，保持原文件不动）
        for record in sorted((self.root / "keys").glob("*.json")):
            if record.stem == new_kid:
                continue
            data = _read_json(record)
            cmk = crypto.open_sealed(
                self.kek,
                bytes.fromhex(data["wrapped_cmk"]),
                aad=f"snaplib/cmk/{data['key_id']}".encode(),
            )
            side = record.with_suffix(".json.new")
            _atomic_write_json(
                side, _cmk_record(data["key_id"], new_kek, cmk)
            )
            sides.append((record, side))

        # 清单 DEK 用新 KEK 重包（sidecar；sealed_manifest 原样保留）
        # 每个信封可能来自不同历史代次，必须按其自身 key_id 解包。
        for manifest in self._manifest_files():
            env = _read_json(manifest)
            if env["key_id"] == new_kid:
                continue
            dek = crypto.unwrap_key(
                self.kek, bytes.fromhex(env["wrapped_dek"]), key_id=env["key_id"]
            )
            env["wrapped_dek"] = crypto.wrap_key(new_kek, dek, key_id=new_kid).hex()
            env["key_id"] = new_kid
            side = manifest.with_suffix(".json.new")
            _atomic_write_json(side, env)
            sides.append((manifest, side))
        _crashpoint("rotate_rewrap")

        # 原子改名上线，再切换活动密钥
        # 新密钥文件先落盘：即使随后在改名/切换时崩溃，新密钥也已可用，
        # 而 config 未切换前旧密钥仍能正常回滚。
        _atomic_write_bytes(key_path, new_kek, mode=0o600)
        _crashpoint("rotate_keyfile")
        for target, side in sides:
            os.replace(side, target)
        _crashpoint("rotate_rename")

        self.config["active_key_id"] = new_kid
        self.config["verifier"] = journal["new_verifier"]
        _atomic_write_json(self.root / "config.json", self.config)
        self.kek = new_kek
        self._cmk_cache.clear()
        _crashpoint("rotate_swap")

        (self.root / "journal" / "rotation.json").unlink()
        return str(key_path)

    def _recover_rotation(self, kek: bytes) -> None:
        journal_path = self.root / "journal" / "rotation.json"
        if not journal_path.exists():
            return
        journal = _read_json(journal_path)
        new_verifier = bytes.fromhex(journal["new_verifier"])
        old_verifier = bytes.fromhex(journal["old_verifier"])
        provided = crypto.derive_verifier(kek)
        sidecars = list(self.root.glob("manifests/*.json.new")) + list(
            self.root.glob("keys/*.json.new")
        )

        if crypto.hmac.compare_digest(provided, new_verifier):
            # 持新密钥：前滚——把仍为旧代次的目标用 sidecar 替换
            for side in sidecars:
                target = side.with_suffix("")  # x.json.new -> x.json
                if target.exists():
                    env = _read_json(target)
                    if env.get("key_id") != journal["new_key_id"]:
                        os.replace(side, target)
                        continue
                side.unlink(missing_ok=True)
            # 只有“仍为旧包装且没有任何 sidecar 可补救”的清单才算卡住
            stuck = []
            for m in self._manifest_files():
                if _read_json(m).get("key_id") == journal["new_key_id"]:
                    continue
                if not m.with_suffix(".json.new").exists():
                    stuck.append(m)
            if stuck:
                raise RotationInProgress(
                    "换钥前滚缺少部分清单的新包装，请改用旧密钥打开以回滚本次换钥"
                )
            self.config["active_key_id"] = journal["new_key_id"]
            self.config["verifier"] = journal["new_verifier"]
            _atomic_write_json(self.root / "config.json", self.config)
            journal_path.unlink()
        elif crypto.hmac.compare_digest(provided, old_verifier):
            # 持旧密钥：只有在所有清单仍为旧代次包装时才能完整回滚。
            # 一旦发生过 sidecar 改名，旧 KEK 已解不开清单，回滚不再可能，
            # 必须改用新密钥前滚。
            renamed = [
                m
                for m in self._manifest_files()
                if _read_json(m).get("key_id") == journal["new_key_id"]
            ]
            if renamed:
                raise WrongKey(
                    "换钥已进入不可回滚阶段（清单已切换为新密钥包装），"
                    "请使用换钥后的新密钥打开以完成前滚"
                )
            if self.config["verifier"] != journal["old_verifier"]:
                raise WrongKey("换钥已生效，旧密钥不能再打开当前仓库")
            for side in sidecars:
                side.unlink(missing_ok=True)
            new_record = self.root / "keys" / f"{journal['new_key_id']}.json"
            new_record.unlink(missing_ok=True)
            journal_path.unlink()
        else:
            raise WrongKey("密钥与换钥日志中的任何一代密钥都不匹配")

    # -- 快照创建 --------------------------------------------------------

    def create_snapshot(self, source: str | os.PathLike[str]) -> SnapshotInfo:
        src = Path(source).resolve()
        if not src.is_dir():
            raise SnapshotIncomplete(f"源目录不存在或不是目录：{src}")

        snapshot_id = uuid.uuid4().hex
        dek = crypto.random_bytes(KEY_LEN)
        # DEK 暂存文件 0600；提交时读取并按当前 KEK 包装，随即删除。
        dek_file = self._tmp_path("dek-")
        os.chmod(dek_file, 0o600)
        dek_file.write_bytes(dek)

        active_kid = self.active_key_id
        staged: set[str] = set()
        files: list[dict] = []
        dirs: list[dict] = []
        payload_bytes = 0

        try:
            for current, _subdirs, names in os.walk(src):
                cur = Path(current)
                rel_dir = cur.relative_to(src)
                if str(rel_dir) != ".":
                    dirs.append(
                        {"path": rel_dir.as_posix(),
                         "mode": stat.S_IMODE(cur.stat().st_mode)}
                    )
                for name in sorted(names):
                    p = cur / name
                    if p.is_symlink():
                        raise SnapshotIncomplete(f"暂不支持符号链接：{p}")
                    rel = p.relative_to(src).as_posix()
                    st = p.stat()
                    chunk_refs = []
                    with open(p, "rb") as fh:
                        while True:
                            block = fh.read(CHUNK_SIZE)
                            if not block:
                                break
                            chunk_id = hashlib.sha256(block).hexdigest()
                            payload_bytes += len(block)
                            existing = self._find_chunk(chunk_id)
                            if existing is not None:
                                # 跨代次/跨快照去重：复用既有密文，记录其代次
                                owner = existing.parts[-3]
                                chunk_refs.append({"id": chunk_id, "key_id": owner})
                                continue
                            if chunk_id in staged:
                                chunk_refs.append(
                                    {"id": chunk_id, "key_id": active_kid}
                                )
                                continue
                            key = self._chunk_key(active_kid, chunk_id)
                            blob = crypto.seal(
                                key, block,
                                aad=f"snaplib/chunk/{chunk_id}".encode(),
                            )
                            self._stage_chunk(self._chunk_path(active_kid, chunk_id), blob)
                            staged.add(chunk_id)
                            chunk_refs.append(
                                {"id": chunk_id, "key_id": active_kid}
                            )
                    files.append(
                        {"path": rel, "mode": stat.S_IMODE(st.st_mode),
                         "size": st.st_size, "chunks": chunk_refs}
                    )
        except OSError as exc:
            dek_file.unlink(missing_ok=True)
            raise SnapshotIncomplete(f"读取源目录失败，快照未提交：{exc}") from exc

        inner = {
            "snapshot_id": snapshot_id,
            "source": str(src),
            "chunk_size": CHUNK_SIZE,
            "created_at": time.time(),
            "files": files,
            "dirs": dirs,
        }
        envelope = self._commit_manifest(snapshot_id, dek, inner)
        dek_file.unlink(missing_ok=True)
        _crashpoint("commit_done")

        unique = {c["id"] for f in files for c in f["chunks"]}
        return SnapshotInfo(
            snapshot_id=snapshot_id,
            source=str(src),
            created_at=inner["created_at"],
            file_count=len(files),
            chunk_count=len(unique),
            payload_bytes=payload_bytes,
            key_id=envelope["key_id"],
        )

    def _commit_manifest(self, snapshot_id: str, dek: bytes, inner: dict) -> dict:
        """清单提交点：重新读取活动密钥，用当前 KEK 包装后原子落盘。

        暂存期间若发生换钥：块可能挂在旧代次目录（CMK 已随换钥用新 KEK
        重包，仍可解开）；清单 DEK 则改用当前 KEK 包装。若本进程持有的
        仍是旧 KEK，则尝试重新读取密钥文件获取新 KEK。
        """
        self._refresh_config()
        kek = self._current_kek()
        kid = self.active_key_id
        envelope = {
            "format": REPO_FORMAT,
            "snapshot_id": snapshot_id,
            "key_id": kid,
            "wrapped_dek": crypto.wrap_key(kek, dek, key_id=kid).hex(),
            "sealed_manifest": crypto.seal(
                dek,
                json.dumps(inner, sort_keys=True).encode(),
                aad=f"snaplib/manifest/{snapshot_id}".encode(),
            ).hex(),
            "created_at": inner["created_at"],
        }
        _atomic_write_json(self._manifest_path(snapshot_id), envelope)
        return envelope

    def _current_kek(self) -> bytes:
        """返回与 config verifier 匹配的 KEK；必要时从密钥文件重新读取。"""
        assert self.kek is not None
        expected = bytes.fromhex(self.config["verifier"])
        if crypto.hmac.compare_digest(crypto.derive_verifier(self.kek), expected):
            return self.kek
        fresh = self._key_path.read_bytes()
        if not crypto.hmac.compare_digest(crypto.derive_verifier(fresh), expected):
            raise WrongKey(
                "仓库密钥已轮换且密钥文件未更新，请用新密钥重新打开仓库后再提交"
            )
        self.kek = fresh
        self._cmk_cache.clear()
        return fresh

    def _stage_chunk(self, target: Path, blob: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._tmp_path("chunk-")
        with open(tmp, "wb") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)

    # -- 列出 / 读取清单 -------------------------------------------------

    def _manifest_files(self) -> list[Path]:
        return sorted((self.root / "manifests").glob("*.json"))

    def list_snapshots(self) -> list[SnapshotInfo]:
        result = []
        for manifest in self._manifest_files():
            env = _read_json(manifest)
            inner = self._open_manifest(env)
            chunk_ids = {c["id"] for f in inner["files"] for c in f["chunks"]}
            result.append(
                SnapshotInfo(
                    snapshot_id=inner["snapshot_id"],
                    source=inner["source"],
                    created_at=inner["created_at"],
                    file_count=len(inner["files"]),
                    chunk_count=len(chunk_ids),
                    payload_bytes=sum(f.get("size", 0) for f in inner["files"]),
                    key_id=env["key_id"],
                )
            )
        result.sort(key=lambda s: s.created_at)
        return result

    def _load_envelope(self, snapshot_id: str) -> dict:
        path = self._manifest_path(snapshot_id)
        if not path.exists():
            raise SnapshotNotFound(f"快照不存在或已删除：{snapshot_id}")
        return _read_json(path)

    def _open_manifest(self, envelope: dict) -> dict:
        assert self.kek is not None
        try:
            dek = crypto.unwrap_key(
                self.kek,
                bytes.fromhex(envelope["wrapped_dek"]),
                key_id=envelope["key_id"],
            )
            raw = crypto.open_sealed(
                dek,
                bytes.fromhex(envelope["sealed_manifest"]),
                aad=f"snaplib/manifest/{envelope['snapshot_id']}".encode(),
            )
        except ValueError as exc:
            raise CorruptedPayload(
                f"清单无法解密/认证失败：{envelope['snapshot_id']}"
            ) from exc
        return json.loads(raw.decode())

    # -- 恢复 ------------------------------------------------------------

    def restore_snapshot(
        self, snapshot_id: str, target: str | os.PathLike[str]
    ) -> str:
        """原子恢复：全部块认证并写入同级临时目录后，整体改名到 target。"""
        assert self.kek is not None
        envelope = self._load_envelope(snapshot_id)  # 删除后立即在此抛 SnapshotNotFound
        inner = self._open_manifest(envelope)

        target = Path(target).resolve()
        if target.exists() and any(target.iterdir()):
            raise SnaplibError(f"恢复目标已存在且非空，拒绝覆盖：{target}")

        pin_id = self._pin_chunks(
            sorted({c["id"] for f in inner["files"] for c in f["chunks"]}),
            reason=f"restore:{snapshot_id}",
        )
        staging = (
            target.parent
            / f"{STAGING_PREFIX}{os.getpid()}-{snapshot_id}-{uuid.uuid4().hex[:8]}"
        )
        try:
            staging.mkdir()
            for d in inner["dirs"]:
                dp = staging / d["path"]
                dp.mkdir(parents=True, exist_ok=True)
                os.chmod(dp, d["mode"])
            for f in inner["files"]:
                self._restore_file(f, staging / f["path"])
            if target.exists():
                target.rmdir()  # 只允许覆盖此前失败留下的空目录
            os.replace(staging, target)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        finally:
            self._unpin(pin_id)
        return str(target)

    def _restore_file(self, f: dict, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.parent / f".{dest.name}.part-{uuid.uuid4().hex[:8]}"
        try:
            with open(tmp, "wb") as out:
                for ref in f["chunks"]:
                    chunk_id, key_id = ref["id"], ref["key_id"]
                    path = self._chunk_path(key_id, chunk_id)
                    if not path.exists():
                        raise CorruptedPayload(
                            f"数据块缺失：{chunk_id}", chunk_id=chunk_id, path=f["path"]
                        )
                    blob = path.read_bytes()
                    try:
                        plaintext = crypto.open_sealed(
                            self._chunk_key(key_id, chunk_id),
                            blob,
                            aad=f"snaplib/chunk/{chunk_id}".encode(),
                        )
                    except ValueError as exc:
                        raise CorruptedPayload(
                            f"数据块认证失败（载荷损坏）：{chunk_id}",
                            chunk_id=chunk_id, path=f["path"],
                        ) from exc
                    if hashlib.sha256(plaintext).hexdigest() != chunk_id:
                        raise CorruptedPayload(
                            f"数据块摘要不匹配：{chunk_id}",
                            chunk_id=chunk_id, path=f["path"],
                        )
                    out.write(plaintext)
                out.flush()
                os.fsync(out.fileno())
            os.chmod(tmp, f["mode"])
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)

    # -- pin（在途用途登记） ---------------------------------------------

    def _pin_chunks(self, chunk_ids: list[str], *, reason: str) -> str:
        pin_id = f"{uuid.uuid4().hex}.json"
        payload = {
            "pid": os.getpid(),
            "reason": reason,
            "created_at": time.time(),
            "chunks": chunk_ids,
        }
        _atomic_write_json(self.root / "pins" / pin_id, payload)
        self._my_pins.add(pin_id)
        return pin_id

    def _unpin(self, pin_id: str) -> None:
        (self.root / "pins" / pin_id).unlink(missing_ok=True)
        self._my_pins.discard(pin_id)

    def _pinned_chunks(self) -> set[str]:
        live: set[str] = set()
        for entry in (self.root / "pins").iterdir():
            try:
                live.update(_read_json(entry).get("chunks", []))
            except (OSError, json.JSONDecodeError):
                continue
        return live

    # -- 删除 / 回收 -----------------------------------------------------

    def delete_snapshot(self, snapshot_id: str) -> None:
        path = self._manifest_path(snapshot_id)
        if not path.exists():
            raise SnapshotNotFound(f"快照不存在或已删除：{snapshot_id}")
        # 清单消失即拒绝新的恢复请求；已受理恢复持有 pin，块仍受保护。
        path.unlink()

    def _iter_chunks(self) -> Iterator[Path]:
        for gen_dir in (self.root / "chunks").iterdir():
            if not gen_dir.is_dir():
                continue
            for shard in gen_dir.iterdir():
                if not shard.is_dir():
                    continue
                yield from shard.iterdir()

    def gc(self) -> GCResult:
        """回收无任何清单引用且无 pin 保护的数据块，返回实际回收的磁盘字节。"""
        referenced: set[str] = set()
        for manifest in self._manifest_files():
            env = _read_json(manifest)
            try:
                inner = self._open_manifest(env)
            except CorruptedPayload:
                raise GarbageCollectionBlocked(
                    f"清单 {manifest.name} 无法读取，为避免误删共享块，GC 已中止；"
                    "请先运行 verify 排查或删除该版本"
                )
            referenced.update(c["id"] for f in inner["files"] for c in f["chunks"])

        protected = referenced | self._pinned_chunks()
        removed = 0
        reclaimed = 0
        for chunk_path in self._iter_chunks():
            if chunk_path.name in protected:
                continue
            reclaimed += chunk_path.stat().st_blocks * 512
            chunk_path.unlink()
            removed += 1
        self._prune_empty_chunk_dirs()
        return GCResult(
            removed_chunks=removed,
            reclaimed_bytes=reclaimed,
            pinned_chunks=len(self._pinned_chunks()),
        )

    def _prune_empty_chunk_dirs(self) -> None:
        """删除回收后变空的分片目录与密钥代次目录（不影响任何在途块）。"""
        chunks_root = self.root / "chunks"
        for gen_dir in chunks_root.iterdir():
            if not gen_dir.is_dir():
                continue
            for shard in list(gen_dir.iterdir()):
                if shard.is_dir() and not any(shard.iterdir()):
                    shard.rmdir()
            if not any(gen_dir.iterdir()):
                gen_dir.rmdir()

    def disk_usage(self) -> int:
        """数据块实际占用的磁盘字节（按 st_blocks 统计，反映真实占用）。"""
        return sum(p.stat().st_blocks * 512 for p in self._iter_chunks())

    # -- 完整性校验 ------------------------------------------------------

    def verify(self) -> VerifyResult:
        """扫描全部版本与数据块，定位所有受载荷损坏影响的保留版本。"""
        per_snapshot: dict[str, list[str]] = {}
        missing: list[str] = []
        unreadable: list[tuple[str, str]] = []
        all_chunks: set[str] = set()

        for manifest in self._manifest_files():
            sid = manifest.stem
            errors: list[str] = []
            per_snapshot[sid] = errors
            env = _read_json(manifest)
            try:
                inner = self._open_manifest(env)
            except CorruptedPayload as exc:
                errors.append(f"清单不可读：{exc}")
                unreadable.append((sid, str(exc)))
                continue

            for f in inner["files"]:
                for ref in f["chunks"]:
                    chunk_id, key_id = ref["id"], ref["key_id"]
                    all_chunks.add(chunk_id)
                    path = self._chunk_path(key_id, chunk_id)
                    if not path.exists():
                        missing.append(chunk_id)
                        errors.append(f"{f['path']}: 数据块缺失 {chunk_id[:12]}")
                        continue
                    try:
                        plaintext = crypto.open_sealed(
                            self._chunk_key(key_id, chunk_id),
                            path.read_bytes(),
                            aad=f"snaplib/chunk/{chunk_id}".encode(),
                        )
                    except ValueError:
                        errors.append(
                            f"{f['path']}: 数据块认证失败（载荷损坏）{chunk_id[:12]}"
                        )
                        continue
                    if hashlib.sha256(plaintext).hexdigest() != chunk_id:
                        errors.append(f"{f['path']}: 数据块摘要不匹配 {chunk_id[:12]}")

        on_disk = {p.name for p in self._iter_chunks()}
        orphans = sorted(on_disk - all_chunks)
        ok = not any(errs for errs in per_snapshot.values()) and not missing
        return VerifyResult(
            ok=ok,
            snapshots=per_snapshot,
            missing_chunks=sorted(set(missing)),
            orphan_chunks=orphans,
            unreadable_manifests=unreadable,
        )


# ---------------------------------------------------------------------------
# 模块级辅助
# ---------------------------------------------------------------------------


def _cmk_record(key_id: str, kek: bytes, cmk: bytes) -> dict:
    return {
        "key_id": key_id,
        "wrapped_cmk": crypto.seal(
            kek, cmk, aad=f"snaplib/cmk/{key_id}".encode()
        ).hex(),
    }


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _atomic_write_json(path: Path, obj: dict) -> None:
    _atomic_write_bytes(path, json.dumps(obj, sort_keys=True, indent=2).encode())


def _read_json(path: Path) -> dict:
    with open(path, "rb") as fh:
        return json.loads(fh.read())
