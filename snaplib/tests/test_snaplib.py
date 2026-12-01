"""snaplib 自带数据的端到端测试（无需独立服务，一条命令运行）。"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import datagen
from snaplib import crypto
from snaplib.crypto import open_sealed as crypto_open
from snaplib import (
    CorruptedPayload,
    SnapshotNotFound,
    WrongKey,
    init_repo,
    open_repo,
)
from snaplib.repository import CHUNK_SIZE
from test_common import TestRunner, dir_hash

HERE = Path(__file__).resolve().parent
AGENT = HERE / "crash_agent.py"
LIMIT_INCREASE = 4 * 1024 * 1024  # 需求：第二版带来的增量上限 4 MiB


def _make_tree(base: Path) -> Path:
    """造一个含子目录和多文件的小型校准目录（每次使用独立路径）。"""
    src = base
    (src / "sub").mkdir(parents=True, exist_ok=True)
    (src / "a.bin").write_bytes(datagen.expected_bytes("tree", 0) * 4)
    (src / "sub" / "b.bin").write_bytes(datagen.expected_bytes("tree", 1) * 2)
    (src / "sub" / "note.txt").write_text("calibration notes\n", encoding="utf-8")
    return src


def test_basic_crud(work: Path) -> None:
    repo = work / "r1"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree1")
    with open_repo(repo, key) as r:
        s1 = r.create_snapshot(src)
        s2 = r.create_snapshot(src)
        listed = [s.snapshot_id for s in r.list_snapshots()]
        assert listed == [s1.snapshot_id, s2.snapshot_id]

        out = work / "out1"
        r.restore_snapshot(s1.snapshot_id, out)
        assert dir_hash(out) == dir_hash(src)

        r.delete_snapshot(s1.snapshot_id)
        try:
            r.restore_snapshot(s1.snapshot_id, work / "should-not-exist")
            raise AssertionError("删除后仍允许恢复")
        except SnapshotNotFound:
            pass
        # 另一个版本完好无损
        out2 = work / "out2"
        r.restore_snapshot(s2.snapshot_id, out2)
        assert dir_hash(out2) == dir_hash(src)


def test_dedup_disk_budget(work: Path) -> None:
    """64 MiB 不可压缩文件 + 64 KiB 原位覆盖：两版增量必须 <= 4 MiB。"""
    repo = work / "r2"
    key = Path(init_repo(repo))
    src = work / "big"
    src.mkdir()
    data_file = src / "incompressible.bin"
    datagen.write_incompressible(data_file)

    with open_repo(repo, key) as r:
        s1 = r.create_snapshot(src)
        baseline = r.disk_usage()
        # 首版约 64 MiB 密文块（另含每块固定认证开销）
        assert baseline >= 64 * 1024 * 1024 - 64 * 1024

    # 原位覆盖连续 64 KiB（正好一个分块），保存第二版
    datagen.overwrite_region(data_file, 32 * 1024 * 1024, 64 * 1024)
    with open_repo(repo, key) as r:
        s2 = r.create_snapshot(src)
        assert len(r.list_snapshots()) == 2
        after = r.disk_usage()
        increase = after - baseline
        print(f"\n    首版占用={baseline / 1024 / 1024:.2f} MiB, "
              f"两版占用={after / 1024 / 1024:.2f} MiB, 增量={increase} 字节")
        assert increase <= LIMIT_INCREASE, f"去重失效，增量 {increase} 超过 4 MiB"

        # 两个版本都能完整恢复且内容各自正确
        o1 = work / "big-v1"
        o2 = work / "big-v2"
        r.restore_snapshot(s1.snapshot_id, o1)
        r.restore_snapshot(s2.snapshot_id, o2)
        assert (o1 / "incompressible.bin").read_bytes() != (
            o2 / "incompressible.bin"
        ).read_bytes()
        assert (o2 / "incompressible.bin").read_bytes() == data_file.read_bytes()
        # 恢复出的首版应等于原始确定性数据
        original = work / "orig.bin"
        datagen.write_incompressible(original)
        assert (o1 / "incompressible.bin").read_bytes() == original.read_bytes()


def test_corruption_detection(work: Path) -> None:
    """破坏一个共享数据块：verify 必须列出所有受影响版本，好版本仍可恢复。"""
    repo = work / "r3"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree3")
    with open_repo(repo, key) as r:
        s1 = r.create_snapshot(src)
        s2 = r.create_snapshot(src)          # 完全相同内容 -> 全部块共享
        s3_src = work / "calib3"
        s3_src.mkdir(parents=True)
        # 完全独立的内容，不与 src 共享任何数据块
        (s3_src / "extra.bin").write_bytes(datagen.expected_bytes("independent", 3) * 16)
        s3 = r.create_snapshot(s3_src)       # 独立内容版本，应保持完好

        # 找到 s1/s2 引用的一个物理块并翻转字节
        env_path = r._manifest_path(s1.snapshot_id)
        env = json.loads(env_path.read_text())
        inner = r._open_manifest(env)
        victim_ref = inner["files"][0]["chunks"][0]
        victim, owner_kid = victim_ref["id"], victim_ref["key_id"]
        victim_path = r._chunk_path(owner_kid, victim)
        blob = bytearray(victim_path.read_bytes())
        blob[-1] ^= 0xFF
        victim_path.write_bytes(blob)

        result = r.verify()
        assert not result.ok
        affected = set(result.affected_versions)
        assert s1.snapshot_id in affected and s2.snapshot_id in affected
        assert s3.snapshot_id not in affected

        # 受损版本恢复必须失败且不留残缺目标
        target = work / "broken-restore"
        try:
            r.restore_snapshot(s1.snapshot_id, target)
            raise AssertionError("损坏载荷居然恢复成功")
        except CorruptedPayload:
            pass
        assert not target.exists(), "恢复失败留下了残缺目标目录"
        assert not list(target.parent.glob(".snaplib-restore-*")), "暂存目录未清理"

        # 完好版本照常恢复
        good = work / "good-restore"
        r.restore_snapshot(s3.snapshot_id, good)
        assert dir_hash(good) == dir_hash(s3_src)


def test_gc_reclaims_and_protects(work: Path) -> None:
    repo = work / "r4"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree4")
    with open_repo(repo, key) as r:
        s1 = r.create_snapshot(src)
        r.delete_snapshot(s1.snapshot_id)
        before = r.disk_usage()
        result = r.gc()
        after = r.disk_usage()
        assert result.removed_chunks > 0
        assert after < before
        assert r.disk_usage() == 0 or after <= before

        # 无版本时块全部回收
        assert r.gc().removed_chunks == 0

        # pin 保护：手工登记一个“在途恢复”，GC 不得删其块
        s2 = r.create_snapshot(src)
        env = json.loads(r._manifest_path(s2.snapshot_id).read_text())
        inner = r._open_manifest(env)
        ids = sorted({c["id"] for f in inner["files"] for c in f["chunks"]})
        pin = r._pin_chunks(ids, reason="test")
        r.delete_snapshot(s2.snapshot_id)
        gc2 = r.gc()
        assert gc2.removed_chunks == 0, "在途 pin 保护的块被错误回收"
        r._unpin(pin)
        gc3 = r.gc()
        assert gc3.removed_chunks == len(ids), "最后一处使用结束后应能回收"


def test_rotation(work: Path) -> None:
    repo = work / "r5"
    old_key = Path(init_repo(repo))
    src = _make_tree(work / "tree5")
    with open_repo(repo, old_key) as r:
        before = r.create_snapshot(src)

    # 保留换钥前的仓库副本（攻击者视角）
    repo_copy = work / "r5-copy"
    shutil.copytree(repo, repo_copy)

    new_key = work / "rotated.key"
    # 换钥后加入全新内容，强制产生用新代次 CMK 加密的“首次发布载荷”
    secret_src = work / "tree5-new"
    shutil.copytree(src, secret_src)
    secret_payload = datagen.expected_bytes("post-rotation-secret", 7) * 8
    (secret_src / "secret.bin").write_bytes(secret_payload)
    with open_repo(repo, old_key) as r:
        out = r.rotate_key(new_key)
        assert Path(out) == new_key
        after = r.create_snapshot(secret_src)

    # 旧密钥打不开当前仓库
    try:
        open_repo(repo, old_key).close()
        raise AssertionError("旧密钥仍能打开换钥后的仓库")
    except WrongKey:
        pass

    # 只用新密钥即可恢复切换前、后的完好版本
    with open_repo(repo, new_key) as r:
        o1 = work / "rot-before"
        o2 = work / "rot-after"
        r.restore_snapshot(before.snapshot_id, o1)
        r.restore_snapshot(after.snapshot_id, o2)
        assert dir_hash(o1) == dir_hash(src)
        assert dir_hash(o2) == dir_hash(secret_src)
        assert r.verify().ok

    # 攻击者同时持有：换钥前仓库副本 + 旧密钥 + 新仓库文件
    with open_repo(repo_copy, old_key) as old_repo:
        # 1) 换钥后清单的 DEK 包装解不开
        env = json.loads(
            (repo / "manifests" / f"{after.snapshot_id}.json").read_text()
        )
        try:
            old_repo._open_manifest(env)
            raise AssertionError("旧密钥解开了换钥后发布的清单")
        except CorruptedPayload:
            pass

        # 2) 换钥后新内容的数据块，用旧仓库里所有 CMK 也解不开
        import hashlib
        secret_block = datagen.expected_bytes("post-rotation-secret", 7)
        secret_id = hashlib.sha256(secret_block).hexdigest()
        new_generation = json.loads(
            (repo / "config.json").read_text()
        )["active_key_id"]
        new_chunk = repo / "chunks" / new_generation / secret_id[:2] / secret_id
        assert new_chunk.exists(), "新内容应落在新代次目录"
        blob = new_chunk.read_bytes()
        for kid_record in (repo_copy / "keys").glob("*.json"):
            kid = kid_record.stem
            cmk = old_repo._load_cmk(kid)
            ckey = old_repo._chunk_key(kid, secret_id)
            try:
                pt = crypto_open(ckey, blob, f"snaplib/chunk/{secret_id}".encode())
                if pt == secret_payload:
                    raise AssertionError("旧密钥体系解开了换钥后发布的数据载荷")
            except ValueError:
                continue  # 预期：全部认证失败

    # 换钥没有重写任何已发布数据载荷：旧代次目录的块仍可由新密钥恢复
    with open_repo(repo, new_key) as r:
        assert r.verify().ok
        # 旧内容物理块仍在旧代次目录，未被移动或重写
        old_generation = before.key_id
        old_env = json.loads(
            (repo / "manifests" / f"{before.snapshot_id}.json").read_text()
        )
        old_inner = r._open_manifest(old_env)
        any_old = any(
            ref["key_id"] == old_generation
            for f in old_inner["files"] for ref in f["chunks"]
        )
        assert any_old, "换钥不应把旧块搬到新代次目录"


def test_inflight_backup_across_rotation(work: Path) -> None:
    """换钥前开始的备份，暂存后换钥，再提交——必须成功发布且可恢复。"""
    repo = work / "r6"
    old_key = Path(init_repo(repo))
    new_key = work / "r6-new.key"
    src = _make_tree(work / "tree6")

    with open_repo(repo, old_key) as r1:
        # 模拟备份进行到一半：数据块（旧代次目录）与 DEK 已暂存，清单尚未提交
        import stat as stat_mod
        import uuid
        from snaplib import crypto
        snapshot_id = uuid.uuid4().hex
        old_kid = r1.active_key_id
        dek_bytes = crypto.random_bytes(32)
        dek_file = r1._tmp_path("dek-")
        os.chmod(dek_file, 0o600)
        dek_file.write_bytes(dek_bytes)
        inner_files, inner_dirs = [], []
        for cur, dirs, names in os.walk(src):
            curp = Path(cur)
            rel_dir = curp.relative_to(src)
            if str(rel_dir) != ".":
                inner_dirs.append({"path": rel_dir.as_posix(),
                                   "mode": stat_mod.S_IMODE(curp.stat().st_mode)})
            for name in sorted(names):
                p = curp / name
                rel = p.relative_to(src).as_posix()
                st = p.stat()
                refs = []
                with open(p, "rb") as fh:
                    while block := fh.read(CHUNK_SIZE):
                        import hashlib
                        cid = hashlib.sha256(block).hexdigest()
                        if not r1._find_chunk(cid):
                            ckey = r1._chunk_key(old_kid, cid)
                            blob = crypto.seal(
                                ckey, block,
                                aad=f"snaplib/chunk/{cid}".encode(),
                            )
                            r1._stage_chunk(r1._chunk_path(old_kid, cid), blob)
                        refs.append({"id": cid, "key_id": old_kid})
                inner_files.append({"path": rel, "mode": stat_mod.S_IMODE(st.st_mode),
                                    "size": st.st_size, "chunks": refs})

        # 换钥发生在暂存期间；之后提交必须自动改用新 KEK 包装清单 DEK
        r1.rotate_key(new_key)

        inner = {
            "snapshot_id": snapshot_id, "source": str(src.resolve()),
            "chunk_size": CHUNK_SIZE, "created_at": time.time(),
            "files": inner_files, "dirs": inner_dirs,
        }
        envelope = r1._commit_manifest(snapshot_id, dek_bytes, inner)
        assert envelope["key_id"] == r1.active_key_id
        dek_file.unlink(missing_ok=True)

    with open_repo(repo, new_key) as r2:
        assert len(r2.list_snapshots()) == 1
        out = work / "inflight-out"
        r2.restore_snapshot(snapshot_id, out)
        assert dir_hash(out) == dir_hash(src)


def test_concurrent_operations(work: Path) -> None:
    """多线程并行：备份 / 恢复 / 删除 / GC 交替执行，仓库始终保持一致。"""
    repo = work / "r7"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree7")
    errors: list[BaseException] = []
    created: list[str] = []

    def worker(kind: int) -> None:
        try:
            for i in range(5):
                with open_repo(repo, key) as r:
                    if kind == 0:
                        info = r.create_snapshot(src)
                        created.append(info.snapshot_id)
                    elif kind == 1:
                        snaps = r.list_snapshots()
                        if snaps:
                            out = work / f"par-out-{kind}-{i}-{threading.get_ident()}"
                            r.restore_snapshot(snaps[i % len(snaps)].snapshot_id, out)
                            assert dir_hash(out) == dir_hash(src)
                            shutil.rmtree(out)
                    elif kind == 2:
                        r.gc()
                    else:
                        snaps = r.list_snapshots()
                        if len(snaps) > 3:
                            victim = snaps[0].snapshot_id
                            r.delete_snapshot(victim)
                            r.gc()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    # 先放一个种子版本供恢复线程使用
    with open_repo(repo, key) as r:
        created.append(r.create_snapshot(src).snapshot_id)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, f"并行操作出现异常：{errors[:1]}"

    with open_repo(repo, key) as r:
        assert r.verify().ok
        # 所有现存版本都必须能完整恢复
        for snap in r.list_snapshots():
            out = work / f"final-check-{snap.snapshot_id[:8]}"
            r.restore_snapshot(snap.snapshot_id, out)
            assert dir_hash(out) == dir_hash(src)
            shutil.rmtree(out)


def _crashed_rotate(work: Path, name: str, crashpoint: str, src: Path):
    """建仓库+版本，在指定注入点强制终止换钥，返回 (repo, old_key, new_key)。"""
    repo = work / name
    old_key = Path(init_repo(repo))
    with open_repo(repo, old_key) as r:
        r.create_snapshot(src)
    new_key = work / f"{name}.newkey"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE.parent)
    proc = subprocess.run(
        [sys.executable, "-I", str(AGENT), "rotate", str(repo), crashpoint, str(new_key)],
        env=env, capture_output=True, text=True,
    )
    assert proc.returncode == 137, proc.stderr
    return repo, old_key, new_key


def test_crash_recovery(work: Path) -> None:
    """在换钥/提交各注入点强制杀进程，重开后只看到完整版本与生效密钥。"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE.parent)
    src = _make_tree(work / "src8a")

    # 1) 备份在提交点之后被杀：版本应完整可见，暂存残留被清理
    repo = work / "r8a"
    key = Path(init_repo(repo))
    proc = subprocess.run(
        [sys.executable, "-I", str(AGENT), "backup", str(repo), str(src), "commit_done"],
        env=env, capture_output=True, text=True,
    )
    assert proc.returncode == 137, proc.stderr
    with open_repo(repo, key) as r:
        snaps = r.list_snapshots()
        assert len(snaps) == 1
        out = work / "crash-out1"
        r.restore_snapshot(snaps[0].snapshot_id, out)
        assert dir_hash(out) == dir_hash(src)
        assert r.verify().ok
        assert not any((repo / "tmp").iterdir())

    # 2) journal 写入后崩溃：旧密钥回滚，sidecar/journal 清空，版本完好
    repo2, key2, _ = _crashed_rotate(work, "r8b", "rotate_journal", src)
    with open_repo(repo2, key2) as r:
        assert r.verify().ok
        assert r.list_snapshots()[0].key_id == r.active_key_id
    assert not (repo2 / "journal" / "rotation.json").exists()
    assert not list((repo2 / "manifests").glob("*.new"))

    # 3) sidecar 生成后、改名前崩溃：旧密钥回滚后仓库完全回到旧态
    repo3, key3, _ = _crashed_rotate(work, "r8c", "rotate_rewrap", src)
    with open_repo(repo3, key3) as r:
        assert r.verify().ok
    assert not list((repo3 / "manifests").glob("*.json.new"))
    assert (repo3 / "journal" / "rotation.json").exists() is False

    # 3b) 新密钥文件落盘后、改名前崩溃：旧密钥仍可完整回滚
    repo3b, key3b, new_key3b = _crashed_rotate(work, "r8c2", "rotate_keyfile", src)
    assert new_key3b.exists(), "崩溃前新密钥文件应已落盘"
    with open_repo(repo3b, key3b) as r:
        assert r.verify().ok
        assert r.list_snapshots()[0].key_id == r.active_key_id
    assert not (repo3b / "journal" / "rotation.json").exists()

    # 4) 改名后、config 切换前崩溃：回滚已不可能，旧密钥被拒绝；新密钥前滚成功
    repo4, key4, new_key4 = _crashed_rotate(work, "r8d", "rotate_rename", src)
    try:
        open_repo(repo4, key4).close()
        raise AssertionError("清单已切换为新包装，旧密钥必须被拒绝")
    except WrongKey:
        pass
    with open_repo(repo4, new_key4) as r:
        assert r.verify().ok
        out = work / "crash-out4"
        r.restore_snapshot(r.list_snapshots()[0].snapshot_id, out)
        assert dir_hash(out) == dir_hash(src)
    assert not (repo4 / "journal" / "rotation.json").exists()
    assert not list((repo4 / "manifests").glob("*.json.new"))

    # 5) config 切换后、收尾前崩溃：新密钥打开即完成，旧密钥彻底失效
    repo5, key5, new_key5 = _crashed_rotate(work, "r8e", "rotate_swap", src)
    with open_repo(repo5, new_key5) as r:
        assert r.verify().ok
    assert not (repo5 / "journal" / "rotation.json").exists()
    try:
        open_repo(repo5, key5).close()
        raise AssertionError("换钥生效后旧密钥仍可打开")
    except WrongKey:
        pass


def test_cli_smoke(work: Path) -> None:
    """命令行入口冒烟：init/create/list/verify/restore/gc 全链路。"""
    repo = work / "r9"
    src = _make_tree(work / "src9")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE.parent)

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(HERE / "cli_runner.py"), *args],
            env=env, capture_output=True, text=True, cwd=HERE.parent,
        )

    p = run("init", str(repo))
    assert p.returncode == 0, p.stderr
    key = repo.parent / f"{repo.name}.key"

    p = run("create", str(repo), str(src))
    assert p.returncode == 0, p.stderr
    sid = p.stdout.splitlines()[0].split("：")[1].strip()

    p = run("list", str(repo))
    assert p.returncode == 0 and sid in p.stdout, p.stderr

    p = run("verify", str(repo))
    assert p.returncode == 0 and "校验通过" in p.stdout, p.stderr

    out = work / "cli-out"
    p = run("restore", str(repo), sid, str(out))
    assert p.returncode == 0, p.stderr
    assert dir_hash(out) == dir_hash(src)

    p = run("delete", str(repo), sid)
    assert p.returncode == 0, p.stderr
    p = run("gc", str(repo))
    assert p.returncode == 0, p.stderr
    p = run("du", str(repo))
    assert p.returncode == 0, p.stderr


def test_multi_generation_and_missing_chunk(work: Path) -> None:
    """连续两次换钥后旧版本仍可恢复；缺失块时恢复原子失败、好版本不受影响。"""
    repo = work / "r10"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree10")
    ind = work / "tree10-ind"
    ind.mkdir()
    (ind / "z.bin").write_bytes(datagen.expected_bytes("solo", 9) * 8)

    with open_repo(repo, key) as r:
        s1 = r.create_snapshot(src)
        good = r.create_snapshot(ind)
    k2, k3 = work / "r10-k2", work / "r10-k3"
    # 每个代次加入独立内容，使块真实分布在不同 CMK 代次目录
    gen2_src = work / "tree10-g2"
    gen2_src.mkdir()
    (gen2_src / "g2.bin").write_bytes(datagen.expected_bytes("gen2", 2) * 8)
    gen3_src = work / "tree10-g3"
    gen3_src.mkdir()
    (gen3_src / "g3.bin").write_bytes(datagen.expected_bytes("gen3", 3) * 8)
    with open_repo(repo, key) as r:
        r.rotate_key(k2)
        s2 = r.create_snapshot(gen2_src)
    with open_repo(repo, k2) as r:
        r.rotate_key(k3)
        s3 = r.create_snapshot(gen3_src)
    # 第三次换钥：清单与各代 CMK 已跨越多代，重包逻辑必须仍正确
    k4 = work / "r10-k4"
    with open_repo(repo, k3) as r:
        r.rotate_key(k4)

    # 最新密钥可恢复跨越四个代次的全部版本
    with open_repo(repo, k4) as r:
        assert len(r.list_snapshots()) == 4
        assert r.verify().ok
        for snap, tag, ref_src in [
            (s1, "g1", src), (s2, "g2", gen2_src), (s3, "g3", gen3_src)
        ]:
            out = work / f"r10-{tag}"
            r.restore_snapshot(snap.snapshot_id, out)
            assert dir_hash(out) == dir_hash(ref_src)

    # 删除 s1 引用的一个物理块：恢复原子失败，无残缺目录；独立版本完好
    with open_repo(repo, k4) as r:
        env = r._load_envelope(s1.snapshot_id)
        inner = r._open_manifest(env)
        ref = inner["files"][0]["chunks"][0]
        r._chunk_path(ref["key_id"], ref["id"]).unlink()

        target = work / "r10-missing"
        try:
            r.restore_snapshot(s1.snapshot_id, target)
            raise AssertionError("缺失块未中止恢复")
        except CorruptedPayload:
            pass
        assert not target.exists()
        assert not list(target.parent.glob(".snaplib-restore-*"))

        result = r.verify()
        assert s1.snapshot_id in result.affected_versions
        assert good.snapshot_id not in result.affected_versions
        good_out = work / "r10-good"
        r.restore_snapshot(good.snapshot_id, good_out)
        assert dir_hash(good_out) == dir_hash(ind)


def test_multiprocess_concurrency(work: Path) -> None:
    """真实多进程并行备份/恢复/删除/GC：跨进程 flock 与 pin 保护仓库一致性。"""
    repo = work / "r11"
    key = Path(init_repo(repo))
    src = _make_tree(work / "tree11")
    with open_repo(repo, key) as r:
        r.create_snapshot(src)

    worker = work / "mp_worker.py"
    worker.write_text(
        "import sys, os, shutil\n"
        f"sys.path.insert(0, {str(HERE.parent)!r})\n"
        "from snaplib import open_repo\n"
        "repo, key, src, ws, kind = sys.argv[1:6]\n"
        "for i in range(4):\n"
        "    with open_repo(repo, key) as r:\n"
        "        if kind == 'backup':\n"
        "            r.create_snapshot(src)\n"
        "        elif kind == 'gc':\n"
        "            r.gc()\n"
        "        elif kind == 'restore':\n"
        "            snaps = r.list_snapshots()\n"
        "            if snaps:\n"
        "                out = os.path.join(ws, f'o-{os.getpid()}-{i}')\n"
        "                r.restore_snapshot(snaps[i % len(snaps)].snapshot_id, out)\n"
        "                shutil.rmtree(out)\n"
        "        else:\n"
        "            snaps = r.list_snapshots()\n"
        "            if len(snaps) > 2:\n"
        "                r.delete_snapshot(snaps[0].snapshot_id); r.gc()\n"
    )
    procs = []
    for kind in ("backup", "gc", "restore", "delete", "backup", "restore"):
        procs.append(
            subprocess.Popen(
                [sys.executable, "-I", str(worker), str(repo), str(key),
                 str(src), str(work), kind],
                env=dict(os.environ, PYTHONPATH=str(HERE.parent)),
            )
        )
    codes = [p.wait() for p in procs]
    assert codes == [0] * len(codes), f"子进程异常退出：{codes}"

    with open_repo(repo, key) as r:
        assert r.verify().ok
        for snap in r.list_snapshots():
            out = work / f"r11-final-{snap.snapshot_id[:6]}"
            r.restore_snapshot(snap.snapshot_id, out)
            assert dir_hash(out) == dir_hash(src)
            shutil.rmtree(out)


def main() -> int:
    runner = TestRunner()
    print(f"工作目录：{runner.workspace}\n")
    try:
        cases = [
            ("1. 快照创建/列出/恢复/删除", test_basic_crud),
            ("2. 64MiB 去重与 4MiB 增量预算", test_dedup_disk_budget),
            ("3. 载荷损坏定位所有受影响版本", test_corruption_detection),
            ("4. GC 回收与在途 pin 保护", test_gc_reclaims_and_protects),
            ("5. 换钥安全（旧密钥失效/攻击场景）", test_rotation),
            ("6. 换钥跨越的在途备份成功发布", test_inflight_backup_across_rotation),
            ("7. 备份/恢复/删除/GC 并行一致性", test_concurrent_operations),
            ("8. 强制终止后的崩溃恢复", test_crash_recovery),
            ("9. 命令行入口冒烟", test_cli_smoke),
            ("10. 多代轮换与缺失块原子恢复", test_multi_generation_and_missing_chunk),
            ("11. 真实多进程并行一致性", test_multiprocess_concurrency),
        ]
        for name, fn in cases:
            runner.run(name, fn)
        return runner.summary()
    finally:
        runner.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
