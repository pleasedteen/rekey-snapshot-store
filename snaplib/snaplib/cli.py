"""snaplib 本地命令行入口。

用法示例：
  python -m snaplib init /data/repo
  python -m snaplib create /data/repo /work/calib-2026-12-01
  python -m snaplib list /data/repo
  python -m snaplib restore /data/repo <snapshot-id> /work/restored
  python -m snaplib delete /data/repo <snapshot-id>
  python -m snaplib gc /data/repo
  python -m snaplib verify /data/repo
  python -m snaplib rotate-key /data/repo
  python -m snaplib du /data/repo
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import errors, init_repo, open_repo
from .repository import Repository


def _key_arg(args: argparse.Namespace) -> str | None:
    return getattr(args, "key_file", None)


def cmd_init(args: argparse.Namespace) -> int:
    key_path = init_repo(args.repo, args.key_file)
    print(f"仓库已创建：{args.repo}")
    print(f"主密钥文件（请离线妥善备份，丢失即无法恢复）：{key_path}")
    return 0


def cmd_create(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        info = repo.create_snapshot(args.source)
    print(f"快照已提交：{info.snapshot_id}")
    print(f"  源目录   : {info.source}")
    print(f"  文件数   : {info.file_count}")
    print(f"  数据块数 : {info.chunk_count}")
    print(f"  载荷字节 : {info.payload_bytes}")
    print(f"  密钥代次 : {info.key_id}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        snapshots = repo.list_snapshots()
    if not snapshots:
        print("（仓库中没有快照）")
        return 0
    print(f"{'快照 ID':36} {'时间':19} {'文件':>6} {'块':>6} {'载荷字节':>12}  源目录")
    for s in snapshots:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.created_at))
        print(
            f"{s.snapshot_id:36} {ts:19} {s.file_count:>6} "
            f"{s.chunk_count:>6} {s.payload_bytes:>12}  {s.source}"
        )
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    Repository.sweep_stale_restores([Path(args.target).resolve().parent])
    with open_repo(args.repo, _key_arg(args)) as repo:
        path = repo.restore_snapshot(args.snapshot_id, args.target)
    print(f"快照已完整恢复到：{path}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        repo.delete_snapshot(args.snapshot_id)
    print(f"快照已删除（空间在下次 gc 后回收）：{args.snapshot_id}")
    return 0


def cmd_gc(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        result = repo.gc()
    print(
        f"回收完成：删除 {result.removed_chunks} 个数据块，"
        f"释放 {result.reclaimed_bytes} 字节磁盘空间，"
        f"在途 pin 保护块 {result.pinned_chunks} 个"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        result = repo.verify()
    if result.ok:
        print("校验通过：所有保留版本的数据载荷均完整可认证。")
        if result.orphan_chunks:
            print(f"提示：{len(result.orphan_chunks)} 个无引用块，可运行 gc 回收。")
        return 0

    print("校验发现问题：")
    for sid, errs in result.snapshots.items():
        if not errs:
            print(f"  [完好] {sid}")
            continue
        print(f"  [受损] {sid}（{len(errs)} 处）：")
        for e in errs:
            print(f"      - {e}")
    if result.missing_chunks:
        print(f"  缺失数据块：{', '.join(c[:12] for c in result.missing_chunks)}")
    print()
    print(f"受影响的保留版本：{', '.join(result.affected_versions) or '无'}")
    return 1


def cmd_rotate(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        key_path = repo.rotate_key(args.new_key_file)
    print(f"换钥成功，新密钥文件：{key_path}")
    print("旧密钥已失效；已发布的数据载荷未被读取或重写。")
    return 0


def cmd_du(args: argparse.Namespace) -> int:
    with open_repo(args.repo, _key_arg(args)) as repo:
        usage = repo.disk_usage()
    print(f"数据块磁盘占用：{usage} 字节（{usage / 1024 / 1024:.2f} MiB）")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="snaplib", description="本地加密快照库")
    parser.add_argument("--key-file", help="主密钥文件路径（默认：仓库同级 <仓库名>.key）")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="创建空仓库")
    p.add_argument("repo")
    p.add_argument("--key-file", dest="key_file", help="密钥文件输出路径")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("create", help="创建快照")
    p.add_argument("repo")
    p.add_argument("source")
    p.set_defaults(func=cmd_create)

    p = sub.add_parser("list", help="列出快照")
    p.add_argument("repo")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("restore", help="按版本恢复快照")
    p.add_argument("repo")
    p.add_argument("snapshot_id")
    p.add_argument("target")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("delete", help="删除快照版本")
    p.add_argument("repo")
    p.add_argument("snapshot_id")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("gc", help="回收闲置数据块")
    p.add_argument("repo")
    p.set_defaults(func=cmd_gc)

    p = sub.add_parser("verify", help="校验完整性并报告受损版本")
    p.add_argument("repo")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("rotate-key", help="轮换主密钥")
    p.add_argument("repo")
    p.add_argument("--new-key-file", dest="new_key_file")
    p.set_defaults(func=cmd_rotate)

    p = sub.add_parser("du", help="查看数据块磁盘占用")
    p.add_argument("repo")
    p.set_defaults(func=cmd_du)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except errors.SnaplibError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
