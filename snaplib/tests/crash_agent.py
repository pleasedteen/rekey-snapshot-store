"""崩溃注入辅助：在子进程中打开仓库并执行指定动作，命中 SNAPLIB_CRASH 即自杀。

用法：
  python -I crash_agent.py backup <repo> <source> [crashpoint]
  python -I crash_agent.py rotate <repo> [crashpoint] [new_key_file]
退出码 137 表示按注入点终止；其它为正常/异常结束。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from snaplib import open_repo  # noqa: E402


def main() -> int:
    action = sys.argv[1]
    repo = sys.argv[2]
    if action == "backup":
        source = sys.argv[3]
        if len(sys.argv) > 4:
            os.environ["SNAPLIB_CRASH"] = sys.argv[4]
        with open_repo(repo) as r:
            info = r.create_snapshot(source)
            print(info.snapshot_id)
    elif action == "rotate":
        if len(sys.argv) > 3:
            os.environ["SNAPLIB_CRASH"] = sys.argv[3]
        new_key_file = sys.argv[4] if len(sys.argv) > 4 else None
        with open_repo(repo) as r:
            print(r.rotate_key(new_key_file))
    else:
        print(f"未知动作：{action}", file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
