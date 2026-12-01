"""CLI 冒烟启动器：在 -I 隔离模式下显式加入项目路径后转发命令行。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from snaplib.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
