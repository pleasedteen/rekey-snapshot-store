"""测试公共工具：临时目录、计时、可读结果输出。"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(THIS_DIR.parent))
sys.path.insert(0, str(THIS_DIR))


class TestRunner:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, float, str]] = []
        self.workspace = Path(tempfile.mkdtemp(prefix="snaplib-test-"))

    def cleanup(self) -> None:
        shutil.rmtree(self.workspace, ignore_errors=True)

    def run(self, name: str, fn) -> bool:
        started = time.time()
        try:
            fn(self.workspace)
        except Exception:  # noqa: BLE001 - 测试框架需要捕获一切
            elapsed = time.time() - started
            self.results.append((name, False, elapsed, traceback.format_exc()))
            print(f"[FAIL] {name} ({elapsed:5.1f}s)")
            return False
        elapsed = time.time() - started
        self.results.append((name, True, elapsed, ""))
        print(f"[ OK ] {name} ({elapsed:5.1f}s)")
        return True

    def summary(self) -> int:
        total = len(self.results)
        passed = sum(1 for _, ok, _, _ in self.results if ok)
        total_time = sum(t for _, _, t, _ in self.results)
        print("\n" + "=" * 68)
        print(f"测试结果：{passed}/{total} 通过，总耗时 {total_time:.1f}s（上限 80s）")
        for name, ok, elapsed, tb in self.results:
            if not ok:
                print(f"\n--- 失败用例：{name} ---\n{tb}")
        return 0 if passed == total else 1


def dir_hash(root: str | Path) -> dict[str, str]:
    """计算目录树中每个文件的 SHA256，用于恢复后逐字节比对。"""
    import hashlib

    root = Path(root)
    out: dict[str, str] = {}
    for current, _, names in os.walk(root):
        for name in names:
            p = Path(current) / name
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            out[p.relative_to(root).as_posix()] = h.hexdigest()
    return out
