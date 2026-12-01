"""可重复生成的“不可压缩”测试数据。

用 HMAC-SHA256 密钥流填充（C 实现，快），输出对压缩器无冗余可利用：
每个 64 KiB 块是不同 nonce 派生的伪随机字节。给定 seed 后内容完全确定，
因此测试可以重新生成同一份数据并逐字节比对。
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

BLOCK = 64 * 1024
TOTAL = 64 * 1024 * 1024  # 64 MiB


def _keystream_block(seed: bytes, index: int, size: int = BLOCK) -> bytes:
    digest = hmac.new(seed, index.to_bytes(8, "big"), hashlib.sha256).digest()
    repeats = size // 32 + 1
    return (digest * repeats)[:size]


def write_incompressible(path: str | Path, *, seed: str = "snaplib-test-v1", size: int = TOTAL) -> None:
    """生成确定性的不可压缩文件。"""
    seed_bytes = seed.encode()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    remaining = size
    index = 0
    with open(path, "wb") as fh:
        while remaining:
            take = min(BLOCK, remaining)
            fh.write(_keystream_block(seed_bytes, index, take))
            remaining -= take
            index += 1
        fh.flush()


def overwrite_region(path: str | Path, offset: int, length: int, *, seed: str = "snaplib-test-v2") -> None:
    """原位覆盖文件中的连续区域，模拟校准结果的局部变化。"""
    seed_bytes = seed.encode()
    with open(path, "r+b") as fh:
        fh.seek(offset)
        remaining = length
        index = 0
        while remaining:
            take = min(BLOCK, remaining)
            fh.write(_keystream_block(seed_bytes, index, take))
            remaining -= take
            index += 1
        fh.flush()


def expected_bytes(seed: str, index: int, size: int = BLOCK) -> bytes:
    return _keystream_block(seed.encode(), index, size)
