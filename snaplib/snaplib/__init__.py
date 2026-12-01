"""snaplib：本地加密快照库。"""

from .errors import (
    CorruptedPayload,
    GarbageCollectionBlocked,
    InvalidRepository,
    SnapshotIncomplete,
    SnapshotNotFound,
    SnaplibError,
    WrongKey,
)
from .repository import (
    GCResult,
    SnapshotInfo,
    VerifyResult,
    init_repo,
    open_repo,
)

__all__ = [
    "init_repo",
    "open_repo",
    "SnapshotInfo",
    "VerifyResult",
    "GCResult",
    "SnaplibError",
    "InvalidRepository",
    "WrongKey",
    "SnapshotNotFound",
    "SnapshotIncomplete",
    "CorruptedPayload",
    "GarbageCollectionBlocked",
]
