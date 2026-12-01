"""快照库自定义异常。"""


class SnaplibError(Exception):
    """所有快照库异常的基类。"""


class RepositoryNotFound(SnaplibError):
    """仓库不存在或尚未初始化。"""


class InvalidRepository(SnaplibError):
    """仓库结构损坏或处于无法识别的状态。"""


class WrongKey(SnaplibError):
    """提供的密钥无法通过仓库校验，或解不开目标数据。"""


class SnapshotNotFound(SnaplibError):
    """请求的快照版本不存在（可能已被删除）。"""


class CorruptedPayload(SnaplibError):
    """加密数据载荷损坏（认证失败或摘要不匹配）。"""

    def __init__(self, message, *, chunk_id=None, path=None):
        super().__init__(message)
        self.chunk_id = chunk_id
        self.path = path


class SnapshotIncomplete(SnaplibError):
    """源目录读取或暂存失败，快照未提交（仓库中不会出现该版本）。"""


class GarbageCollectionBlocked(SnaplibError):
    """存在无法读取的清单，GC 为避免误删而中止。"""


class RotationInProgress(SnaplibError):
    """检测到未完成的换钥流程且无法自动收尾。"""
