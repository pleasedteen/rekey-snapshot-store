"""纯标准库实现的 AEAD 加密原语。

环境中没有第三方加密库（cryptography / pycryptodome / pynacl 均不可用），
因此采用经过公开分析的构造：

* 流密码：CTR 模式，每块密钥流 = HMAC-SHA512(data_key, nonce || counter)，
  输出 64 字节/块；计数器固定 16 字节大端。每次加密使用全新的 16 字节
  随机 nonce，nonce 与数据密钥一一对应，不存在 nonce 复用。
* 认证：Encrypt-then-MAC，tag = HMAC-SHA256(mac_key, nonce || ciphertext || aad)。
  AAD 绑定数据块身份（chunk id、版本 id 等），防止密文被搬运到别处重放。
* 密钥分离：data_key / mac_key 由同一把 DEK 经 HKDF-SHA256 以不同 info 派生。

所有底层原语（hmac、hashlib）在 CPython 中均为 C 实现，吞吐足够本地快照使用。
"""

from __future__ import annotations

import hashlib
import hmac
import os

BLOCK = 64   # 密钥流块长度：SHA-512 输出
NONCE_LEN = 16
KEY_LEN = 32
TAG_LEN = 32


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def hkdf(ikm: bytes, length: int, *, info: bytes = b"", salt: bytes = b"") -> bytes:
    """RFC 5869 HKDF-SHA256。"""
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    previous = b""
    i = 1
    while len(okm) < length:
        previous = hmac.new(
            prk, previous + info + bytes([i]), hashlib.sha256
        ).digest()
        okm.extend(previous)
        i += 1
    return bytes(okm[:length])


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _derive_pair(dek: bytes) -> tuple[bytes, bytes]:
    data_key = hkdf(dek, KEY_LEN, info=b"snaplib/stream/v1/data")
    mac_key = hkdf(dek, KEY_LEN, info=b"snaplib/stream/v1/mac")
    return data_key, mac_key


def _keystream(data_key: bytes, nonce: bytes, length: int) -> bytes:
    """CTR 密钥流：HMAC-SHA512(data_key, nonce || counter)。"""
    out = bytearray()
    counter = 0
    base = hmac.new(data_key, None, hashlib.sha512)
    while len(out) < length:
        h = base.copy()
        h.update(nonce + counter.to_bytes(16, "big"))
        out.extend(h.digest())
        counter += 1
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def seal(dek: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """加密并认证，返回 nonce || ciphertext || tag。"""
    nonce = random_bytes(NONCE_LEN)
    data_key, mac_key = _derive_pair(dek)
    ciphertext = _xor(plaintext, _keystream(data_key, nonce, len(plaintext)))
    tag = hmac.new(mac_key, nonce + ciphertext + aad, hashlib.sha256).digest()
    return nonce + ciphertext + tag


def open_sealed(dek: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """验证并解密 seal() 的产物；认证失败抛 ValueError。"""
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise ValueError("密文长度不合法")
    nonce = blob[:NONCE_LEN]
    tag = blob[-TAG_LEN:]
    ciphertext = blob[NONCE_LEN:-TAG_LEN]
    data_key, mac_key = _derive_pair(dek)
    expected = hmac.new(
        mac_key, nonce + ciphertext + aad, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("认证标签不匹配：密钥错误或数据载荷已损坏")
    return _xor(ciphertext, _keystream(data_key, nonce, len(ciphertext)))


def wrap_key(kek: bytes, dek: bytes, *, key_id: str) -> bytes:
    """用主密钥 KEK 包装清单 DEK，AAD 绑定密钥代次。"""
    return seal(kek, dek, aad=f"snaplib/wrap/{key_id}".encode())


def unwrap_key(kek: bytes, wrapped: bytes, *, key_id: str) -> bytes:
    return open_sealed(kek, wrapped, aad=f"snaplib/wrap/{key_id}".encode())


def derive_verifier(kek: bytes) -> bytes:
    """由 KEK 派生可公开存储的校验值（不泄露 KEK 本身）。"""
    return hkdf(kek, KEY_LEN, info=b"snaplib/kek-verifier/v1")
