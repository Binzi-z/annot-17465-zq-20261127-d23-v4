"""回环 TCP 线协议：4 字节大端长度前缀 + UTF-8 JSON 信封。

载荷字节以 base64 内嵌；另附 sha256 指纹，供独立检查器与接收端
断言“低敏侧收到的精确字节”。全部为确定性编码，无时间戳/随机数。
"""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
from typing import Any

from .policy import WIRE_MAGIC

_LEN = struct.Struct(">I")
_MAX_FRAME = 1 << 22  # 4 MiB，演练数据远小于此


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_envelope(obj: dict[str, Any]) -> bytes:
    body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return WIRE_MAGIC + _LEN.pack(len(body)) + body


def _recv_exact(sock: socket.socket, n: int) -> bytearray:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("对端关闭了连接（帧不完整）")
        buf.extend(chunk)
    return buf


def send_envelope(sock: socket.socket, obj: dict[str, Any]) -> None:
    sock.sendall(encode_envelope(obj))


def recv_envelope(sock: socket.socket) -> dict[str, Any]:
    magic = _recv_exact(sock, len(WIRE_MAGIC))
    if bytes(magic) != WIRE_MAGIC:
        raise ValueError(f"线协议魔数不匹配：{magic!r}")
    (length,) = _LEN.unpack(bytes(_recv_exact(sock, 4)))
    if length > _MAX_FRAME:
        raise ValueError(f"帧长度 {length} 超过上限 {_MAX_FRAME}")
    body = bytes(_recv_exact(sock, length))
    return json.loads(body.decode("utf-8"))


def encode_payload(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_payload(b64: str) -> bytes:
    return base64.b64decode(b64.encode("ascii"))


def fragment_envelope(kind: str, frag, **extra: Any) -> dict[str, Any]:
    """构造携带分片规范字节与指纹的信封。"""
    raw = frag.canonical()
    env = {
        "kind": kind,
        "fmt": frag.fmt,
        "origin": frag.origin,
        "revision": frag.revision,
        "payload_b64": encode_payload(raw),
        "sha256": fingerprint(raw),
    }
    env.update(extra)
    return env
