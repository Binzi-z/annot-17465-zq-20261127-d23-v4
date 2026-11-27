"""真实本地进程的公共设施：回环 TCP 服务框架、RPC、快照序列化。

所有通信只在 127.0.0.1 回环上进行；序列化只传合成分片，
任何地址都不指向真实网络对端。
"""

from __future__ import annotations

import socket
import socketserver
from dataclasses import dataclass
from typing import Any

from ..fragments import ClipItem, Fragment
from ..policy import HANDLE_PREFIX
from ..wire import decode_payload, encode_payload, recv_envelope, send_envelope


# ----------------------------------------------------------------------
# 分片 / 来源对象的纯字典序列化（跨进程边界的唯一表示）
# ----------------------------------------------------------------------

def fragment_to_dict(frag: Fragment) -> dict[str, Any]:
    return {
        "fmt": frag.fmt,
        "payload_b64": encode_payload(frag.payload),
        "fields": [list(pair) for pair in frag.fields],
        "origin": frag.origin,
        "revision": frag.revision,
        "delayed": frag.delayed,
        "display_name": frag.display_name,
    }


def fragment_from_dict(data: dict[str, Any]) -> Fragment:
    return Fragment(
        fmt=data["fmt"],
        payload=decode_payload(data["payload_b64"]),
        fields=tuple((k, v) for k, v in data["fields"]),
        origin=data["origin"],
        revision=data["revision"],
        delayed=data["delayed"],
        display_name=data["display_name"],
    )


def item_to_snapshot(item: ClipItem) -> dict[str, Any]:
    return {
        "item_id": item.item_id,
        "revision": item.revision,
        "fragments": {fmt: fragment_to_dict(f) for fmt, f in item.fragments.items()},
        "handles": dict(item.delayed_handles),
    }


def item_from_snapshot(data: dict[str, Any]) -> ClipItem:
    item = ClipItem(item_id=data["item_id"])
    item.revision = data["revision"]
    item.fragments = {
        fmt: fragment_from_dict(f) for fmt, f in data["fragments"].items()
    }
    item.delayed_handles = dict(data["handles"])
    return item


# ----------------------------------------------------------------------
# RPC 客户端（每次调用一个短连接，避免跨线程共享套接字）
# ----------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Addr:
    host: str
    port: int


def rpc(addr: Addr, request: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    with socket.create_connection((addr.host, addr.port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        send_envelope(sock, request)
        return recv_envelope(sock)


# ----------------------------------------------------------------------
# 线程化回环服务
# ----------------------------------------------------------------------

class _ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _BaseHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(15.0)
        try:
            req = recv_envelope(self.request)
            resp = self.server.dispatch(req)  # type: ignore[attr-defined]
            send_envelope(self.request, resp)
        except (ConnectionError, OSError, ValueError) as exc:
            try:
                send_envelope(self.request, {"ok": False, "error": "PROTOCOL_ERROR",
                                             "detail": str(exc)})
            except OSError:
                pass


def run_server(bind_port: int, dispatch, ready_marker: bool = True) -> _ThreadedServer:
    server = _ThreadedServer(("127.0.0.1", bind_port), _BaseHandler)
    server.dispatch = dispatch  # type: ignore[attr-defined]
    if ready_marker:
        print(f"READY {server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return server


def new_handle_id(item_id: str, counter: int) -> str:
    """确定性句柄 id：固定前缀 + 来源 id + 单调计数，无随机源。"""
    return f"{HANDLE_PREFIX}{item_id}-{counter:04d}"
