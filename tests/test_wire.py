"""线协议测试：帧往返、指纹、信封、跨进程快照序列化。"""

import json
import socket
import socketserver
import threading
import unittest

from clipguard.fragments import build_training_item
from clipguard.policy import Format
from clipguard.procs.common import (
    fragment_from_dict,
    fragment_to_dict,
    item_from_snapshot,
    item_to_snapshot,
)
from clipguard.wire import (
    WIRE_MAGIC,
    decode_payload,
    encode_envelope,
    fingerprint,
    fragment_envelope,
    recv_envelope,
    send_envelope,
)


class WireTests(unittest.TestCase):
    def test_envelope_roundtrip_on_real_loopback_socket(self) -> None:
        received: list[dict] = []

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                received.append(recv_envelope(self.request))
                send_envelope(self.request, {"echo": True})

        server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                payload = encode_envelope({"a": 1, "b": [2, 3]})
                self.assertTrue(payload.startswith(WIRE_MAGIC))
                sock.sendall(payload)
                reply = recv_envelope(sock)
                self.assertEqual(reply, {"echo": True})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(received[0], {"a": 1, "b": [2, 3]})

    def test_fingerprint_stable_and_payload_b64_roundtrip(self) -> None:
        data = b"deterministic-bytes"
        self.assertEqual(fingerprint(data), fingerprint(data))
        self.assertEqual(len(fingerprint(data)), 64)
        self.assertEqual(decode_payload(
            __import__("base64").b64encode(data).decode()), data)

    def test_fragment_envelope_carries_canonical_bytes(self) -> None:
        item = build_training_item()
        env = fragment_envelope("DELIVER", item.get(Format.TEXT))
        raw = decode_payload(env["payload_b64"])
        self.assertEqual(env["sha256"], fingerprint(raw))
        self.assertEqual(raw, item.get(Format.TEXT).canonical())
        # 信封 JSON 可排序键序列化，重放确定。
        self.assertEqual(
            json.dumps(env, sort_keys=True),
            json.dumps(json.loads(json.dumps(env, sort_keys=True)), sort_keys=True),
        )

    def test_snapshot_crosses_process_boundary_losslessly(self) -> None:
        item = build_training_item()
        snapshot = item_to_snapshot(item)
        restored = item_from_snapshot(json.loads(json.dumps(snapshot)))
        self.assertEqual(restored.revision, item.revision)
        for fmt in Format.ALL:
            self.assertEqual(
                restored.get(fmt).canonical(), item.get(fmt).canonical()
            )

    def test_fragment_dict_roundtrip_keeps_display_lie(self) -> None:
        item = build_training_item()
        lie = item.get(Format.TEXT)
        from dataclasses import replace
        lie = replace(lie, display_name=Format.ICON)
        restored = fragment_from_dict(json.loads(json.dumps(fragment_to_dict(lie))))
        self.assertEqual(restored.display_name, Format.ICON)
        self.assertEqual(restored.fmt, Format.TEXT)  # 权威格式不被显示名改变
        self.assertEqual(restored.canonical(), lie.canonical())


if __name__ == "__main__":
    unittest.main()
