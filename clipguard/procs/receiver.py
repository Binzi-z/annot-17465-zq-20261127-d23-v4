"""低敏接收端进程：从不主动推送，只显式拉取，并记录精确字节账本。

输入：stdin 上的一个 JSON 场景（guard/checker 端口 + 动作序列）。
输出：stdout 最后一行打印 ``LEDGER <json>``，账本逐字节记录每次
拉取到的载荷（成功）或零字节拒绝（失败/失效），供编排测试断言。

动作类型：
  negotiate / paste / delayed / delayed_paste / cancel / retry
  parallel —— 动作组内所有动作由工作线程同时发起，压测线程化门禁
              （真实并发 TCP 连接，而非协程内顺序调用）。
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import sys
import threading

from ..wire import decode_payload
from .common import Addr, rpc


class Receiver:
    def __init__(self, spec: dict) -> None:
        self.guard = Addr("127.0.0.1", spec["guard_port"])
        self.checker = Addr("127.0.0.1", spec["checker_port"])
        self.item_id = spec.get("item_id", "ITEM-1")
        self.cross_level = bool(spec.get("cross_level", True))
        self.ledger: list[dict] = []
        # 允许编排器预置句柄（竞争验收中第二个进程要拿同一个旧句柄）。
        self.handles: dict[str, str] = dict(spec.get("preset_handles", {}))
        self._lock = threading.Lock()
        self._seq = 0

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _record(self, entry: dict) -> None:
        entry["seq"] = self._next_seq()
        with self._lock:
            self.ledger.append(entry)

    # ------------------------------------------------------------------
    def run_action(self, action: dict) -> dict:
        kind = action["act"]
        handler = getattr(self, f"_act_{kind}")
        return handler(action)

    def run(self, actions: list[dict]) -> list[dict]:
        for action in actions:
            if action["act"] == "parallel":
                self._run_parallel(action["actions"])
            else:
                self.run_action(action)
        return self.ledger

    def _run_parallel(self, actions: list[dict]) -> None:
        # 真实并行：每条动作一个工作线程、各自一条 TCP 连接。
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(actions)) as pool:
            futures = [pool.submit(self.run_action, a) for a in actions]
            for f in concurrent.futures.as_completed(futures):
                f.result()  # 异常会冒泡导致进程失败，符合演练预期

    # ------------------------------------------------------------------
    def _act_negotiate(self, a: dict) -> dict:
        resp = rpc(self.guard, {
            "op": "NEGOTIATE", "item_id": self.item_id,
            "requested": list(a["requested"]),
            "cross_level": a.get("cross_level", self.cross_level),
        })
        self._record({
            "action": "negotiate", "requested": list(a["requested"]),
            "ok": resp.get("ok", False),
            "selected": (resp.get("verdict") or {}).get("selected_fmt"),
            "blocking": [r["code"] for r in
                         (resp.get("verdict") or {}).get("blocking_reasons", [])]
                         if resp.get("ok") else [resp.get("error", "ERROR")],
            "byte_count": 0,  # 协商阶段永远不载荷
        })
        return resp

    def _act_paste(self, a: dict) -> dict:
        resp = rpc(self.guard, {
            "op": "COMMIT", "item_id": self.item_id,
            "requested": list(a["requested"]),
            "cross_level": a.get("cross_level", self.cross_level),
        })
        self._record_delivery("paste", a.get("requested"), resp)
        return resp

    def _act_delayed(self, a: dict) -> dict:
        resp = rpc(self.guard, {
            "op": "DELAYED_NEGOTIATE", "item_id": self.item_id,
            "target_fmt": a["target"],
            "cross_level": a.get("cross_level", self.cross_level),
        })
        entry = {"action": "delayed_negotiate", "target": a["target"],
                 "ok": resp.get("ok", False), "byte_count": 0}
        if resp.get("ok"):
            self.handles[a["as"]] = resp["handle"]
            entry["handle"] = resp["handle"]
        else:
            entry["blocking"] = [r["code"] for r in resp.get("blocking_reasons", [])] \
                or [resp.get("error", "ERROR")]
        self._record(entry)
        return resp

    def _act_delayed_paste(self, a: dict) -> dict:
        handle = self.handles.get(a["handle"], a["handle"])
        resp = rpc(self.guard, {
            "op": "DELAYED_COMMIT", "item_id": self.item_id,
            "handle": handle, "cross_level": a.get("cross_level", self.cross_level),
        })
        self._record_delivery("delayed_paste", None, resp, handle=handle)
        return resp

    def _act_cancel(self, a: dict) -> dict:
        handle = self.handles.get(a["handle"], a["handle"])
        resp = rpc(self.guard, {
            "op": "CANCEL", "item_id": self.item_id, "handle": handle,
        })
        self._record({"action": "cancel", "handle": handle,
                      "ok": resp.get("ok", False), "state": resp.get("state"),
                      "byte_count": 0})
        return resp

    def _act_retry(self, a: dict) -> dict:
        """失效后重试：必须得到零字节错误响应。"""
        handle = self.handles.get(a["handle"], a["handle"])
        resp = rpc(self.guard, {
            "op": "DELAYED_COMMIT", "item_id": self.item_id,
            "handle": handle, "cross_level": a.get("cross_level", self.cross_level),
        })
        self._record_delivery("retry", None, resp, handle=handle)
        return resp

    # ------------------------------------------------------------------
    def _record_delivery(self, action: str, requested, resp: dict,
                         handle: str | None = None) -> None:
        entry: dict = {"action": action, "ok": resp.get("ok", False),
                       "byte_count": 0}
        if requested is not None:
            entry["requested"] = list(requested)
        if handle is not None:
            entry["handle"] = handle
        if resp.get("ok"):
            envelope = resp["envelope"]
            raw = decode_payload(envelope["payload_b64"])
            entry.update({
                "fmt": envelope["fmt"],
                "sha256": envelope["sha256"],
                "byte_count": len(raw),
                "payload_b64": base64.b64encode(raw).decode("ascii"),
                "revision": envelope.get("revision", resp.get("revision")),
            })
            # 第三个进程（检查器）对信封做独立复核。
            verify = rpc(self.checker, {
                "op": "ENVELOPE_VERIFY", "envelope": envelope,
                "expected_sha256": envelope["sha256"],
            })
            entry["checker_verify_ok"] = verify.get("ok", False)
        else:
            entry["error"] = resp.get("error", "ERROR")
            entry["detail"] = resp.get("detail", "")
            entry["blocking"] = [r["code"] for r in resp.get("blocking_reasons", [])]
            entry["byte_count"] = 0
        self._record(entry)


def main(argv: list[str] | None = None) -> int:
    spec = json.loads(sys.stdin.read())
    receiver = Receiver(spec)
    receiver.run(spec["actions"])
    # 单行账本，便于编排器解析；不含时间戳，重放结果确定。
    print("LEDGER " + json.dumps(receiver.ledger, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
