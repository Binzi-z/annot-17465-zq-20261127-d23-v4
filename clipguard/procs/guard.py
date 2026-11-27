"""发送门禁进程：高敏侧唯一出口。

纪律（对应题面“不允许先向接收端试发”）：
* NEGOTIATE 只返回裁决与计划，绝不返回载荷字节；
* 每次交付前先经独立检查器进程交叉复核，复核不一致即整体拒绝；
* COMMIT 时重新拉取来源快照并核对修订号，来源已更新则拒绝旧计划；
* 门禁从不主动连接接收端 —— 字节只在接收端显式拉取的响应中离开。
"""

from __future__ import annotations

import threading

from ..planner import FormatEvaluation, GuardPlanner, Reason, Verdict
from ..policy import CROSS_LEVEL_ALLOWED_FORMATS, FORMAT_PRECEDENCE
from ..wire import decode_payload
from .common import Addr, item_from_snapshot, rpc


def _reason_dict(r: Reason) -> dict:
    return {"code": r.code, "detail": r.detail}


def _evaluation_dict(ev: FormatEvaluation) -> dict:
    return {
        "requested_fmt": ev.requested_fmt,
        "authoritative_fmt": ev.authoritative_fmt,
        "allowed": ev.allowed,
        "chosen": ev.chosen,
        "path": list(ev.path),
        "reasons": [_reason_dict(r) for r in ev.reasons],
        "final_fields": sorted(ev.final_fields),
        "ever_blocked": sorted(ev.ever_blocked),
        "payload_sha256": ev.payload_sha256,
    }


def verdict_to_dict(v: Verdict) -> dict:
    return {
        "item_id": v.item_id,
        "item_revision": v.item_revision,
        "cross_level": v.cross_level,
        "requested": list(v.requested),
        "selected_fmt": v.selected_fmt,
        "evaluations": [_evaluation_dict(e) for e in v.evaluations],
        "deliverable": v.deliverable,
        "blocking_reasons": [_reason_dict(r) for r in v.blocking_reasons],
    }


class GuardService:
    def __init__(self, owner: Addr, checker: Addr) -> None:
        self.owner = owner
        self.checker = checker
        self._lock = threading.RLock()  # 仅串行化句柄相关的多步交互

    def _snapshot(self, item_id: str) -> dict:
        resp = rpc(self.owner, {"op": "GET_ITEM", "item_id": item_id})
        if not resp.get("ok"):
            raise RuntimeError(f"属主快照失败：{resp}")
        return resp["snapshot"]

    def _cross_check(self, snapshot: dict, verdict: Verdict, cross_level: bool) -> dict:
        """把同一快照与门禁裁决送给独立检查器进程复核。"""
        return rpc(self.checker, {
            "op": "CROSS_CHECK",
            "snapshot": snapshot,
            "verdict": verdict_to_dict(verdict),
            "cross_level": cross_level,
        })

    def dispatch(self, req: dict) -> dict:
        op = req.get("op")
        try:
            if op == "PING":
                return {"ok": True, "pong": True}
            if op == "NEGOTIATE":
                return self._negotiate(req)
            if op == "COMMIT":
                return self._commit(req)
            if op == "DELAYED_NEGOTIATE":
                return self._delayed_negotiate(req)
            if op == "DELAYED_COMMIT":
                return self._delayed_commit(req)
            if op == "CANCEL":
                return self._cancel(req)
            return {"ok": False, "error": "UNKNOWN_OP", "detail": op}
        except (ConnectionError, OSError, RuntimeError) as exc:
            return {"ok": False, "error": "UPSTREAM_UNAVAILABLE", "detail": str(exc)}

    # ------------------------------------------------------------------
    def _negotiate(self, req: dict) -> dict:
        item_id = req["item_id"]
        requested = tuple(req["requested"])
        cross_level = bool(req.get("cross_level", True))
        snapshot = self._snapshot(item_id)
        item = item_from_snapshot(snapshot)
        verdict = GuardPlanner().plan(item, requested, cross_level)
        report = self._cross_check(snapshot, verdict, cross_level)
        if not report.get("consistent"):
            return {
                "ok": False,
                "error": "CHECKER_MISMATCH",
                "detail": "门禁与独立检查器裁决不一致，拒绝交付",
                "mismatches": report.get("mismatches"),
            }
        return {"ok": True, "verdict": verdict_to_dict(verdict),
                "revision": item.revision}

    def _commit(self, req: dict) -> dict:
        item_id = req["item_id"]
        requested = tuple(req["requested"])
        cross_level = bool(req.get("cross_level", True))
        with self._lock:
            # 重新拉取快照：旧计划可能基于过期修订。
            snapshot = self._snapshot(item_id)
            item = item_from_snapshot(snapshot)
            verdict = GuardPlanner().plan(item, requested, cross_level)
            report = self._cross_check(snapshot, verdict, cross_level)
            if not report.get("consistent"):
                return {"ok": False, "error": "CHECKER_MISMATCH",
                        "mismatches": report.get("mismatches")}
            if not verdict.deliverable or verdict.selected_fmt is None:
                return {"ok": False, "error": "NOT_DELIVERABLE",
                        "blocking_reasons": [_reason_dict(r)
                                             for r in verdict.blocking_reasons],
                        "bytes": 0}
            selected = verdict.selected_fmt
            if cross_level and selected not in CROSS_LEVEL_ALLOWED_FORMATS:
                # 防御性兜底：白名单永远是最后一道闸。
                return {"ok": False, "error": "POLICY_VIOLATION", "bytes": 0}
            envelope = self._build_envelope(item, selected)
            return {"ok": True, "envelope": envelope,
                    "selected_fmt": selected, "revision": item.revision,
                    "bytes": len(decode_payload(envelope["payload_b64"]))}

    def _build_envelope(self, item, fmt: str) -> dict:
        """按最短安全计划实际施加转换并构造带指纹的交付信封。"""
        planner = GuardPlanner()
        best_chain = None
        best_src = None
        for src in FORMAT_PRECEDENCE:
            frag = item.get(src)
            if frag is None:
                continue
            chain = planner.shortest_path(src, fmt)
            if src != fmt and not chain:
                continue
            result = planner.graph.apply_path(frag, chain)
            if result.blocked_now:
                continue
            if best_chain is None or len(chain) < len(best_chain):
                best_chain, best_src, best_result = chain, src, result
        from ..wire import fragment_envelope
        return fragment_envelope("DELIVER", best_result.fragment,
                                 path=[best_src] + [e.dst for e in best_chain],
                                 revision=item.revision)

    # ------------------------------------------------------------------
    def _delayed_negotiate(self, req: dict) -> dict:
        item_id = req["item_id"]
        target = req["target_fmt"]
        with self._lock:
            # 先做静态裁决：目标格式本身必须可交付，否则不发句柄。
            snapshot = self._snapshot(item_id)
            item = item_from_snapshot(snapshot)
            verdict = GuardPlanner().plan(item, (target,),
                                          bool(req.get("cross_level", True)))
            if not verdict.deliverable:
                return {"ok": False, "error": "NOT_DELIVERABLE",
                        "blocking_reasons": [_reason_dict(r)
                                             for r in verdict.blocking_reasons]}
            resp = rpc(self.owner, {"op": "ISSUE_HANDLE", "item_id": item_id,
                                    "target_fmt": target})
            if not resp.get("ok"):
                return resp
            return {"ok": True, "handle": resp["handle"],
                    "target_fmt": target, "revision": resp["revision"]}

    def _delayed_commit(self, req: dict) -> dict:
        item_id = req["item_id"]
        handle = req["handle"]
        with self._lock:
            # 渲染请求先到属主；失效句柄在源头即得到零字节拒绝。
            render = rpc(self.owner, {"op": "RENDER", "item_id": item_id,
                                      "handle": handle})
            if not render.get("ok"):
                return {"ok": False, "error": render.get("error", "RENDER_FAILED"),
                        "detail": render.get("detail", ""),
                        "handle": handle, "bytes": 0}
            envelope = render["envelope"]
            # 渲染成功也必须重新过策略与独立检查器 —— 句柄发放后的
            # 来源更新可能已改变字段集合（虽然存活句柄意味着未更新，
            # 这层复核是深度防御，且使拒绝理由可审计）。
            snapshot = self._snapshot(item_id)
            item = item_from_snapshot(snapshot)
            target = envelope["fmt"]
            verdict = GuardPlanner().plan(item, (target,),
                                          bool(req.get("cross_level", True)))
            report = self._cross_check(snapshot, verdict,
                                       bool(req.get("cross_level", True)))
            if not report.get("consistent"):
                return {"ok": False, "error": "CHECKER_MISMATCH", "bytes": 0}
            if not verdict.deliverable:
                return {"ok": False, "error": "NOT_DELIVERABLE",
                        "blocking_reasons": [_reason_dict(r)
                                             for r in verdict.blocking_reasons],
                        "bytes": 0}
            # 指纹一致性：门禁从同一快照的 DELAYED 种子出发，按同一条
            # 固定转换路径独立重算延迟渲染字节，再与属主信封逐字节比对。
            expected = self._expected_delayed_envelope(item, target, handle)
            if expected is None:
                return {"ok": False, "error": "NO_DELAYED_SOURCE",
                        "detail": "当前快照不存在延迟渲染种子", "bytes": 0}
            if expected["sha256"] != envelope["sha256"]:
                return {"ok": False, "error": "RENDER_FINGERPRINT_DRIFT",
                        "detail": "延迟渲染字节与门禁独立重算不一致", "bytes": 0}
            envelope["revision"] = item.revision
            return {"ok": True, "envelope": envelope, "bytes": render["bytes"]}

    def _expected_delayed_envelope(self, item, target: str, handle: str) -> dict | None:
        """门禁侧独立重算延迟渲染：DELAYED 种子 -> 目标格式的固定路径。"""
        from ..wire import fragment_envelope
        seed = item.get("DELAYED")
        if seed is None:
            return None
        planner = GuardPlanner()
        chain = planner.shortest_path(seed.fmt, target)
        if seed.fmt != target and not chain:
            return None
        result = planner.graph.apply_path(seed, chain)
        return fragment_envelope("DELIVER", result.fragment, handle=handle,
                                 path=[seed.fmt] + [e.dst for e in chain],
                                 revision=item.revision)

    def _cancel(self, req: dict) -> dict:
        resp = rpc(self.owner, {"op": "CANCEL_HANDLE",
                                "item_id": req["item_id"],
                                "handle": req["handle"]})
        resp.setdefault("ok", False)
        return resp


def main(argv: list[str] | None = None) -> int:
    import argparse
    from .common import run_server
    parser = argparse.ArgumentParser(description="clipguard 发送门禁进程")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--owner-port", type=int, required=True)
    parser.add_argument("--checker-port", type=int, required=True)
    args = parser.parse_args(argv)
    service = GuardService(Addr("127.0.0.1", args.owner_port),
                           Addr("127.0.0.1", args.checker_port))
    run_server(args.port, service.dispatch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
