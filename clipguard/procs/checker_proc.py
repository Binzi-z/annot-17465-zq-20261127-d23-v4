"""独立检查器进程：对门禁裁决做第二实现复核，并验证信封字节。

它不与属主通信，只接收“快照 + 门禁裁决字典”，用本进程内独立的
IndependentChecker 重算后逐项比对。另提供 ENVELOPE_VERIFY 操作，
让接收端可以把收到的信封与期望指纹交给第三个进程再核一次。
"""

from __future__ import annotations

from ..checker import IndependentChecker
from ..planner import FormatEvaluation, Reason, Verdict
from ..wire import decode_payload, fingerprint
from .common import item_from_snapshot, run_server


def _verdict_from_dict(data: dict) -> Verdict:
    return Verdict(
        item_id=data["item_id"],
        item_revision=data["item_revision"],
        cross_level=data["cross_level"],
        requested=tuple(data["requested"]),
        selected_fmt=data["selected_fmt"],
        evaluations=tuple(
            FormatEvaluation(
                requested_fmt=e["requested_fmt"],
                authoritative_fmt=e["authoritative_fmt"],
                allowed=e["allowed"],
                chosen=e["chosen"],
                path=tuple(e["path"]),
                reasons=tuple(Reason(r["code"], r["detail"]) for r in e["reasons"]),
                final_fields=frozenset(e["final_fields"]),
                ever_blocked=frozenset(e["ever_blocked"]),
                payload_sha256=e["payload_sha256"],
            )
            for e in data["evaluations"]
        ),
        deliverable=data["deliverable"],
    )


class CheckerService:
    def __init__(self) -> None:
        self.checker = IndependentChecker()

    def dispatch(self, req: dict) -> dict:
        op = req.get("op")
        if op == "PING":
            return {"ok": True, "pong": True}
        if op == "CROSS_CHECK":
            try:
                item = item_from_snapshot(req["snapshot"])
                verdict = _verdict_from_dict(req["verdict"])
                report = self.checker.cross_check(
                    item, verdict, bool(req.get("cross_level", True))
                )
                return {
                    "ok": True,
                    "consistent": report.consistent,
                    "mismatches": list(report.mismatches),
                    "independently_selected": report.independently_selected,
                    "independently_deliverable": report.independently_deliverable,
                }
            except (KeyError, TypeError, ValueError) as exc:
                return {"ok": False, "error": "MALFORMED_REQUEST", "detail": str(exc)}
        if op == "ENVELOPE_VERIFY":
            return self._verify_envelope(req)
        return {"ok": False, "error": "UNKNOWN_OP", "detail": op}

    def _verify_envelope(self, req: dict) -> dict:
        envelope = req["envelope"]
        raw = decode_payload(envelope["payload_b64"])
        sha_ok = envelope["sha256"] == fingerprint(raw)
        expected_sha = req.get("expected_sha256")
        match_ok = expected_sha is None or expected_sha == envelope["sha256"]
        return {
            "ok": sha_ok and match_ok,
            "sha_ok": sha_ok,
            "expected_match": match_ok,
            "actual_sha256": envelope["sha256"],
            "byte_length": len(raw),
        }


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="clipguard 独立检查器进程")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)
    service = CheckerService()
    run_server(args.port, service.dispatch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
