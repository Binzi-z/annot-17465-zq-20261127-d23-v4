"""真实本地多进程集成测试。

每个测试类启动一次完整拓扑（owner/checker/guard 三个子进程），
接收端按场景再拉起一个或两个子进程；全部通信走 127.0.0.1 回环。
运行：python -m unittest tests.test_integration -v
"""

import unittest

from clipguard.fragments import Fragment, build_training_item
from clipguard.harness import (
    issue_delayed,
    owner_put,
    run_receiver,
    run_two_receivers_contending,
    start_topology,
    stop_topology,
)
from clipguard.policy import Format
from clipguard.procs.common import fragment_to_dict, rpc
from clipguard.wire import fingerprint


class ProcessTopologyTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.topo = start_topology()

    @classmethod
    def tearDownClass(cls) -> None:
        stop_topology(cls.topo)

    def setUp(self) -> None:
        # 每个测试前恢复标准来源对象，杜绝修订号/句柄跨用例串扰。
        resp = rpc(self.topo.owner, {"op": "RESET"})
        self.assertTrue(resp["ok"], resp)


class NegotiationAndPasteTests(ProcessTopologyTestBase):
    def test_negotiation_never_carries_payload_bytes(self) -> None:
        # “不允许先向接收端试发”：协商响应的任何层级都不得出现载荷。
        ledger = run_receiver(self.topo, [
            {"act": "negotiate", "requested": [Format.TEXT, Format.RTF]},
            {"act": "negotiate", "requested": [Format.METADATA, Format.FILEPATH]},
        ])
        for entry in ledger:
            self.assertEqual(entry["byte_count"], 0)
            self.assertNotIn("payload_b64", entry)
            self.assertNotIn("sha256", entry)

    def test_parallel_pastes_yield_identical_exact_bytes(self) -> None:
        expected = build_training_item().get(Format.TEXT).canonical()
        ledger = run_receiver(self.topo, [
            {"act": "parallel", "actions": [
                {"act": "paste", "requested": [Format.TEXT]},
                {"act": "paste", "requested": [Format.TEXT]},
                {"act": "paste", "requested": [Format.RTF, Format.TEXT]},
            ]},
        ])
        self.assertEqual(len(ledger), 3)
        for entry in ledger:
            self.assertTrue(entry["ok"])
            self.assertEqual(entry["fmt"], Format.TEXT)
            self.assertEqual(entry["sha256"], fingerprint(expected))
            self.assertTrue(entry["checker_verify_ok"])

    def test_sensitive_request_denied_with_minimal_reason_and_zero_bytes(self) -> None:
        ledger = run_receiver(self.topo, [
            {"act": "paste", "requested": [Format.METADATA]},
            {"act": "paste", "requested": [Format.FILEPATH]},
            {"act": "paste", "requested": [Format.RTF, Format.ICON]},
        ])
        for entry in ledger:
            self.assertFalse(entry["ok"])
            self.assertEqual(entry["byte_count"], 0)
            self.assertEqual(entry["error"], "NOT_DELIVERABLE")


class DelayedHandleTests(ProcessTopologyTestBase):
    def test_cancelled_delayed_callback_emits_zero_bytes(self) -> None:
        ledger = run_receiver(self.topo, [
            {"act": "delayed", "as": "h", "target": Format.TEXT},
            {"act": "cancel", "handle": "h"},
            {"act": "delayed_paste", "handle": "h"},
            {"act": "retry", "handle": "h"},
        ])
        self.assertTrue(ledger[0]["ok"])
        self.assertEqual(ledger[1]["state"], "CANCELLED")
        for entry in ledger[2:]:
            self.assertFalse(entry["ok"])
            self.assertEqual(entry["byte_count"], 0)
            self.assertEqual(entry["error"], "HANDLE_DEAD")

    def test_live_handle_renders_then_retry_replays_same_bytes(self) -> None:
        from clipguard.conversions import ConversionGraph
        item = build_training_item()
        expected = ConversionGraph().edge(Format.DELAYED, Format.TEXT).apply(
            item.get(Format.DELAYED)).canonical()
        ledger = run_receiver(self.topo, [
            {"act": "delayed", "as": "h", "target": Format.TEXT},
            {"act": "delayed_paste", "handle": "h"},
            {"act": "retry", "handle": "h"},
        ])
        for entry in ledger[1:]:
            self.assertTrue(entry["ok"], entry)
            self.assertEqual(entry["sha256"], fingerprint(expected))

    def test_revoked_handle_retry_is_dead_and_fresh_paste_still_safe(self) -> None:
        issued = issue_delayed(self.topo, Format.TEXT)
        handle = issued["handle"]
        updated = Fragment.synthetic("ITEM-1", Format.TEXT,
                                     fields={"charset": "utf-8"})
        resp = owner_put(self.topo, fragment_to_dict(updated))
        updated = updated.with_revision(resp["revision"])
        ledger = run_receiver(self.topo, [
            {"act": "retry", "handle": "old"},
            {"act": "paste", "requested": [Format.TEXT]},
        ], preset_handles={"old": handle})
        self.assertFalse(ledger[0]["ok"])
        self.assertEqual(ledger[0]["byte_count"], 0)
        self.assertEqual(ledger[0]["error"], "HANDLE_DEAD")
        self.assertTrue(ledger[1]["ok"])
        self.assertEqual(ledger[1]["sha256"], fingerprint(updated.canonical()))

    def test_delayed_rtf_negotiation_refused_upfront(self) -> None:
        # 嵌套替代：DELAYED->RTF 会引入 source_path，谈判期即拒、不发句柄。
        ledger = run_receiver(self.topo, [
            {"act": "delayed", "as": "bad", "target": Format.RTF},
        ])
        self.assertFalse(ledger[0]["ok"])
        self.assertEqual(ledger[0]["byte_count"], 0)


class TwoReceiverContentionTests(ProcessTopologyTestBase):
    def test_two_real_processes_compete_for_revoked_request_zero_leak(self) -> None:
        issued = issue_delayed(self.topo, Format.TEXT)
        handle = issued["handle"]
        owner_put(self.topo, fragment_to_dict(
            Fragment.synthetic("ITEM-1", Format.TEXT, fields={"charset": "utf-8"})))
        actions = [
            {"act": "retry", "handle": "shared"},
            {"act": "retry", "handle": "shared"},
        ]
        ledger_a, ledger_b = run_two_receivers_contending(
            self.topo, actions, preset_handles={"shared": handle})
        for ledger in (ledger_a, ledger_b):
            self.assertEqual(len(ledger), 2)
            for entry in ledger:
                self.assertEqual(entry["byte_count"], 0)
                self.assertEqual(entry["error"], "HANDLE_DEAD")
                self.assertNotIn("sha256", entry)
        total = sum(e["byte_count"] for e in ledger_a + ledger_b)
        self.assertEqual(total, 0)

    def test_nested_substitution_and_failure_replay_in_one_process(self) -> None:
        issued = issue_delayed(self.topo, Format.TEXT)
        handle = issued["handle"]
        owner_put(self.topo, fragment_to_dict(
            Fragment.synthetic("ITEM-1", Format.TEXT, fields={"charset": "utf-8"})))
        ledger = run_receiver(self.topo, [
            {"act": "delayed", "as": "rtf", "target": Format.RTF},  # 嵌套替代被拒
            {"act": "paste", "requested": [Format.TEXT]},            # 干净 TEXT 可交付
            {"act": "retry", "handle": "dead"},                      # 失效回放零字节
        ], preset_handles={"dead": handle})
        self.assertFalse(ledger[0]["ok"])
        self.assertTrue(ledger[1]["ok"])
        self.assertFalse(ledger[2]["ok"])
        self.assertEqual(ledger[2]["error"], "HANDLE_DEAD")
        self.assertEqual(ledger[2]["byte_count"], 0)


if __name__ == "__main__":
    unittest.main()
