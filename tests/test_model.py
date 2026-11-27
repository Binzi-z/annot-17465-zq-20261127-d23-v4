"""独立小模型测试：64 组合全枚举、FSM 吸收态、失效回放与嵌套替代。"""

import unittest

from clipguard.checker import IndependentChecker
from clipguard.fragments import build_training_item
from clipguard.model import (
    EMITS_BYTES,
    LEGAL_TRANSITIONS,
    MiniModel,
    ST_CANCELLED,
    ST_ISSUED,
    ST_LIVE,
    ST_REVOKED,
)
from clipguard.planner import GuardPlanner
from clipguard.policy import Format


class MiniModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = MiniModel()
        self.item = build_training_item()

    def test_enumerates_all_64_combinations(self) -> None:
        combos = self.model.all_request_combinations()
        self.assertEqual(len(combos), 64)  # 2^6，含空组合
        self.assertEqual(combos[0], ())
        self.assertEqual(len(set(combos)), 64)

    def test_three_implementations_agree_on_all_combinations(self) -> None:
        planner = GuardPlanner()
        checker = IndependentChecker()
        for combo in self.model.all_request_combinations(include_empty=False):
            pred = self.model.predict_combination(self.item, combo)
            verdict = planner.plan(self.item, list(combo))
            independent = checker.independent_verdict(self.item, combo)
            self.assertEqual(
                pred["predicted_selected"], verdict.selected_fmt, combo
            )
            self.assertEqual(
                verdict.selected_fmt, independent["selected"], combo
            )
            self.assertEqual(
                pred["deliverable"], verdict.deliverable, combo
            )

    def test_only_text_containing_combos_deliver(self) -> None:
        for row in self.model.enumerate_predictions(self.item):
            if row["deliverable"]:
                self.assertIn(Format.TEXT, row["combo"])
                self.assertEqual(row["predicted_selected"], Format.TEXT)

    def test_fsm_absorbing_states_emit_nothing(self) -> None:
        table = self.model.fsm_closure()
        for absorbing in (ST_CANCELLED, ST_REVOKED, "EXPIRED"):
            self.assertEqual(set(table[absorbing].values()), {False})
            self.assertEqual(LEGAL_TRANSITIONS[absorbing], frozenset())

    def test_only_issued_to_live_emits_bytes(self) -> None:
        emitting = {(s, d) for (s, d), ok in EMITS_BYTES.items() if ok}
        self.assertEqual(emitting, {(ST_ISSUED, ST_LIVE)})

    def test_cancel_then_replay_emits_zero(self) -> None:
        report = self.model.replay_after_failure([
            (ST_ISSUED, ST_CANCELLED),
        ])
        self.assertTrue(report["valid"])
        self.assertFalse(report["retry_would_emit"])
        self.assertEqual(report["bytes_emitted"], 0)

    def test_revoke_then_illegal_replay_is_rejected(self) -> None:
        # 失效后试图让句柄“复活”到 LIVE：非法迁移。
        report = self.model.replay_after_failure([
            (ST_ISSUED, ST_REVOKED),
            (ST_REVOKED, ST_LIVE),
        ])
        self.assertFalse(report["valid"])
        self.assertFalse(report["retry_would_emit"])

    def test_live_render_emits_once_then_revoke_blocks(self) -> None:
        report = self.model.replay_after_failure([
            (ST_ISSUED, ST_LIVE),
            (ST_LIVE, ST_REVOKED),
        ])
        self.assertEqual(report["bytes_emitted"], 1)
        self.assertFalse(report["retry_would_emit"])

    def test_nested_substitution_layer_decisions(self) -> None:
        trace = self.model.nested_substitution_trace(self.item)
        self.assertIn("source_path", trace["layer_1_rtf"]["blocked"])
        self.assertFalse(trace["layer_1_rtf"]["deliverable_cross_level"])
        self.assertTrue(trace["layer_2_text"]["deliverable_cross_level"])
        self.assertEqual(trace["layer_2_text"]["blocked"], [])


if __name__ == "__main__":
    unittest.main()
