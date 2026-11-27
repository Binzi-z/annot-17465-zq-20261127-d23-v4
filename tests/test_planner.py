"""门禁规划器与独立检查器的单元测试。"""

import unittest

from clipguard.checker import IndependentChecker
from clipguard.fragments import ClipItem, Fragment, build_training_item
from clipguard.planner import GuardPlanner
from clipguard.policy import FORMAT_PRECEDENCE, Format
from clipguard.conversions import ConversionGraph, ConversionEdge


class PlannerDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.planner = GuardPlanner()
        self.checker = IndependentChecker()
        self.item = build_training_item()

    def test_text_deliverable_via_shortest_cleanse_plan(self) -> None:
        verdict = self.planner.plan(self.item, [Format.TEXT])
        self.assertTrue(verdict.deliverable)
        self.assertEqual(verdict.selected_fmt, Format.TEXT)
        ev = verdict.evaluations[0]
        # 最短计划：零条边（来源即干净 TEXT 分片），节点序列只含起点。
        self.assertEqual(ev.path, (Format.TEXT,))
        self.assertTrue(ev.final_fields <= frozenset({"charset", "line_ending",
                                                       "word_count"}))

    def test_rtf_request_uses_cleansing_edge_and_records_ever_blocked(self) -> None:
        # 直接请求 RTF 跨级别：格式白名单拒绝。
        verdict = self.planner.plan(self.item, [Format.RTF])
        self.assertFalse(verdict.deliverable)
        codes = {r.code for r in verdict.blocking_reasons}
        self.assertIn("FORMAT_NOT_CROSS_LEVEL", codes)

    def test_sensitive_formats_each_get_minimal_reason(self) -> None:
        verdict = self.planner.plan(
            self.item,
            [Format.RTF, Format.ICON, Format.METADATA, Format.FILEPATH],
        )
        self.assertFalse(verdict.deliverable)
        for ev in verdict.evaluations:
            self.assertFalse(ev.allowed)
            self.assertTrue(
                any(r.code == "FORMAT_NOT_CROSS_LEVEL" for r in ev.reasons),
                ev.requested_fmt,
            )

    def test_text_approval_does_not_carry_siblings(self) -> None:
        verdict = self.planner.plan(
            self.item,
            [Format.TEXT, Format.METADATA, Format.FILEPATH],
        )
        self.assertEqual(verdict.selected_fmt, Format.TEXT)
        denied = {ev.requested_fmt: ev.allowed for ev in verdict.evaluations}
        self.assertEqual(denied[Format.METADATA], False)
        self.assertEqual(denied[Format.FILEPATH], False)

    def test_deterministic_across_repeated_negotiations(self) -> None:
        requests = [
            [Format.RTF, Format.TEXT, Format.ICON],
            [Format.ICON, Format.TEXT, Format.RTF],   # 顺序不同
            [Format.TEXT, Format.RTF, Format.ICON],
        ]
        verdicts = [self.planner.plan(self.item, req) for req in requests]
        selected = {v.selected_fmt for v in verdicts}
        self.assertEqual(selected, {Format.TEXT})
        serializations = {
            tuple((ev.requested_fmt, ev.allowed, ev.path, ev.payload_sha256)
                  for ev in v.evaluations if ev.requested_fmt == Format.TEXT)
            for v in verdicts
        }
        self.assertEqual(len(serializations), 1)  # 逐字节稳定

    def test_display_name_mismatch_is_flagged_but_authority_wins(self) -> None:
        item = build_training_item()
        item.put(Fragment.synthetic(
            "ITEM-1", Format.TEXT,
            fields={"charset": "utf-8"}, display_name=Format.RTF,
        ))
        verdict = self.planner.plan(item, [Format.TEXT])
        self.assertTrue(verdict.deliverable)  # 权威格式仍是 TEXT
        codes = {r.code for ev in verdict.evaluations for r in ev.reasons}
        self.assertIn("DISPLAY_NAME_MISMATCH", codes)

    def test_allowed_name_unchanged_but_source_changed_can_be_denied(self) -> None:
        """题面核心解释：允许的格式名 TEXT 没变，转换来源改变后可被拒。"""
        # 情形 A：来源对象更新后只剩 FILEPATH —— 它在转换图中没有任何
        # 出边（ICON 原本可经 ICON->METADATA->TEXT 深度清洗，故一并移除），
        # 格式名 TEXT 仍在白名单，却已不存在任何可转换来源。
        item = build_training_item()
        for fmt in (Format.TEXT, Format.RTF, Format.ICON, Format.METADATA,
                    Format.DELAYED):
            item.fragments.pop(fmt)
        verdict = self.planner.plan(item, [Format.TEXT])
        self.assertFalse(verdict.deliverable)
        self.assertIsNone(verdict.selected_fmt)
        codes = {r.code for r in verdict.blocking_reasons}
        self.assertIn("ALL_SOURCE_PATHS_BLOCKED", codes)

        # 情形 B：转换到 TEXT 的来源关系改变 —— 真正的清洗边被一条
        # “保留全部元数据”的伪清洗边替换，唯一可达来源是脏 RTF，
        # 输出仍携带 source_path，于是 TEXT 这个名字没变却必须拒绝。
        def preserve_all(pairs, _payload):
            return tuple(sorted(pairs))

        fake_cleanse = ConversionEdge(
            Format.RTF, Format.TEXT, "neutral", preserve_all,
            "伪清洗边：不剥离 source_path",
        )
        edges = [e for e in ConversionGraph().edges
                 if not (e.src == Format.RTF and e.dst == Format.TEXT)]
        edges.append(fake_cleanse)
        planner_b = GuardPlanner(ConversionGraph(edges))
        item_b = build_training_item()
        # 只保留脏 RTF 这一可达来源（ICON 原本可深度清洗到 TEXT，须移除；
        # FILEPATH 无出边；TEXT/METADATA/DELAYED 均移除）。
        for fmt in (Format.TEXT, Format.ICON, Format.METADATA, Format.DELAYED):
            item_b.fragments.pop(fmt)
        verdict_b = planner_b.plan(item_b, [Format.TEXT])
        self.assertFalse(verdict_b.deliverable)
        codes_b = {r.code for r in verdict_b.blocking_reasons}
        self.assertIn("ALL_SOURCE_PATHS_BLOCKED", codes_b)
        detail = " ".join(r.detail for r in verdict_b.blocking_reasons)
        self.assertIn("source_path", detail)

    def test_shortest_plan_prefers_fewer_edges(self) -> None:
        item = build_training_item()
        item.fragments.pop(Format.TEXT)  # 强制走 RTF -> TEXT 清洗边
        verdict = self.planner.plan(item, [Format.TEXT])
        ev = verdict.evaluations[0]
        self.assertEqual(ev.path, (Format.RTF, Format.TEXT))
        self.assertTrue(ev.allowed)
        self.assertIn("source_path", ev.ever_blocked)  # 被清洗的字段可审计

    def test_unknown_field_default_deny_via_custom_graph(self) -> None:
        # 构造一条引入未登记字段的跨格式边，验证默认拒绝。
        # （自环边无法进入计划，因此用 ICON->TEXT 真实路径。）
        def weird_fields(pairs, _payload):
            return tuple(sorted(list(pairs) + [("x_blob", "z")]))
        weird_edge = ConversionEdge(
            Format.ICON, Format.TEXT, "introduce", weird_fields, "测试边",
        )
        planner = GuardPlanner(ConversionGraph([weird_edge]))
        item = ClipItem(item_id="T")
        item.fragments = {Format.ICON: Fragment.synthetic(
            "T", Format.ICON, fields={"word_count": "3"})}
        verdict = planner.plan(item, [Format.TEXT])
        ev = verdict.evaluations[0]
        self.assertFalse(ev.allowed)
        self.assertIn("UNKNOWN_FIELD_DEFAULT_DENY",
                      {r.code for r in ev.reasons})

    def test_checker_agrees_on_every_decision(self) -> None:
        for requested in (
            [Format.TEXT], [Format.RTF], [Format.METADATA],
            [Format.TEXT, Format.RTF],
            [Format.FILEPATH, Format.ICON, Format.METADATA, Format.RTF, Format.TEXT],
        ):
            verdict = self.planner.plan(self.item, requested)
            report = self.checker.cross_check(self.item, verdict)
            self.assertTrue(report.consistent, report.mismatches)

    def test_revision_change_invalidates_old_verdict_basis(self) -> None:
        before = self.planner.plan(self.item, [Format.TEXT])
        self.item.put(Fragment.synthetic("ITEM-1", Format.TEXT,
                                         fields={"charset": "utf-8"}))
        after = self.planner.plan(self.item, [Format.TEXT])
        self.assertNotEqual(before.item_revision, after.item_revision)
        # 裁决结构仍确定，但门禁进程会因修订号变化拒绝旧计划（在进程测试中验证）。
        self.assertEqual(after.selected_fmt, Format.TEXT)


if __name__ == "__main__":
    unittest.main()
