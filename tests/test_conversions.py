"""有向转换图的单元测试：固定输入、字段效应、循环不变量。"""

import unittest

from clipguard.conversions import (
    ConversionGraph,
    DROP,
    INTRODUCE,
    NEUTRAL,
    blocked_introductions_only,
    display_mismatch,
)
from clipguard.fragments import Fragment, build_training_item
from clipguard.policy import BLOCKED_FIELDS, LOW_ALLOWED_FIELDS, Format


class ConversionGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = ConversionGraph()
        self.item = build_training_item()

    def test_fixed_input_same_bytes(self) -> None:
        edge = self.graph.edge(Format.RTF, Format.TEXT)
        f1 = edge.apply(self.item.get(Format.RTF))
        f2 = edge.apply(self.item.get(Format.RTF))
        self.assertEqual(f1.payload, f2.payload)
        self.assertEqual(f1.fields, f2.fields)

    def test_rtf_to_text_drops_blocked_metadata(self) -> None:
        edge = self.graph.edge(Format.RTF, Format.TEXT)
        self.assertEqual(edge.effect, DROP)
        out = edge.apply(self.item.get(Format.RTF))
        self.assertEqual(out.fmt, Format.TEXT)
        self.assertEqual(out.blocked_fields_present, frozenset())
        self.assertTrue(out.field_names <= LOW_ALLOWED_FIELDS)

    def test_text_to_metadata_introduces_blocked_field(self) -> None:
        edge = self.graph.edge(Format.TEXT, Format.METADATA)
        self.assertEqual(edge.effect, INTRODUCE)
        out = edge.apply(self.item.get(Format.TEXT))
        self.assertIn("classification", out.blocked_fields_present)

    def test_icon_to_metadata_introduces_machine_sid(self) -> None:
        edge = self.graph.edge(Format.ICON, Format.METADATA)
        out = edge.apply(self.item.get(Format.ICON))
        self.assertIn("machine_sid", out.blocked_fields_present)

    def test_cycle_cannot_revive_or_create_blocked_fields(self) -> None:
        # 精确表述：阻断字段只能由显式 INTRODUCE 边产生；拆除这些边后的
        # 安全环上，任意循环都不可能产生/复活阻断字段。
        seed = self.item.get(Format.TEXT)
        safe_closure = self.graph.safe_ring_closure(seed)
        self.assertTrue(
            safe_closure.isdisjoint(BLOCKED_FIELDS),
            f"安全环产生了禁止字段：{sorted(safe_closure & BLOCKED_FIELDS)}",
        )
        # 对照：全图闭包确实包含显式引入边带来的 classification，
        # 说明安全性来自“边被策略排除”，而非图里不存在这种边。
        full_closure = self.graph.cycle_closure(seed)
        self.assertIn("classification", full_closure)

        # 所有回到 TEXT 的有向环，终点都不得携带阻断字段。
        for ring_end in self.graph.cycles_returning_to(Format.TEXT, seed):
            self.assertEqual(ring_end.blocked_fields_present, frozenset())

    def test_dirty_cycle_records_blocked_but_cleanse_edges_remove_them(self) -> None:
        # TEXT -> METADATA（引入 classification）-> TEXT（清洗）
        path = (
            self.graph.edge(Format.TEXT, Format.METADATA),
            self.graph.edge(Format.METADATA, Format.TEXT),
        )
        result = self.graph.apply_path(self.item.get(Format.TEXT), path)
        self.assertIn("classification", result.ever_blocked)
        self.assertEqual(result.fragment.blocked_fields_present, frozenset())
        self.assertTrue(result.fragment.field_names <= LOW_ALLOWED_FIELDS)

    def test_broken_chain_raises(self) -> None:
        bad = (self.graph.edge(Format.ICON, Format.METADATA),)
        with self.assertRaises(ValueError):
            self.graph.apply_path(self.item.get(Format.TEXT), bad)

    def test_delayed_neutral_vs_introducing_edges(self) -> None:
        neutral = self.graph.edge(Format.DELAYED, Format.TEXT)
        introducing = self.graph.edge(Format.DELAYED, Format.RTF)
        self.assertEqual(neutral.effect, NEUTRAL)
        self.assertEqual(introducing.effect, INTRODUCE)
        self.assertEqual(
            neutral.apply(self.item.get(Format.DELAYED)).blocked_fields_present,
            frozenset(),
        )
        self.assertIn(
            "source_path",
            introducing.apply(self.item.get(Format.DELAYED)).blocked_fields_present,
        )

    def test_blocked_introduction_audit_set(self) -> None:
        introduced = blocked_introductions_only(self.graph)
        self.assertEqual(
            introduced,
            frozenset({"classification", "machine_sid", "source_path"}),
        )

    def test_display_mismatch_helper(self) -> None:
        lie = Fragment.synthetic("X", Format.TEXT, display_name=Format.ICON)
        self.assertTrue(display_mismatch(lie))
        honest = Fragment.synthetic("X", Format.TEXT)
        self.assertFalse(display_mismatch(honest))


if __name__ == "__main__":
    unittest.main()
