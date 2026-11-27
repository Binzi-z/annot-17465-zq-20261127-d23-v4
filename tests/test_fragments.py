"""策略与合成分片的单元测试。"""

import unittest

from clipguard.fragments import ClipItem, Fragment, build_training_item
from clipguard.policy import BLOCKED_FIELDS, FORMAT_PRECEDENCE, Format, LOW_ALLOWED_FIELDS


class FragmentTests(unittest.TestCase):
    def test_synthetic_payloads_are_deterministic(self) -> None:
        a = Fragment.synthetic("ITEM-1", Format.TEXT)
        b = Fragment.synthetic("ITEM-1", Format.TEXT)
        self.assertEqual(a.payload, b.payload)
        self.assertEqual(a.canonical(), b.canonical())

    def test_blocked_fields_detected(self) -> None:
        dirty = Fragment.synthetic("X", Format.METADATA,
                                   fields={"internal_author": "u", "charset": "utf-8"})
        self.assertEqual(dirty.blocked_fields_present, frozenset({"internal_author"}))
        self.assertIn("internal_author", BLOCKED_FIELDS)

    def test_unknown_fields_default_deny(self) -> None:
        weird = Fragment.synthetic("X", Format.TEXT, fields={"mystery": "1"})
        self.assertEqual(weird.unknown_fields_present, frozenset({"mystery"}))
        # 白名单与阻断集之外的字段按阻断处理。
        self.assertTrue(weird.unknown_fields_present.isdisjoint(LOW_ALLOWED_FIELDS))

    def test_training_item_text_clean_but_sibling_formats_dirty(self) -> None:
        item = build_training_item()
        text = item.get(Format.TEXT)
        self.assertEqual(text.blocked_fields_present, frozenset())
        # 关键安全性质：TEXT 干净不代表兄弟格式可放行。
        self.assertIn("source_path", item.get(Format.RTF).blocked_fields_present)
        self.assertIn("internal_author", item.get(Format.METADATA).blocked_fields_present)
        self.assertIn("source_path", item.get(Format.FILEPATH).blocked_fields_present)

    def test_put_revokes_handles_and_bumps_revision(self) -> None:
        item = build_training_item()
        item.issue_delayed_handle(Format.TEXT, "H1")
        self.assertTrue(item.is_handle_live("H1"))
        rev_before = item.revision
        item.put(Fragment.synthetic("ITEM-1", Format.TEXT))
        self.assertEqual(item.revision, rev_before + 1)
        self.assertFalse(item.is_handle_live("H1"))

    def test_display_name_mismatch_is_visible_but_authoritative_fmt_wins(self) -> None:
        frag = Fragment.synthetic("ITEM-1", Format.TEXT, display_name=Format.RTF)
        self.assertEqual(frag.fmt, Format.TEXT)  # 权威格式不被显示名改变
        self.assertNotEqual(frag.display_name, frag.fmt)

    def test_precedence_is_total_order(self) -> None:
        self.assertEqual(sorted(FORMAT_PRECEDENCE), sorted(Format.ALL))


if __name__ == "__main__":
    unittest.main()
