"""合成分片与来源对象。

所有数据都是确定性的固定字节，绝不读取真实剪贴板或真实文件。
每个分片自带：
* fmt            —— 声明格式（可能与“显示名称”不一致，由门禁负责核对）
* payload        —— 合成载荷字节
* fields         —— 携带的字段（排序元组，保证可哈希、可逐字节复现）
* origin/revision —— 来源对象标识与修订号，用于失效与重试判定
* delayed        —— 是否为延迟呈现副本

字段级策略在 policy.BLOCKED_FIELDS / LOW_ALLOWED_FIELDS 中定义；
本模块只做事实记录，不做放行决策。
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable, Mapping

from .policy import BLOCKED_FIELDS, Format, LOW_ALLOWED_FIELDS

# ----------------------------------------------------------------------
# 确定性合成字节表：按 (来源, 格式) 固定生成，保证任何进程重放得到
# 完全相同的字节序列，便于测试断言“低敏侧收到的精确字节”。
# ----------------------------------------------------------------------

_SYNTH_TEXT = {
    "ITEM-1": b"SYNTHETIC clipboard text for ITEM-1 (training only).\n",
    "ITEM-2": b"SYNTHETIC clipboard text for ITEM-2 (training only).\n",
    "ITEM-3": b"SYNTHETIC clipboard text for ITEM-3 (training only).\n",
}

_SYNTH_RTF_TEMPLATE = (
    b"{{\\rtf1\\ansi\\deff0 {{\\fonttbl\\f0 Courier;}}\\f0\\fs24 {body}}}"
)


def _synthetic_payload(origin: str, fmt: str) -> bytes:
    """固定输入 → 固定字节。禁止在此引入随机源或时钟读数。"""
    if fmt == Format.TEXT:
        return _SYNTH_TEXT.get(
            origin, b"SYNTHETIC generic text (" + origin.encode() + b").\n"
        )
    if fmt == Format.RTF:
        body = _SYNTH_TEXT.get(origin, b"generic " + origin.encode()).strip()
        return _SYNTH_RTF_TEMPLATE.replace(b"{body}", body)
    if fmt == Format.ICON:
        # 虚构位图：魔数 + 固定像素表，不含任何真实图像。
        header = b"SYN-ICON1\n"
        table = bytes((ord(origin[-1]) % 7, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60))
        return header + table + origin.encode() + b"\n"
    if fmt == Format.METADATA:
        # 真实载荷由 fields 决定；这里给出固定壳字节。
        return b"SYN-META1 " + origin.encode() + b"\n"
    if fmt == Format.FILEPATH:
        # 明确标注为虚构的路径串，不是任何真实文件系统位置。
        return b"SYNTHETIC-NON-REAL-PATH://" + origin.replace("-", "_").encode() + b"/doc.bin\n"
    if fmt == Format.DELAYED:
        # 延迟副本本身不预载内容；渲染时再按其目标格式取固定字节。
        return b"SYN-DELAYED-PLACEHOLDER " + origin.encode() + b"\n"
    raise ValueError(f"unknown synthetic format: {fmt!r}")


def _normalize_fields(fields: Mapping[str, str] | Iterable[tuple[str, str]] | None):
    if fields is None:
        return ()
    if isinstance(fields, Mapping):
        pairs = list(fields.items())
    else:
        pairs = list(fields)
    return tuple(sorted((str(k), str(v)) for k, v in pairs))


@dataclass(frozen=True, slots=True)
class Fragment:
    """单个不可变合成分片。"""

    fmt: str
    payload: bytes
    fields: tuple[tuple[str, str], ...] = ()
    origin: str = "ITEM-?"
    revision: int = 1
    delayed: bool = False
    display_name: str | None = None  # 显示名可能撒谎；权威格式永远是 fmt

    @staticmethod
    def synthetic(
        origin: str,
        fmt: str,
        fields: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
        revision: int = 1,
        delayed: bool = False,
        display_name: str | None = None,
    ) -> "Fragment":
        norm = _normalize_fields(fields)
        return Fragment(
            fmt=fmt,
            payload=_synthetic_payload(origin, fmt),
            fields=norm,
            origin=origin,
            revision=revision,
            delayed=delayed,
            display_name=display_name,
        )

    @property
    def field_names(self) -> frozenset[str]:
        return frozenset(k for k, _ in self.fields)

    @property
    def blocked_fields_present(self) -> frozenset[str]:
        return self.field_names & BLOCKED_FIELDS

    @property
    def unknown_fields_present(self) -> frozenset[str]:
        """既不在阻断集也不在低敏白名单中的字段，按阻断处理（默认拒绝）。"""
        return self.field_names - BLOCKED_FIELDS - LOW_ALLOWED_FIELDS

    def with_fields(self, fields: Mapping[str, str] | Iterable[tuple[str, str]]) -> "Fragment":
        return replace(self, fields=_normalize_fields(fields))

    def with_revision(self, revision: int) -> "Fragment":
        return replace(self, revision=revision)

    def canonical(self) -> bytes:
        """规范字节编码：独立检查器与接收端用同一函数核对精确字节。"""
        lines = [
            b"FRAG1",
            f"fmt={self.fmt}".encode(),
            f"origin={self.origin}".encode(),
            f"revision={self.revision}".encode(),
            f"delayed={int(self.delayed)}".encode(),
            f"display={(self.display_name or self.fmt)}".encode(),
        ]
        for k, v in self.fields:
            lines.append(b"field:" + k.encode() + b"=" + v.encode())
        lines.append(b"len=" + str(len(self.payload)).encode())
        lines.append(self.payload)
        return b"\n".join(lines) + b"\n"


@dataclass(slots=True)
class ClipItem:
    """一个剪贴板来源对象：持有同一项的多种格式分片与修订状态。"""

    item_id: str
    fragments: dict[str, Fragment] = field(default_factory=dict)
    revision: int = 1
    # 已发放的延迟句柄 -> 该句柄承诺渲染的目标格式；来源更新即整体失效。
    delayed_handles: dict[str, str] = field(default_factory=dict)
    _handle_counter: int = 0

    def put(self, fragment: Fragment) -> None:
        """来源对象更新：修订号 +1，并让全部旧延迟句柄失效。"""
        self.revision += 1
        self.fragments[fragment.fmt] = fragment.with_revision(self.revision)
        self.delayed_handles.clear()

    def get(self, fmt: str) -> Fragment | None:
        return self.fragments.get(fmt)

    def issue_delayed_handle(self, target_fmt: str, handle_id: str) -> None:
        self.delayed_handles[handle_id] = target_fmt

    def revoke_handle(self, handle_id: str) -> None:
        self.delayed_handles.pop(handle_id, None)

    def is_handle_live(self, handle_id: str) -> bool:
        return handle_id in self.delayed_handles


def build_training_item(item_id: str = "ITEM-1") -> ClipItem:
    """构造演练用标准来源对象：四种格式齐备，元数据含一个阻断字段。

    关键点：TEXT 分片干净可放行，但同一项的 METADATA 携带
    internal_author（阻断字段），RTF 携带 source_path（阻断字段），
    FILEPATH 本身即敏感格式。放行 TEXT 绝不构成放行其它格式的理由。
    """
    item = ClipItem(item_id=item_id)
    item.fragments = {
        Format.TEXT: Fragment.synthetic(
            item_id, Format.TEXT,
            fields={"charset": "utf-8", "line_ending": "lf"},
        ),
        Format.RTF: Fragment.synthetic(
            item_id, Format.RTF,
            fields={"charset": "utf-8", "source_path": "SYNTHETIC-NON-REAL://rtf-source"},
        ),
        Format.ICON: Fragment.synthetic(
            item_id, Format.ICON,
            fields={"word_count": "12"},
        ),
        Format.METADATA: Fragment.synthetic(
            item_id, Format.METADATA,
            fields={
                "internal_author": "SYN-USER-7",
                "classification": "SYN-INTERNAL",
                "word_count": "12",
            },
        ),
        Format.FILEPATH: Fragment.synthetic(
            item_id, Format.FILEPATH,
            fields={"source_path": "SYNTHETIC-NON-REAL://file-source"},
        ),
        Format.DELAYED: Fragment.synthetic(
            item_id, Format.DELAYED, delayed=True,
            fields={"charset": "utf-8"},
        ),
    }
    return item
