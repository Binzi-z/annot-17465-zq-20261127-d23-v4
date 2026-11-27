"""固定输入的有向格式转换关系。

每条边是一个“固定输入 → 固定输出”的纯函数：相同来源分片永远产生
相同字节与相同字段集合，便于独立检查器逐字节复核。

边的三类字段效应：
* DROP      —— 丢弃元数据（清洗边，例如 RTF→TEXT）
* INTRODUCE —— 首次引入元数据字段（可能引入阻断字段，如 TEXT→METADATA）
* NEUTRAL   —— 仅保留/重排低敏白名单字段

循环安全性（题面“循环不能产生原本禁止的字段”）：
阻断字段只能由显式 INTRODUCE 边产生；清洗边一旦丢弃，任何沿
TEXT/RTF 安全环路的重放都不会使其复活（由 tests 中的闭包测试固定）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .fragments import Fragment, _synthetic_payload
from .policy import BLOCKED_FIELDS, LOW_ALLOWED_FIELDS, Format

DROP = "drop"
INTRODUCE = "introduce"
NEUTRAL = "neutral"


def _only_allowed(pairs: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return tuple((k, v) for k, v in pairs if k in LOW_ALLOWED_FIELDS)


def _with_extra(
    pairs: tuple[tuple[str, str], ...],
    extra: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    merged = dict(pairs)
    for k, v in extra:  # 显式引入的固定字段
        merged[k] = v
    return tuple(sorted(merged.items()))


def _word_count(payload: bytes) -> tuple[tuple[str, str], ...]:
    return (("word_count", str(len(payload.split()))),)


@dataclass(frozen=True, slots=True)
class ConversionEdge:
    src: str
    dst: str
    effect: str
    field_fn: Callable[[tuple[tuple[str, str], ...], bytes], tuple[tuple[str, str], ...]]
    note: str

    def apply(self, frag: Fragment) -> Fragment:
        payload = _synthetic_payload(frag.origin, self.dst)
        fields = self.field_fn(frag.fields, payload)
        return Fragment(
            fmt=self.dst,
            payload=payload,
            fields=fields,
            origin=frag.origin,
            revision=frag.revision,
            delayed=False,
            display_name=frag.display_name,
        )


@dataclass(frozen=True, slots=True)
class StepTrace:
    edge: ConversionEdge
    dropped: frozenset[str]
    introduced: frozenset[str]
    blocked_after: frozenset[str]


@dataclass(frozen=True, slots=True)
class ConversionResult:
    fragment: Fragment
    steps: tuple[StepTrace, ...]
    # 整条链上出现过的阻断字段（含被后续清洗掉的），用于审计解释。
    ever_blocked: frozenset[str]

    @property
    def blocked_now(self) -> frozenset[str]:
        return self.fragment.blocked_fields_present | self.fragment.unknown_fields_present

    @property
    def introduced_blocked(self) -> frozenset[str]:
        out: set[str] = set()
        for step in self.steps:
            if step.edge.effect == INTRODUCE:
                out |= step.blocked_after
        return frozenset(out)


# ----------------------------------------------------------------------
# 固定边表。有序 (src, dst) 对之间最多一条边 —— 输入固定、无歧义。
# ----------------------------------------------------------------------

def _edge_rtf_text() -> ConversionEdge:
    return ConversionEdge(
        Format.RTF, Format.TEXT, DROP,
        lambda pairs, _p: _only_allowed(pairs),
        "富文本清洗为纯文本：丢弃全部元数据（含 source_path）",
    )


def _edge_text_rtf() -> ConversionEdge:
    return ConversionEdge(
        Format.TEXT, Format.RTF, INTRODUCE,
        lambda pairs, p: _with_extra(_only_allowed(pairs), _word_count(p)),
        "纯文本包装为富文本：只引入白名单字段 word_count",
    )


def _edge_text_metadata() -> ConversionEdge:
    return ConversionEdge(
        Format.TEXT, Format.METADATA, INTRODUCE,
        lambda pairs, p: _with_extra(
            _only_allowed(pairs),
            (("classification", "SYN-INTRODUCED"),) + _word_count(p),
        ),
        "派生元数据：首次引入阻断字段 classification",
    )


def _edge_metadata_text() -> ConversionEdge:
    return ConversionEdge(
        Format.METADATA, Format.TEXT, DROP,
        lambda pairs, _p: _only_allowed(pairs),
        "元数据降为纯文本：阻断字段 internal_author/classification 全部丢弃",
    )


def _edge_icon_metadata() -> ConversionEdge:
    return ConversionEdge(
        Format.ICON, Format.METADATA, INTRODUCE,
        lambda pairs, _p: _with_extra(
            _only_allowed(pairs), (("machine_sid", "SYN-SID-0001"),)
        ),
        "由图标派生元数据：首次引入阻断字段 machine_sid",
    )


def _edge_delayed_text() -> ConversionEdge:
    return ConversionEdge(
        Format.DELAYED, Format.TEXT, NEUTRAL,
        lambda pairs, _p: _only_allowed(pairs),
        "延迟呈现渲染为纯文本：仅保留白名单字段",
    )


def _edge_delayed_rtf() -> ConversionEdge:
    return ConversionEdge(
        Format.DELAYED, Format.RTF, INTRODUCE,
        lambda pairs, p: _with_extra(
            _only_allowed(pairs),
            (("source_path", "SYN-INTRODUCED-PATH"),) + _word_count(p),
        ),
        "延迟呈现渲染为富文本：引入阻断字段 source_path",
    )


class ConversionGraph:
    """不可变有向转换图。"""

    def __init__(self, edges: list[ConversionEdge] | None = None) -> None:
        if edges is None:
            edges = [
                _edge_rtf_text(),
                _edge_text_rtf(),
                _edge_text_metadata(),
                _edge_metadata_text(),
                _edge_icon_metadata(),
                _edge_delayed_text(),
                _edge_delayed_rtf(),
            ]
            # 注意：图中刻意不含自环边 —— BFS 对 (start, start) 永远返回
            # 零边链，自环边不可能进入任何计划，保留只会给出虚假语义。
            # 同格式“规范化”由零边链上的字段白名单复核（planner 第 3 层）承担。
        self._edges: list[ConversionEdge] = list(edges)
        keys = [(e.src, e.dst) for e in self._edges]
        if len(set(keys)) != len(keys):
            raise ValueError("同一 (src,dst) 存在多条边，违反固定输入约定")
        self._adj: dict[str, list[ConversionEdge]] = {}
        for edge in self._edges:
            self._adj.setdefault(edge.src, []).append(edge)
        # 出边按目标格式优先级排序，保证遍历与 BFS 确定性。
        from .policy import FORMAT_PRECEDENCE
        rank = {f: i for i, f in enumerate(FORMAT_PRECEDENCE)}
        for out in self._adj.values():
            out.sort(key=lambda e: rank[e.dst])

    @property
    def edges(self) -> tuple[ConversionEdge, ...]:
        return tuple(self._edges)

    def out_edges(self, fmt: str) -> tuple[ConversionEdge, ...]:
        return tuple(self._adj.get(fmt, ()))

    def edge(self, src: str, dst: str) -> ConversionEdge | None:
        for e in self._adj.get(src, ()):
            if e.dst == dst:
                return e
        return None

    def apply_path(self, frag: Fragment, path: tuple[ConversionEdge, ...]) -> ConversionResult:
        """按顺序施加转换链，记录每一步的丢弃/引入与阻断状态。"""
        current = frag
        traces: list[StepTrace] = []
        ever: set[str] = set(frag.blocked_fields_present) | set(frag.unknown_fields_present)
        for edge in path:
            if edge.src != current.fmt:
                raise ValueError(
                    f"转换链断链：边 {edge.src}->{edge.dst} 不能作用于 {current.fmt}"
                )
            before = current.field_names
            nxt = edge.apply(current)
            after = nxt.field_names
            dropped = before - after
            introduced = after - before
            blocked_after = nxt.blocked_fields_present | nxt.unknown_fields_present
            ever |= blocked_after
            traces.append(StepTrace(edge, frozenset(dropped), frozenset(introduced),
                                    frozenset(blocked_after)))
            current = nxt
        return ConversionResult(current, tuple(traces), frozenset(ever))

    def cycle_closure(self, frag: Fragment, max_steps: int = 12) -> frozenset[str]:
        """从一个分片出发，沿图中所有可达路径（含循环）收集可能出现的字段。

        状态 = (格式, 冻结字段集)，状态重复即收敛，无需随机输入。
        注意：全图闭包*会*包含显式 INTRODUCE 边首次引入的阻断字段；
        “循环不能产生禁止字段”的精确表述见 safe_ring_closure。
        """
        seen_states: set[tuple[str, frozenset[str]]] = set()
        stack: list[Fragment] = [frag]
        all_fields: set[str] = set(frag.field_names)
        while stack:
            cur = stack.pop()
            state = (cur.fmt, cur.field_names)
            if state in seen_states:
                continue
            seen_states.add(state)
            if len(seen_states) > max_steps * 8:
                raise RuntimeError("cycle closure 未在限定步数内收敛")
            for edge in self.out_edges(cur.fmt):
                nxt = edge.apply(cur)
                all_fields |= nxt.field_names
                stack.append(nxt)
        return frozenset(all_fields)

    def safe_ring_closure(self, frag: Fragment, max_steps: int = 12) -> frozenset[str]:
        """安全环闭包：拆除所有“会引入阻断字段”的边后再做可达闭包。

        这正是“循环不能产生原本禁止的字段”的可检查表述：
        阻断字段只能由被拆除的显式 INTRODUCE 边产生；在剩余安全环上
        任意循环（含 RTF<->TEXT 自环/互环）都不可能产生或复活阻断字段。
        """
        safe_graph = ConversionGraph([
            e for e in self._edges
            if not (e.effect == INTRODUCE
                    and e.apply(Fragment.synthetic("SEED", e.src,
                                                   fields={"charset": "utf-8"}))
                    .field_names & BLOCKED_FIELDS)
        ])
        return safe_graph.cycle_closure(frag, max_steps=max_steps)

    def cycles_returning_to(self, fmt: str, frag: Fragment,
                            max_len: int = 4) -> list[Fragment]:
        """枚举所有回到起点格式的有向环，返回环终点分片。

        用于断言：从干净分片出发的任何环，回到原格式时仍不含阻断字段。
        """
        results: list[Fragment] = []

        def walk(node_frag: Fragment, depth: int, visited_edges: list[str]) -> None:
            if depth > max_len:
                return
            for edge in self.out_edges(node_frag.fmt):
                nxt = edge.apply(node_frag)
                if nxt.fmt == fmt and depth >= 1:
                    results.append(nxt)
                walk(nxt, depth + 1, visited_edges + [f"{edge.src}->{edge.dst}"])

        walk(frag, 0, [])
        return results


def display_mismatch(frag: Fragment) -> bool:
    """显示名称与权威格式不一致 —— 门禁永远以 frag.fmt 为准。"""
    return frag.display_name is not None and frag.display_name != frag.fmt


def blocked_introductions_only(graph: ConversionGraph) -> frozenset[str]:
    """全图中所有可能被 INTRODUCE 边首次引入的阻断字段（审计用）。"""
    out: set[str] = set()
    seed = Fragment.synthetic("SEED", Format.TEXT, fields={"charset": "utf-8"})
    for edge in graph.edges:
        if edge.effect != INTRODUCE:
            continue
        probe = Fragment.synthetic("SEED", edge.src, fields={"charset": "utf-8"})
        out |= edge.apply(probe).field_names & BLOCKED_FIELDS
    # seed 引用保持函数纯净意图（无外部状态），避免静态检查告警
    _ = seed
    return frozenset(out)
