"""发送门禁：在任何字节离开高敏桌面之前给出可检查的最短计划。

铁律（对应题面“不允许先向接收端试发”）：
planner 只做静态可达性与字段级安全分析，不持有任何发送句柄；
拿到 ALLOW 计划之前，guard 进程不得对低敏侧写出任何载荷帧。

决策三层，逐层给出最小拦截理由：
1. 格式层：目标格式是否在跨级别白名单；显示名与权威格式是否一致。
2. 来源/路径层：当前修订的来源对象上是否存在最短安全转换路径。
3. 字段层：计划产出的最终字段集是否全部落在低敏白名单内。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace

from .conversions import ConversionEdge, ConversionGraph, ConversionResult, display_mismatch
from .fragments import ClipItem
from .policy import (
    BLOCKED_FIELDS,
    CROSS_LEVEL_ALLOWED_FORMATS,
    FORMAT_PRECEDENCE,
    Format,
    LOW_ALLOWED_FIELDS,
)
from .wire import fingerprint


@dataclass(frozen=True, slots=True)
class Reason:
    """单条最小拦截理由。code 稳定可断言，detail 面向人类检查。"""

    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class FormatEvaluation:
    requested_fmt: str
    authoritative_fmt: str
    allowed: bool
    chosen: bool                       # 是否为最终被选中的格式
    path: tuple[str, ...]              # 格式节点序列（含起点与终点）
    reasons: tuple[Reason, ...]
    final_fields: frozenset[str]
    ever_blocked: frozenset[str]       # 链上出现过但可能已被清洗的阻断字段
    payload_sha256: str | None


@dataclass(frozen=True, slots=True)
class Verdict:
    item_id: str
    item_revision: int
    cross_level: bool
    requested: tuple[str, ...]
    selected_fmt: str | None
    evaluations: tuple[FormatEvaluation, ...]
    deliverable: bool

    @property
    def blocking_reasons(self) -> tuple[Reason, ...]:
        out: list[Reason] = []
        seen: set[str] = set()
        for ev in self.evaluations:
            for r in ev.reasons:
                if r.code not in seen:
                    seen.add(r.code)
                    out.append(r)
        return tuple(out)

    def explain(self) -> str:
        lines = [
            f"Verdict(item={self.item_id}, rev={self.item_revision}, "
            f"cross_level={self.cross_level})",
            f"  requested : {', '.join(self.requested)}",
            f"  selected  : {self.selected_fmt or '<none>'}",
            f"  deliver   : {self.deliverable}",
        ]
        for ev in self.evaluations:
            tag = "ALLOW " if ev.allowed else "DENY  "
            star = " *" if ev.chosen else "  "
            lines.append(f"  {tag}{ev.requested_fmt}{star} path={'->'.join(ev.path) or '-'}")
            for r in ev.reasons:
                lines.append(f"        - [{r.code}] {r.detail}")
        return "\n".join(lines)


class GuardPlanner:
    """纯函数式规划器：同一 (item, 请求集合, 级别) 永远得到同一 Verdict。"""

    def __init__(self, graph: ConversionGraph | None = None) -> None:
        self.graph = graph or ConversionGraph()

    # ------------------------------------------------------------------
    # BFS：在固定图上求最短路径；同长度按 FORMAT_PRECEDENCE 确定决胜。
    # 注意这里的“最短”只衡量边数；安全性由 apply_path 之后的字段集裁决，
    # 因此即使存在更短的“脏路径”，也不会被选为安全计划。
    # ------------------------------------------------------------------
    def shortest_path(self, start: str, goal: str) -> tuple[ConversionEdge, ...]:
        if start == goal:
            return ()
        queue: deque[str] = deque([start])
        parent: dict[str, tuple[str, ConversionEdge]] = {start: ("", None)}  # type: ignore[assignment]
        while queue:
            node = queue.popleft()
            for edge in self.graph.out_edges(node):
                if edge.dst not in parent:
                    parent[edge.dst] = (node, edge)
                    if edge.dst == goal:
                        queue.clear()
                        break
                    queue.append(edge.dst)
        if goal not in parent:
            return ()
        chain: list[ConversionEdge] = []
        node = goal
        while node != start:
            prev, edge = parent[node]
            chain.append(edge)
            node = prev
        return tuple(reversed(chain))

    def evaluate_format(
        self, item: ClipItem, requested: str, cross_level: bool, choose: bool
    ) -> FormatEvaluation:
        reasons: list[Reason] = []
        # 显示名欺骗检测：以权威 fmt 为准，但必须留下审计理由。
        for src_fmt in FORMAT_PRECEDENCE:
            frag = item.get(src_fmt)
            if frag is not None and display_mismatch(frag):
                reasons.append(Reason(
                    "DISPLAY_NAME_MISMATCH",
                    f"{src_fmt} 分片显示名为 {frag.display_name!r}，与权威格式 "
                    f"{frag.fmt!r} 不一致；门禁忽略显示名、按权威格式裁决",
                ))

        # ---- 第 1 层：格式白名单（仅跨级别时适用） ----
        if cross_level and requested not in CROSS_LEVEL_ALLOWED_FORMATS:
            reasons.append(Reason(
                "FORMAT_NOT_CROSS_LEVEL",
                f"格式 {requested} 不在跨级别白名单 "
                f"{sorted(CROSS_LEVEL_ALLOWED_FORMATS)}；TEXT 可放行不构成"
                f"同一项其它格式/元数据/路径搭车放行的理由",
            ))

        # ---- 第 2 层：来源对象上的最短路径 ----
        # 阻断字段（BLOCKED_FIELDS）是硬策略：该来源路径直接淘汰，换候选；
        # 未登记字段不在此淘汰，保留候选交给第 3 层，使最小拦截理由
        # 精确落到 UNKNOWN_FIELD_DEFAULT_DENY 而非被笼统归为路径阻断。
        best: tuple[ConversionEdge, ...] | None = None
        best_src: str | None = None
        best_result: ConversionResult | None = None
        for src_fmt in FORMAT_PRECEDENCE:
            frag = item.get(src_fmt)
            if frag is None:
                continue
            chain = self.shortest_path(src_fmt, requested)
            if src_fmt != requested and not chain:
                continue
            result = self.graph.apply_path(frag, chain)
            if result.fragment.blocked_fields_present:
                continue
            if best is None or len(chain) < len(best):
                best, best_src, best_result = chain, src_fmt, result
        if best is None:
            if not any(item.get(f) is not None for f in FORMAT_PRECEDENCE):
                reasons.append(Reason(
                    "NO_SOURCE_FRAGMENT",
                    f"来源对象 {item.item_id} 不含任何可用于 {requested} 的分片",
                ))
            elif not self._format_exists_anywhere(requested):
                reasons.append(Reason(
                    "NO_CONVERSION_PATH",
                    f"转换图中不存在到达 {requested} 的有向路径",
                ))
            else:
                blocked = self._collect_blocking_fields(item, requested)
                reasons.append(Reason(
                    "ALL_SOURCE_PATHS_BLOCKED",
                    f"到达 {requested} 的全部来源路径均携带阻断/未知字段 "
                    f"{sorted(blocked)}；无安全来源可转换",
                ))
            return FormatEvaluation(
                requested, requested, False, choose, (), tuple(reasons),
                frozenset(), frozenset(), None,
            )

        # ---- 第 3 层：最终字段集复核（默认拒绝未知字段） ----
        final_fields = best_result.fragment.field_names
        unknown = final_fields - LOW_ALLOWED_FIELDS - BLOCKED_FIELDS
        if unknown:
            reasons.append(Reason(
                "UNKNOWN_FIELD_DEFAULT_DENY",
                f"计划产出未登记字段 {sorted(unknown)}，按默认拒绝处理",
            ))
        ever = best_result.ever_blocked
        if ever:
            reasons.append(Reason(
                "BLOCKED_FIELDS_CLEANSED_IN_CHAIN",
                f"转换链上曾出现阻断字段 {sorted(ever)}，已由清洗边丢弃，"
                f"最终交付不含这些字段（仅审计记录，不拦截）",
            ))

        path_nodes = (best_src,) + tuple(e.dst for e in best)
        allowed = not any(r.code in {
            "FORMAT_NOT_CROSS_LEVEL", "UNKNOWN_FIELD_DEFAULT_DENY",
        } for r in reasons)
        return FormatEvaluation(
            requested_fmt=requested,
            authoritative_fmt=requested,
            allowed=allowed,
            chosen=choose,
            path=path_nodes,
            reasons=tuple(reasons),
            final_fields=final_fields,
            ever_blocked=ever,
            payload_sha256=(
                fingerprint(best_result.fragment.canonical()) if allowed else None
            ),
        )

    def _format_exists_anywhere(self, fmt: str) -> bool:
        if fmt in Format.ALL:
            return True
        return any(e.dst == fmt for e in self.graph.edges)

    def _collect_blocking_fields(self, item: ClipItem, target: str) -> frozenset[str]:
        found: set[str] = set()
        for src_fmt in FORMAT_PRECEDENCE:
            frag = item.get(src_fmt)
            if frag is None:
                continue
            chain = self.shortest_path(src_fmt, target)
            if src_fmt != target and not chain:
                continue
            result = self.graph.apply_path(frag, chain)
            found |= result.blocked_now
        return frozenset(found)

    # ------------------------------------------------------------------
    def plan(
        self,
        item: ClipItem,
        requested_formats: tuple[str, ...] | list[str],
        cross_level: bool = True,
    ) -> Verdict:
        # 去重 + 固定全序，保证多次协商逐字节一致。
        requested = tuple(sorted(set(requested_formats),
                                 key=lambda f: FORMAT_PRECEDENCE.index(f)
                                 if f in FORMAT_PRECEDENCE else len(FORMAT_PRECEDENCE)))
        evaluations = tuple(
            self.evaluate_format(item, fmt, cross_level, choose=False)
            for fmt in requested
        )
        allowed_evals = [ev for ev in evaluations if ev.allowed]
        selected = allowed_evals[0] if allowed_evals else None
        if selected is not None:
            idx = evaluations.index(selected)
            evaluations = tuple(
                ev if i != idx else replace(ev, chosen=True)
                for i, ev in enumerate(evaluations)
            )
        return Verdict(
            item_id=item.item_id,
            item_revision=item.revision,
            cross_level=cross_level,
            requested=requested,
            selected_fmt=selected.requested_fmt if selected else None,
            evaluations=evaluations,
            deliverable=selected is not None,
        )
