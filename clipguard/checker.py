"""独立检查器：与 GuardPlanner 完全独立的第二实现。

刻意不 import clipguard.planner —— 它从同一份固定输入（转换图边表、
策略常量、来源分片）出发，用自己的定点/BFS 算法独立重算，再与门禁
给出的 Verdict 逐项比对。两边共享的只有“事实”（policy/conversions），
不共享任何“裁决代码”。
"""

from __future__ import annotations

from dataclasses import dataclass

from .conversions import ConversionGraph, display_mismatch
from .fragments import ClipItem
from .policy import (
    CROSS_LEVEL_ALLOWED_FORMATS,
    FORMAT_PRECEDENCE,
    LOW_ALLOWED_FIELDS,
)
from .wire import decode_payload, fingerprint


@dataclass(frozen=True, slots=True)
class CheckReport:
    consistent: bool
    mismatches: tuple[str, ...]
    independently_selected: str | None
    independently_deliverable: bool


class IndependentChecker:
    """第二套实现：显式状态定点 + 独立 BFS。"""

    def __init__(self, graph: ConversionGraph | None = None) -> None:
        # 自己从边表重建邻接表，不复用 planner 的任何结构。
        self.graph = graph or ConversionGraph()
        self._adj: dict[str, list[str]] = {}
        self._edge: dict[tuple[str, str], object] = {}
        for e in self.graph.edges:
            self._adj.setdefault(e.src, []).append(e.dst)
            self._edge[(e.src, e.dst)] = e
        for outs in self._adj.values():
            outs.sort(key=lambda d: FORMAT_PRECEDENCE.index(d)
                      if d in FORMAT_PRECEDENCE else len(FORMAT_PRECEDENCE))

    # ------------------------------------------------------------------
    # 独立 BFS（队列实现与 planner 的 deque 父指针法不同：这里记录完整
    # 路径栈），最短边数 + 优先级决胜。
    # ------------------------------------------------------------------
    def _bfs_path(self, start: str, goal: str) -> tuple[str, ...]:
        if start == goal:
            return (start,)
        queue: list[tuple[str, tuple[str, ...]]] = [(start, (start,))]
        visited = {start}
        while queue:
            node, path = queue.pop(0)
            for nxt in self._adj.get(node, ()):
                if nxt in visited:
                    continue
                new_path = path + (nxt,)
                if nxt == goal:
                    return new_path
                visited.add(nxt)
                queue.append((nxt, new_path))
        return ()

    def _simulate(self, frag, node_path: tuple[str, ...]):
        """沿节点路径独立施加边，返回最终分片与全路径字段闭包。"""
        cur = frag
        ever: set[str] = set(frag.field_names)
        for a, b in zip(node_path, node_path[1:]):
            edge = self._edge[(a, b)]
            cur = edge.apply(cur)
            ever |= set(cur.field_names)
        return cur, frozenset(ever)

    def _decide_one(self, item: ClipItem, target: str, cross_level: bool):
        """独立裁决单个目标格式，返回 (allowed, path, final_fields, sha)。"""
        if cross_level and target not in CROSS_LEVEL_ALLOWED_FORMATS:
            return False, (), frozenset(), None
        best: tuple | None = None
        for src in FORMAT_PRECEDENCE:
            frag = item.get(src)
            if frag is None:
                continue
            node_path = self._bfs_path(src, target)
            if not node_path:
                continue
            final, _ever = self._simulate(frag, node_path)
            # 硬阻断字段淘汰该来源；未登记字段由下方白名单子集检查拒绝，
            # 与 planner 的两层裁决保持同构。
            if final.blocked_fields_present:
                continue
            if not (final.field_names <= LOW_ALLOWED_FIELDS):
                continue
            edges = len(node_path) - 1
            if best is None or edges < best[0]:
                best = (edges, node_path, final)
        if best is None:
            return False, (), frozenset(), None
        _, node_path, final = best
        return True, node_path, final.field_names, fingerprint(final.canonical())

    def independent_verdict(self, item: ClipItem, requested: tuple[str, ...],
                            cross_level: bool = True) -> dict:
        ordered = tuple(sorted(set(requested),
                               key=lambda f: FORMAT_PRECEDENCE.index(f)
                               if f in FORMAT_PRECEDENCE else len(FORMAT_PRECEDENCE)))
        decisions = {}
        selected = None
        for fmt in ordered:
            allowed, path, fields, sha = self._decide_one(item, fmt, cross_level)
            decisions[fmt] = {"allowed": allowed, "path": path,
                              "fields": frozenset(fields), "sha256": sha}
            if allowed and selected is None:
                selected = fmt
        # 显示名欺骗也由检查器独立发现。
        display_flags = {
            f: item.get(f).display_name for f in FORMAT_PRECEDENCE
            if item.get(f) is not None and display_mismatch(item.get(f))
        }
        return {
            "item_id": item.item_id,
            "revision": item.revision,
            "requested": ordered,
            "selected": selected,
            "deliverable": selected is not None,
            "decisions": decisions,
            "display_mismatch": display_flags,
        }

    # ------------------------------------------------------------------
    def cross_check(self, item: ClipItem, verdict, cross_level: bool = True) -> CheckReport:
        """比对 planner.Verdict 与独立裁决；任何分歧都以不一致上报。"""
        independent = self.independent_verdict(item, verdict.requested, cross_level)
        problems: list[str] = []

        if independent["selected"] != verdict.selected_fmt:
            problems.append(
                f"选中格式分歧：planner={verdict.selected_fmt} "
                f"checker={independent['selected']}"
            )
        if independent["deliverable"] != verdict.deliverable:
            problems.append(
                f"可交付性分歧：planner={verdict.deliverable} "
                f"checker={independent['deliverable']}"
            )
        for ev in verdict.evaluations:
            ref = independent["decisions"][ev.requested_fmt]
            if ev.allowed != ref["allowed"]:
                problems.append(
                    f"{ev.requested_fmt} 放行分歧：planner={ev.allowed} "
                    f"checker={ref['allowed']}"
                )
            if ev.allowed and ev.payload_sha256 != ref["sha256"]:
                problems.append(
                    f"{ev.requested_fmt} 计划字节指纹分歧："
                    f"planner={ev.payload_sha256} checker={ref['sha256']}"
                )
            if ev.allowed and ev.path != ref["path"]:
                problems.append(
                    f"{ev.requested_fmt} 最短计划分歧：planner={ev.path} "
                    f"checker={ref['path']}"
                )
        # 修订一致性：检查器拒绝在过期修订上背书。
        if independent["revision"] != verdict.item_revision:
            problems.append("来源修订号与裁决记录不一致")
        return CheckReport(
            consistent=not problems,
            mismatches=tuple(problems),
            independently_selected=independent["selected"],
            independently_deliverable=independent["deliverable"],
        )

    # ------------------------------------------------------------------
    def verify_received_envelope(self, envelope: dict, expected_fragment) -> bool:
        """接收端侧复核：线信封里的字节与本地计划字节逐字节一致。"""
        raw = decode_payload(envelope["payload_b64"])
        if envelope["sha256"] != fingerprint(raw):
            return False
        return raw == expected_fragment.canonical()
