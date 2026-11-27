"""独立小模型：显式状态、无学习参数的枚举器（非 LLM）。

职责有二，均为穷举式、确定性：
1. 列举接收端所有请求格式组合（6 种格式 → 2^6 = 64 个非空/含空组合），
   对每个组合给出预测的选中格式与可交付性，供门禁测试做全表对照。
2. 延迟呈现句柄的有限状态机（FSM）：穷举合法/非法迁移，证明
   CANCELLED / REVOKED 是吸收态，失效回放不会重新发放字节。

它不读取 planner 的代码，只依赖固定事实表（policy + conversions），
因此与 planner/checker 构成三套相互独立的推理实现。
"""

from __future__ import annotations

from itertools import combinations
from typing import Any

from .conversions import ConversionGraph
from .fragments import ClipItem
from .policy import FORMAT_PRECEDENCE, Format

# ----------------------------------------------------------------------
# 延迟句柄 FSM 状态与迁移表（固定输入）
# ----------------------------------------------------------------------

ST_ISSUED = "ISSUED"          # 句柄已发放，等待渲染请求
ST_LIVE = "LIVE"              # 渲染请求到达，回调可执行
ST_CANCELLED = "CANCELLED"    # 接收端取消（吸收态）
ST_REVOKED = "REVOKED"        # 来源对象更新，句柄失效（吸收态）
ST_EXPIRED = "EXPIRED"        # 显式过期（吸收态）

LEGAL_TRANSITIONS: dict[str, frozenset[str]] = {
    ST_ISSUED: frozenset({ST_LIVE, ST_CANCELLED, ST_REVOKED, ST_EXPIRED}),
    ST_LIVE: frozenset({ST_CANCELLED, ST_REVOKED, ST_EXPIRED}),
    ST_CANCELLED: frozenset(),
    ST_REVOKED: frozenset(),
    ST_EXPIRED: frozenset(),
}

# 每个迁移是否允许随后产生载荷字节。吸收态迁移全部为 False ——
# 这正是“旧句柄失效后没有任何新字节进入另一安全级别”的模型依据。
EMITS_BYTES: dict[tuple[str, str], bool] = {
    (ST_ISSUED, ST_LIVE): True,       # 唯一允许出字节的迁移
    (ST_ISSUED, ST_CANCELLED): False,
    (ST_ISSUED, ST_REVOKED): False,
    (ST_ISSUED, ST_EXPIRED): False,
    (ST_LIVE, ST_CANCELLED): False,
    (ST_LIVE, ST_REVOKED): False,
    (ST_LIVE, ST_EXPIRED): False,
}


class MiniModel:
    def __init__(self, graph: ConversionGraph | None = None) -> None:
        self.graph = graph or ConversionGraph()

    # ------------------------------------------------------------------
    # 1) 全请求组合枚举
    # ------------------------------------------------------------------
    @staticmethod
    def all_request_combinations(include_empty: bool = True) -> list[tuple[str, ...]]:
        combos: list[tuple[str, ...]] = []
        start = 0 if include_empty else 1
        for size in range(start, len(FORMAT_PRECEDENCE) + 1):
            for comb in combinations(FORMAT_PRECEDENCE, size):
                combos.append(comb)
        return combos

    def predict_combination(self, item: ClipItem, combo: tuple[str, ...],
                            cross_level: bool = True) -> dict[str, Any]:
        """小模型自己的预测：用可达闭包 + 白名单独立判断。"""
        if not combo:
            return {"combo": combo, "predicted_selected": None,
                    "deliverable": False, "note": "空请求"}
        # 按全序找第一个可安全交付的格式。
        for fmt in FORMAT_PRECEDENCE:
            if fmt not in combo:
                continue
            if cross_level and fmt not in {"TEXT"}:
                continue
            if self._has_safe_source(item, fmt):
                return {"combo": combo, "predicted_selected": fmt,
                        "deliverable": True, "note": ""}
        return {"combo": combo, "predicted_selected": None,
                "deliverable": False,
                "note": "组合内无格式具备安全来源路径"}

    def enumerate_predictions(self, item: ClipItem,
                              cross_level: bool = True) -> list[dict[str, Any]]:
        return [
            self.predict_combination(item, combo, cross_level)
            for combo in self.all_request_combinations()
        ]

    def _has_safe_source(self, item: ClipItem, target: str) -> bool:
        from .policy import LOW_ALLOWED_FIELDS
        for src in FORMAT_PRECEDENCE:
            frag = item.get(src)
            if frag is None:
                continue
            node_path = self._bfs(src, target)
            if not node_path:
                continue
            cur = frag
            for a, b in zip(node_path, node_path[1:]):
                edge = self.graph.edge(a, b)
                cur = edge.apply(cur)
            if cur.blocked_fields_present:
                continue
            if cur.field_names <= LOW_ALLOWED_FIELDS:
                return True
        return False

    def _bfs(self, start: str, goal: str) -> tuple[str, ...]:
        if start == goal:
            return (start,)
        queue: list[tuple[str, tuple[str, ...]]] = [(start, (start,))]
        seen = {start}
        while queue:
            node, path = queue.pop(0)
            for edge in self.graph.out_edges(node):
                nxt = edge.dst
                if nxt in seen:
                    continue
                new_path = path + (nxt,)
                if nxt == goal:
                    return new_path
                seen.add(nxt)
                queue.append((nxt, new_path))
        return ()

    # ------------------------------------------------------------------
    # 2) 延迟句柄 FSM 穷举
    # ------------------------------------------------------------------
    @staticmethod
    def all_states() -> tuple[str, ...]:
        return (ST_ISSUED, ST_LIVE, ST_CANCELLED, ST_REVOKED, ST_EXPIRED)

    def legal_transition(self, src: str, dst: str) -> bool:
        return dst in LEGAL_TRANSITIONS.get(src, frozenset())

    def fsm_closure(self) -> dict[str, dict[str, bool]]:
        """穷举所有状态对的合法性 + 是否出字节，供测试固定成表。"""
        table: dict[str, dict[str, bool]] = {}
        for src in self.all_states():
            table[src] = {}
            for dst in self.all_states():
                if not self.legal_transition(src, dst):
                    table[src][dst] = False
                else:
                    table[src][dst] = EMITS_BYTES.get((src, dst), False)
        return table

    def replay_after_failure(self, history: list[tuple[str, str]]) -> dict[str, Any]:
        """失效回放：按历史迁移重放，判断当前是否还可能出字节。

        历史中一旦进入任一吸收态，后续任何“重试请求”都必须返回零字节。
        """
        state = ST_ISSUED
        emitted = 0
        for src, dst in history:
            if not self.legal_transition(src, dst):
                return {"valid": False, "state": state, "bytes_emitted": emitted,
                        "retry_would_emit": False,
                        "reason": f"非法迁移 {src}->{dst}"}
            if EMITS_BYTES.get((src, dst), False):
                emitted += 1
            state = dst
        absorbing = not LEGAL_TRANSITIONS[state]
        return {
            "valid": True,
            "state": state,
            "bytes_emitted": emitted,
            # 吸收态上的重试（失效回放）永不产生字节。
            "retry_would_emit": not absorbing and state == ST_LIVE,
        }

    def nested_substitution_trace(self, item: ClipItem) -> dict[str, Any]:
        """嵌套格式替代：DELAYED -> RTF(脏) -> TEXT(净) 的两层替代链。

        证明嵌套场景下最终仍由字段集裁决：RTF 层引入的阻断字段
        在 RTF->TEXT 清洗边被丢弃，TEXT 可交付；但请求若停在 RTF
        层则必须阻断。
        """
        delayed = item.get(Format.DELAYED)
        rtf_edge = self.graph.edge(Format.DELAYED, Format.RTF)
        text_edge = self.graph.edge(Format.RTF, Format.TEXT)
        rtf = rtf_edge.apply(delayed)
        text = text_edge.apply(rtf)
        return {
            "layer_0": {"fmt": delayed.fmt, "blocked": sorted(delayed.blocked_fields_present)},
            "layer_1_rtf": {"fmt": rtf.fmt,
                            "blocked": sorted(rtf.blocked_fields_present),
                            "deliverable_cross_level": False},
            "layer_2_text": {"fmt": text.fmt,
                             "blocked": sorted(text.blocked_fields_present),
                             "unknown": sorted(text.unknown_fields_present),
                             "deliverable_cross_level": not (
                                 text.blocked_fields_present or text.unknown_fields_present)},
        }
