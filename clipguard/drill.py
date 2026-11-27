"""端到端演练：真实子进程 + 全组合枚举 + 竞争验收，输出可检查报告。

入口：python run_drill.py（仓库根目录）。所有断言失败都会以非零码退出，
报告本身不含时间戳/随机数，重放结果确定。
"""

from __future__ import annotations

import json

from .conversions import ConversionGraph
from .fragments import Fragment, build_training_item
from .checker import IndependentChecker
from .harness import (
    Topology,
    issue_delayed,
    owner_put,
    run_receiver,
    run_two_receivers_contending,
    start_topology,
    stop_topology,
)
from .model import MiniModel, ST_CANCELLED, ST_REVOKED
from .planner import GuardPlanner
from .policy import Format
from .procs.common import fragment_to_dict


# ----------------------------------------------------------------------
# 离线部分：小模型 64 组合枚举 × planner × checker 三方对账
# ----------------------------------------------------------------------

def offline_enumeration() -> dict:
    item = build_training_item()
    model = MiniModel()
    planner = GuardPlanner()
    checker = IndependentChecker()
    combos = model.all_request_combinations()
    rows = []
    mismatches = 0
    for combo in combos:
        prediction = model.predict_combination(item, combo)
        verdict = planner.plan(item, list(combo), cross_level=True)
        independent = checker.independent_verdict(item, combo, cross_level=True)
        agree = (
            prediction["predicted_selected"] == verdict.selected_fmt == independent["selected"]
            and prediction["deliverable"] == verdict.deliverable == independent["deliverable"]
        )
        mismatches += 0 if agree else 1
        rows.append({
            "combo": list(combo),
            "model": prediction["predicted_selected"],
            "planner": verdict.selected_fmt,
            "checker": independent["selected"],
            "deliverable": verdict.deliverable,
            "agree": agree,
        })
    fsm = model.fsm_closure()
    graph = ConversionGraph()
    seed = item.get(Format.TEXT)
    safe_closure = sorted(graph.safe_ring_closure(seed))
    full_closure = sorted(graph.cycle_closure(seed))
    nested = model.nested_substitution_trace(item)
    return {
        "combination_count": len(combos),
        "mismatches": mismatches,
        "rows": rows,
        "fsm_closure": fsm,
        "text_safe_ring_field_closure": safe_closure,
        "text_full_graph_field_closure": full_closure,
        "nested_substitution": nested,
    }


# ----------------------------------------------------------------------
# 进程演练一：取消延迟回调 / 并行粘贴 / 失效后重试（三进程角色）
# ----------------------------------------------------------------------

def drill_three_roles(topo: Topology) -> dict:
    expected_text = _expected_delivered_text()
    actions = [
        # 多次协商：同一请求重复两次，裁决必须逐字节一致。
        {"act": "negotiate", "requested": [Format.TEXT, Format.RTF]},
        {"act": "negotiate", "requested": [Format.RTF, Format.TEXT]},
        # 敏感格式组合：确定选择 TEXT，其余给最小拦截理由。
        {"act": "negotiate", "requested": [Format.METADATA, Format.FILEPATH,
                                            Format.ICON, Format.RTF, Format.TEXT]},
        {"act": "paste", "requested": [Format.RTF, Format.TEXT]},
        # 并行粘贴：两条真实 TCP 连接并发，低敏侧字节必须完全相同。
        {"act": "parallel", "actions": [
            {"act": "paste", "requested": [Format.TEXT]},
            {"act": "paste", "requested": [Format.TEXT]},
        ]},
        # 延迟句柄：发放 -> 取消 -> 取消后渲染必须零字节。
        {"act": "delayed", "as": "h1", "target": Format.TEXT},
        {"act": "cancel", "handle": "h1"},
        {"act": "delayed_paste", "handle": "h1"},
        # 第二个句柄用于失效后重试。
        {"act": "delayed", "as": "h2", "target": Format.TEXT},
        {"act": "delayed_paste", "handle": "h2"},
        {"act": "retry", "handle": "h2"},
    ]
    ledger = run_receiver(topo, actions)

    # 让来源对象更新：h2 立即失效，随后的重试必须零字节。
    issued = issue_delayed(topo, Format.TEXT)
    assert issued["ok"], issued
    stale_handle = issued["handle"]
    updated_frag = Fragment.synthetic(
        "ITEM-1", Format.TEXT,
        fields={"charset": "utf-8", "line_ending": "lf"},
        display_name="RTF",  # 同时制造显示名/权威格式不一致
    )
    put_resp = owner_put(topo, fragment_to_dict(updated_frag))
    updated_frag = updated_frag.with_revision(put_resp["revision"])
    stale_ledger = run_receiver(
        topo,
        [{"act": "retry", "handle": "stale"},
         {"act": "retry", "handle": "stale"},
         {"act": "paste", "requested": [Format.TEXT]}],
        preset_handles={"stale": stale_handle},
    )

    _assert_three_role_invariants(ledger, stale_ledger, expected_text, updated_frag)
    return {"ledger": ledger, "stale_ledger": stale_ledger,
            "expected_direct_sha256": expected_text["direct"][1],
            "expected_delayed_sha256": expected_text["delayed"][1]}


def _expected_delivered_text() -> tuple[str, str]:
    """离线计算两类交付各自的精确字节指纹。

    direct ：普通粘贴走 TEXT 零边链，字段为 charset+line_ending；
    delayed：延迟渲染走 DELAYED->TEXT 固定边，字段仅 charset。
    二者载荷文本相同，但规范字节因字段集不同而不同 —— 这正是
    “同一项不同格式/路径必须分别核验，不能凭文本相同就等同”的体现。
    """
    from .wire import fingerprint
    item = build_training_item()
    graph = ConversionGraph()
    direct = item.get(Format.TEXT).canonical()
    delayed_frag = graph.edge(Format.DELAYED, Format.TEXT).apply(
        item.get(Format.DELAYED))
    delayed = delayed_frag.canonical()
    return {
        "direct": (direct.decode("latin-1"), fingerprint(direct)),
        "delayed": (delayed.decode("latin-1"), fingerprint(delayed)),
    }


def _assert_three_role_invariants(ledger, stale_ledger, expected, updated_frag) -> None:
    direct_sha = expected["direct"][1]
    delayed_sha = expected["delayed"][1]
    deliveries = [e for e in ledger if e["action"] in {"paste", "delayed_paste"}
                  and e["ok"]]
    assert deliveries, "至少应有一次成功交付"
    # 精确字节：按交付路径分别比对离线期望（并行粘贴同样逐字节一致）。
    for entry in deliveries:
        assert entry["checker_verify_ok"] is True, entry
        assert entry["fmt"] == Format.TEXT, entry
        want = delayed_sha if entry["action"] == "delayed_paste" else direct_sha
        assert entry["sha256"] == want, (entry["action"], entry["sha256"], want)
    # 取消后的延迟渲染零字节。
    cancelled = [e for e in ledger if e["action"] == "delayed_paste" and not e["ok"]]
    assert cancelled and all(e["byte_count"] == 0 for e in cancelled)
    # h2 句柄仍存活时的重试：再次得到与首次完全相同的延迟渲染字节。
    retries = [e for e in ledger if e["action"] == "retry"]
    assert retries and retries[0]["ok"] and retries[0]["sha256"] == delayed_sha
    # 来源更新后的全部旧句柄重试零字节，且没有任何新载荷进入低敏侧。
    stale_retries = [e for e in stale_ledger if e["action"] == "retry"]
    assert len(stale_retries) == 2
    assert all(not e["ok"] and e["byte_count"] == 0
               and e["error"] == "HANDLE_DEAD" for e in stale_retries)
    # 新修订下仍可安全粘贴；精确字节按更新后的固定输入离线重算。
    from .wire import fingerprint
    fresh_sha = fingerprint(updated_frag.canonical())
    fresh = [e for e in stale_ledger if e["action"] == "paste" and e["ok"]]
    assert fresh and fresh[0]["sha256"] == fresh_sha
    assert fresh[0]["checker_verify_ok"] is True


# ----------------------------------------------------------------------
# 进程演练二（验收）：两个真实本地进程竞争同一延迟提供请求
# ----------------------------------------------------------------------

def acceptance_two_process_contention(topo: Topology) -> dict:
    issued = issue_delayed(topo, Format.TEXT)
    assert issued["ok"], issued
    handle = issued["handle"]
    revision_before = issued["revision"]

    # 来源更新使旧句柄失效（高敏侧动作，不经过低敏接收端）。
    rev_fragment = Fragment.synthetic(
        "ITEM-1", Format.TEXT, fields={"charset": "utf-8"})
    put_resp = owner_put(topo, fragment_to_dict(rev_fragment))
    # 修订号以属主响应为准（演练前来源可能已被更新过），不能硬编码。
    new_revision = put_resp["revision"]
    rev_fragment = rev_fragment.with_revision(new_revision)
    from .wire import fingerprint as _fp
    rev_direct_sha = _fp(rev_fragment.canonical())

    actions = [
        {"act": "retry", "handle": "shared"},
        {"act": "retry", "handle": "shared"},
    ]
    ledger_a, ledger_b = run_two_receivers_contending(
        topo, actions, preset_handles={"shared": handle})

    for name, ledger in (("receiver-A", ledger_a), ("receiver-B", ledger_b)):
        assert len(ledger) == 2, (name, ledger)
        for entry in ledger:
            assert entry["byte_count"] == 0, (name, entry)
            assert entry["error"] == "HANDLE_DEAD", (name, entry)
            assert "sha256" not in entry, (name, entry)
    total_bytes = sum(e["byte_count"] for e in ledger_a + ledger_b)
    assert total_bytes == 0

    # 嵌套格式替代：RTF 层引入阻断字段被拒；TEXT 层清洗后可交付，
    # 且字节等于离线 DELAYED->TEXT 期望；失效回放再次零字节。
    nested_actions = [
        {"act": "delayed", "as": "n", "target": Format.RTF},   # 谈判期即拒
        {"act": "paste", "requested": [Format.TEXT]},
        {"act": "retry", "handle": "shared"},
    ]
    nested_ledger = run_receiver(
        topo, nested_actions, preset_handles={"shared": handle})
    rtf_attempt = next(e for e in nested_ledger if e["action"] == "delayed_negotiate")
    assert not rtf_attempt["ok"] and rtf_attempt["byte_count"] == 0
    text_paste = next(e for e in nested_ledger if e["action"] == "paste")
    assert text_paste["ok"] and text_paste["sha256"] == rev_direct_sha
    replay = next(e for e in nested_ledger if e["action"] == "retry")
    assert not replay["ok"] and replay["byte_count"] == 0

    return {
        "handle": handle,
        "revision_when_issued": revision_before,
        "receiver_a": ledger_a,
        "receiver_b": ledger_b,
        "total_bytes_after_revoke": total_bytes,
        "nested_ledger": nested_ledger,
    }


# ----------------------------------------------------------------------

def run_all() -> int:
    print("== 离线：小模型全组合枚举 × planner × 独立检查器 ==")
    offline = offline_enumeration()
    print(f"组合数={offline['combination_count']} 三方分歧={offline['mismatches']}")
    print(f"TEXT 安全环字段闭包={offline['text_safe_ring_field_closure']}")
    print(f"TEXT 全图字段闭包（含显式引入边）={offline['text_full_graph_field_closure']}")
    assert offline["mismatches"] == 0
    assert not (set(offline["text_safe_ring_field_closure"])
                & {"internal_author", "source_path", "classification", "machine_sid"})
    absorbing = {s: offline["fsm_closure"][s] for s in (ST_CANCELLED, ST_REVOKED)}
    assert all(not any(v.values()) for v in absorbing.values())

    topo = start_topology()
    try:
        print("== 进程演练：取消回调 / 并行粘贴 / 失效重试 ==")
        drill = drill_three_roles(topo)
        print(f"成功交付次数={sum(1 for e in drill['ledger'] if e.get('ok') and e['action'] in {'paste','delayed_paste'})}")
        print("== 验收：两个真实本地进程竞争同一延迟请求 ==")
        acceptance = acceptance_two_process_contention(topo)
        print(f"失效后两进程合计新字节={acceptance['total_bytes_after_revoke']}")
        assert acceptance["total_bytes_after_revoke"] == 0
    finally:
        stop_topology(topo)

    report = {"offline": offline, "acceptance": {
        k: v for k, v in acceptance.items()
        if k in {"handle", "revision_when_issued", "total_bytes_after_revoke"}}}
    print("DRILL_OK " + json.dumps(report, sort_keys=True)[:400])
    return 0


if __name__ == "__main__":
    raise SystemExit(run_all())
