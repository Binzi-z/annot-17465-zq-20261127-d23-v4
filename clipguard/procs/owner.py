"""来源属主进程（HIGH 侧）：持有合成分片与延迟句柄表。

只对门禁提供服务，从不直接连接低敏接收端。支持的固定操作：
  GET_ITEM     —— 返回来源对象当前修订的完整快照
  PUT          —— 来源对象更新：修订号 +1、清空全部旧延迟句柄
  REMOVE       —— 移除单个格式分片
  ISSUE_HANDLE —— 发放确定性延迟句柄并登记目标格式
  RENDER       —— 仅对存活句柄返回渲染字节；失效句柄返回 HANDLE_DEAD
  CANCEL_HANDLE / EXPIRE_HANDLE —— 显式取消/过期
"""

from __future__ import annotations

import threading

from ..conversions import ConversionGraph
from ..fragments import ClipItem, build_training_item
from ..wire import fragment_envelope
from .common import (
    item_to_snapshot,
    new_handle_id,
    run_server,
    fragment_from_dict,
)


class OwnerState:
    def __init__(self, item: ClipItem | None = None) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, ClipItem] = {
            (item or build_training_item()).item_id: item or build_training_item()
        }
        self._handle_counter = 0
        self.graph = ConversionGraph()

    def dispatch(self, req: dict) -> dict:
        op = req.get("op")
        with self._lock:
            handler = {
                "GET_ITEM": self._get_item,
                "PUT": self._put,
                "REMOVE": self._remove,
                "ISSUE_HANDLE": self._issue_handle,
                "RENDER": self._render,
                "CANCEL_HANDLE": self._cancel,
                "EXPIRE_HANDLE": self._expire,
                "RESET": self._reset,
                "PING": lambda r: {"ok": True, "pong": True},
            }.get(op)
            if handler is None:
                return {"ok": False, "error": "UNKNOWN_OP", "detail": op}
            try:
                return handler(req)
            except KeyError as exc:
                return {"ok": False, "error": "NO_SUCH_ITEM", "detail": str(exc)}

    def _item(self, req: dict) -> ClipItem:
        return self._items[req["item_id"]]

    def _get_item(self, req: dict) -> dict:
        return {"ok": True, "snapshot": item_to_snapshot(self._item(req))}

    def _put(self, req: dict) -> dict:
        item = self._item(req)
        frag = fragment_from_dict(req["fragment"])
        # 来源对象更新：put 内部修订号 +1 并清空全部旧句柄。
        item.put(frag)
        return {"ok": True, "revision": item.revision,
                "revoked_handles": True}

    def _remove(self, req: dict) -> dict:
        item = self._item(req)
        item.revision += 1
        removed = item.fragments.pop(req["fmt"], None) is not None
        item.delayed_handles.clear()  # 任一来源变更都使延迟句柄整体失效
        return {"ok": True, "removed": removed, "revision": item.revision,
                "revoked_handles": True}

    def _issue_handle(self, req: dict) -> dict:
        item = self._item(req)
        self._handle_counter += 1
        handle = new_handle_id(item.item_id, self._handle_counter)
        target = req["target_fmt"]
        item.issue_delayed_handle(target, handle)
        return {"ok": True, "handle": handle, "target_fmt": target,
                "revision": item.revision}

    def _render(self, req: dict) -> dict:
        item = self._item(req)
        handle = req["handle"]
        if not item.is_handle_live(handle):
            # 失效回放/旧句柄重试在这里被源头拒绝：零字节响应。
            return {"ok": False, "error": "HANDLE_DEAD",
                    "detail": f"{handle} 已失效或从未发放，拒绝渲染（零字节）",
                    "bytes": 0}
        target = item.delayed_handles[handle]
        # 找到该目标格式的合成渲染来源；优先 DELAYED 分片。
        seed = item.get("DELAYED") or item.get("TEXT")
        if seed is None:
            return {"ok": False, "error": "NO_RENDER_SOURCE", "bytes": 0}
        chain = _path_or_none(self.graph, seed.fmt, target)
        if chain is None:
            return {"ok": False, "error": "NO_CONVERSION_PATH",
                    "detail": f"{seed.fmt}->{target} 无固定转换路径", "bytes": 0}
        result = self.graph.apply_path(seed, chain)
        env = fragment_envelope("DELIVER", result.fragment,
                                handle=handle, revision=item.revision)
        return {"ok": True, "envelope": env, "bytes": len(result.fragment.canonical())}

    def _cancel(self, req: dict) -> dict:
        item = self._item(req)
        existed = item.is_handle_live(req["handle"])
        item.revoke_handle(req["handle"])
        return {"ok": True, "was_live": existed, "state": "CANCELLED", "bytes": 0}

    def _expire(self, req: dict) -> dict:
        item = self._item(req)
        existed = item.is_handle_live(req["handle"])
        item.revoke_handle(req["handle"])
        return {"ok": True, "was_live": existed, "state": "EXPIRED", "bytes": 0}

    def _reset(self, req: dict) -> dict:
        """恢复标准训练来源对象，保证集成测试间相互独立。"""
        fresh = build_training_item()
        self._items[fresh.item_id] = fresh
        return {"ok": True, "revision": fresh.revision}


def _path_or_none(graph, start, goal):
    from collections import deque
    if start == goal:
        return ()
    queue = deque([start])
    parent = {start: None}
    while queue:
        node = queue.popleft()
        for edge in graph.out_edges(node):
            if edge.dst not in parent:
                parent[edge.dst] = (node, edge)
                if edge.dst == goal:
                    queue.clear()
                    break
                queue.append(edge.dst)
    if goal not in parent:
        return None
    chain = []
    node = goal
    while node != start:
        prev, edge = parent[node]
        chain.append(edge)
        node = prev
    return tuple(reversed(chain))


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="clipguard 来源属主进程")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)
    state = OwnerState()
    run_server(args.port, state.dispatch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
