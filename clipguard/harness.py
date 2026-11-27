"""本地多进程编排：拉起真实子进程、驱动场景、收集低敏侧字节账本。

拓扑（全部绑定 127.0.0.1，端口由内核分配并经 READY 行回传）：

    属主 owner ──┐
                 ├── 门禁 guard ── 检查器 checker
    编排器(本模块)─┘                （独立第二实现）
                    │
                    ▼  仅接收端显式拉取
              接收端 receiver（一个或两个真实子进程）

编排器只扮演测试控制器：在高敏侧调用属主制造来源更新，在低敏侧
启动接收进程并断言账本；它本身不绕过任何门禁检查。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from dataclasses import dataclass

from .procs.common import Addr, rpc

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MODULES = {
    "owner": "clipguard.procs.owner",
    "checker": "clipguard.procs.checker_proc",
    "guard": "clipguard.procs.guard",
    "receiver": "clipguard.procs.receiver",
}


@dataclass(frozen=True, slots=True)
class Topology:
    owner: Addr
    checker: Addr
    guard: Addr
    processes: tuple[subprocess.Popen, ...]


def _child_env() -> dict:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    # 不使用 -I：隔离模式会忽略 PYTHONPATH。仓库根经 cwd 注入 sys.path，
    # 同时显式置空用户站点变量，保证只解析本仓库内的 clipguard 包。
    env["PYTHONPATH"] = _REPO_ROOT
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _spawn(module: str, *extra: str) -> tuple[subprocess.Popen, int]:
    proc = subprocess.Popen(
        [sys.executable, "-m", module, "--port", "0", *extra],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=_REPO_ROOT,
        env=_child_env(),
    )
    assert proc.stdout is not None
    first = proc.stdout.readline().strip()
    if not first.startswith("READY "):
        err = proc.stderr.read() if proc.stderr else ""
        raise RuntimeError(f"{module} 未正常就绪：{first!r}\n{err}")
    return proc, int(first.split()[1])


def start_topology() -> Topology:
    owner_p, owner_port = _spawn(_MODULES["owner"])
    checker_p, checker_port = _spawn(_MODULES["checker"])
    guard_p, guard_port = _spawn(
        _MODULES["guard"],
        "--owner-port", str(owner_port),
        "--checker-port", str(checker_port),
    )
    return Topology(
        owner=Addr("127.0.0.1", owner_port),
        checker=Addr("127.0.0.1", checker_port),
        guard=Addr("127.0.0.1", guard_port),
        processes=(owner_p, checker_p, guard_p),
    )


def stop_topology(topo: Topology) -> None:
    for proc in topo.processes:
        if proc.poll() is None:
            proc.terminate()
    for proc in topo.processes:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


# ----------------------------------------------------------------------
# 高敏侧控制：来源对象更新/移除（用于触发句柄失效）
# ----------------------------------------------------------------------

def owner_put(topo: Topology, fragment_dict: dict, item_id: str = "ITEM-1") -> dict:
    return rpc(topo.owner, {"op": "PUT", "item_id": item_id,
                            "fragment": fragment_dict})


def owner_remove(topo: Topology, fmt: str, item_id: str = "ITEM-1") -> dict:
    return rpc(topo.owner, {"op": "REMOVE", "item_id": item_id, "fmt": fmt})


def issue_delayed(topo: Topology, target_fmt: str, item_id: str = "ITEM-1") -> dict:
    return rpc(topo.guard, {"op": "DELAYED_NEGOTIATE", "item_id": item_id,
                            "target_fmt": target_fmt, "cross_level": True})


# ----------------------------------------------------------------------
# 低敏侧：启动真实接收端子进程并取回账本
# ----------------------------------------------------------------------

def run_receiver(topo: Topology, actions: list[dict], *,
                 preset_handles: dict | None = None,
                 item_id: str = "ITEM-1") -> list[dict]:
    spec = {
        "guard_port": topo.guard.port,
        "checker_port": topo.checker.port,
        "item_id": item_id,
        "cross_level": True,
        "preset_handles": preset_handles or {},
        "actions": actions,
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", _MODULES["receiver"]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=_REPO_ROOT,
        env=_child_env(),
    )
    out, err = proc.communicate(json.dumps(spec), timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"接收端进程退出码 {proc.returncode}\n{err}")
    for line in out.splitlines():
        if line.startswith("LEDGER "):
            return json.loads(line[len("LEDGER "):])
    raise RuntimeError(f"接收端未输出账本：\n{out}\n{err}")


def run_two_receivers_contending(topo: Topology, actions: list[dict],
                                 preset_handles: dict) -> tuple[list[dict], list[dict]]:
    """两个真实本地接收进程并发运行同一动作序列（竞争同一延迟句柄）。"""
    results: dict[str, list[dict]] = {}
    errors: list[Exception] = []

    def worker(name: str) -> None:
        try:
            results[name] = run_receiver(
                topo, [dict(a) for a in actions],
                preset_handles=dict(preset_handles),
            )
        except Exception as exc:  # 跨线程回传，避免静默吞掉
            errors.append(exc)

    t1 = threading.Thread(target=worker, args=("r1",))
    t2 = threading.Thread(target=worker, args=("r2",))
    t1.start(); t2.start()
    t1.join(timeout=90); t2.join(timeout=90)
    if errors:
        raise errors[0]
    return results["r1"], results["r2"]
