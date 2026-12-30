"""SOAR Playbook Engine — 安全编排骨架.

把「响应」从单动作升级为多动作 playbook（trigger → 动作序列），
复用 dynamic_defense 的动作，提供 SOAR 编排的最小骨架。

playbook = trigger(条件匹配) + actions(顺序执行的动作序列)。
一个告警可命中多个 playbook，命中即顺序执行其所有动作。

区别于 responder 的单动作决策，SOAR 引擎支持「一个告警触发一串动作」
（如 critical → 封 IP + 红色警戒 + 记录案例），且 playbook 可自由扩展。

Usage:
    from tools.blueteam.soar import SoarEngine, default_playbooks
    soar = SoarEngine()
    results = soar.run({"attack_type": "lateral_movement", "severity": "critical",
                        "place": "lateral", "source": "10.0.0.5"})
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

# 行为链高危阶段 → 触发最高响应
CRITICAL_PLACES = {"lateral", "c2", "exfil", "impact"}


@dataclass
class Playbook:
    """一个 playbook：触发条件 + 动作序列。"""
    name: str
    trigger: Callable[[Dict, Dict], bool]           # (alert, context) -> bool
    actions: List[Callable[[Dict, Dict], Dict]]     # (alert, context) -> result
    description: str = ""


class SoarEngine:
    """SOAR 编排引擎 — 匹配 playbook 并顺序执行动作。"""

    def __init__(self, playbooks: Optional[List[Playbook]] = None):
        self.playbooks = playbooks if playbooks is not None else default_playbooks()

    def run(self, alert: Dict, context: Optional[Dict] = None) -> List[Dict]:
        """执行所有匹配 playbook 的动作序列，返回每个动作的结果。"""
        ctx = context or {}
        results: List[Dict] = []
        for pb in self.playbooks:
            try:
                if pb.trigger(alert, ctx):
                    for action in pb.actions:
                        results.append(action(alert, ctx))
            except Exception as e:
                results.append({"playbook": pb.name, "error": str(e)})
        return results


def _extract_ip(alert: Dict) -> str:
    """从告警提取源 IP。"""
    for k in ("source", "src", "src_ip"):
        v = alert.get(k)
        if v:
            return str(v).split(":")[0]
    return ""


def default_playbooks(defense=None) -> List[Playbook]:
    """默认 playbook 集 — 复用 dynamic_defense 的动作。

    Args:
        defense: 可注入 DynamicDefense 实例（测试时用 NullBackend）。
    """
    from tools.blueteam.dynamic_defense import DynamicDefense, ThreatLevel

    defense = defense or DynamicDefense()

    def act_block_and_red(alert, ctx):
        ip = _extract_ip(alert)
        detail = ""
        if ip:
            ok = defense.block_ip(ip, reason=f"soar:{alert.get('attack_type', '')}")
            detail += f"block_ip={ip}:{'ok' if ok else 'failed'}"
        defense.set_threat_level(ThreatLevel.RED)
        return {"action": "block_and_red", "executed": True, "detail": detail}

    def act_escalate(alert, ctx):
        defense.escalate(f"soar:{alert.get('attack_type', '')} "
                         f"(severity={alert.get('severity', '')})")
        return {"action": "escalate", "executed": True,
                "detail": f"level={defense.state.threat_level.value}"}

    def act_log(alert, ctx):
        return {"action": "log", "executed": True, "detail": "recorded"}

    return [
        Playbook(
            name="critical_chain",
            trigger=lambda a, c: (a.get("place") in CRITICAL_PLACES
                                  or a.get("severity") == "critical"),
            actions=[act_block_and_red, act_log],
            description="行为链高危阶段/严重告警 → 封 IP + 红色警戒",
        ),
        Playbook(
            name="escalate",
            trigger=lambda a, c: a.get("severity") in ("high", "medium"),
            actions=[act_escalate, act_log],
            description="中高危告警 → 升级威胁等级",
        ),
        Playbook(
            name="default_log",
            trigger=lambda a, c: (a.get("place") not in CRITICAL_PLACES
                                  and a.get("severity") != "critical"
                                  and a.get("severity") not in ("high", "medium")),
            actions=[act_log],
            description="兜底：低危告警仅记录",
        ),
    ]


__all__ = ["SoarEngine", "Playbook", "default_playbooks", "CRITICAL_PLACES"]
