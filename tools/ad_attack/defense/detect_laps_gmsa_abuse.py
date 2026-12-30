"""LAPS/GMSA 滥用：未授权读取本地管理员密码或组托管服务账户密码

Source: CrossFeed defense rule (filled)
Domain: ad_attack / laps_gmsa_abuse
"""

from __future__ import annotations

from tools.blueteam.defense_matcher import keyword_hit

# Detection signature — 真实 IOC
SIGNATURE = {
    "attack_type": "laps_gmsa_abuse",
    "mitre_tactic": "TA0006",
    "domain": "ad_attack",
    "severity": "high",
    "description": "LAPS/GMSA 滥用：未授权读取本地管理员密码或组托管服务账户密码",
    "indicators": {
        "event_codes": [],
        "keywords": ['ms-mcs-admpwd', 'laps', 'gmsa', 'managedpassword', 'group managed service account'],
        "protocols": [],
        "fields": {},
    },
}


def detect(event: dict) -> bool:
    """检测事件是否命中本攻击特征。

    事件码是弱特征 (如 4624 登录、4662 目录访问，过于宽泛)，关键词/协议/字段是
    强特征。两者都有时需同时命中才告警，避免正常事件误报。
    """
    if not isinstance(event, dict):
        return False
    ind = SIGNATURE["indicators"]

    # 强特征：关键词 / 协议 / 字段
    text = " ".join(str(v).lower() for v in event.values())
    soft = keyword_hit(ind.get("keywords", []), text)
    if not soft:
        proto = str(event.get("protocol") or event.get("type") or "").lower()
        soft = bool(proto and ind.get("protocols") and proto in ind["protocols"])
    if not soft:
        soft = any(str(event.get(k)) == str(v) for k, v in ind.get("fields", {}).items())

    # 弱特征：事件码
    code = str(event.get("event_code") or event.get("event_id") or event.get("code") or "")
    code_hit = bool(code and ind.get("event_codes") and code in ind["event_codes"])

    has_soft = bool(ind.get("keywords") or ind.get("protocols") or ind.get("fields"))
    has_code = bool(ind.get("event_codes"))
    if has_soft and has_code:
        # 事件提供事件码 → 需 AND 防误报；未提供（普通日志）→ 强特征命中即可
        if code:
            return soft and code_hit
        return soft
    if has_soft:
        return soft                # 只有强特征：命中即告警
    return code_hit                # 只有事件码：命中即告警


def respond(event: dict) -> dict:
    """告警 + 处置建议。"""
    return {
        "action": "alert",
        "severity": SIGNATURE["severity"],
        "attack_type": SIGNATURE["attack_type"],
        "recommendations": ['审计 ms-Mcs-AdmPwd 属性的读取权限', '限制 GMSA 密码检索到授权主机', '监控异常账户对 LAPS 属性的访问'],
        "event": event,
    }
