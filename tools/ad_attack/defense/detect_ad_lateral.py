"""AD 横向移动：PsExec/Impacket/WMI/SMB 等工具在域内横向执行

Source: rule_gauge domain_fracture fill (ad_attack β0 断裂，缺 lateral)
Domain: ad_attack / ad_lateral
"""

from __future__ import annotations

from tools.blueteam.defense_matcher import keyword_hit

# Detection signature — 真实 IOC
SIGNATURE = {
    "attack_type": "ad_lateral",
    "mitre_tactic": "TA0008",
    "domain": "ad_attack",
    "severity": "critical",
    "description": "AD 横向移动：PsExec/Impacket/WMI/SMB 等工具在域内横向执行",
    "indicators": {
        "event_codes": ['4624', '7045', '4688', '5145', '5140', '4776'],
        "keywords": [
            'psexec', 'psexesvc', 'paexec',
            'impacket', 'wmiexec', 'smbexec', 'atexec', 'dcomexec',
            'crackmapexec', 'pass the hash', 'pass-the-hash',
        ],
        "protocols": ['smb', 'wmi', 'winrm'],
        "fields": {},
    },
}


def detect(event: dict) -> bool:
    """检测事件是否命中本攻击特征。

    事件码是弱特征 (4624 登录、7045 服务安装等，过于宽泛)，关键词/协议/字段是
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
        "recommendations": [
            '立即隔离源主机，阻断横向扩散路径',
            '审计 4624 登录类型 3 的异常账户/源 IP，排查 Pass-the-Hash',
            '检查 7045 服务安装事件 (psexesvc) 和 WMI 远程执行痕迹',
            '重置受影响账户密码，排查 Kerberos 票据与 NTLM 中继',
        ],
        "event": event,
    }
