# Changelog

## v0.3.0 — 2026-12-30

### 新增

- **规则共享匹配器** `tools/blueteam/defense_matcher.py` — `keyword_hit` 用 lookaround 词边界
  替代朴素子串匹配，消除短 keyword（`rat` 命中 `operation` 等）导致的误报；40+ 条规则接入
- **1 条检测规则** `detect_ad_lateral.py` — AD 横向移动（PsExec / Impacket / WMI / SMB，TA0008）；检测规则 **62 → 63**
- **SOAR 编排骨架** `soar.py` — `SoarEngine` + `default_playbooks`（critical_chain / escalate / default_log，复用 dynamic_defense 动作）
- **真实攻击 IOC 真实性基准** — `defense_benchmark.py` 新增 `real_attacks` 段（6 个真实攻击事件应命中目标规则且不误报其它规则），配套 `data/defense/benchmark.yaml`

### 修复

- 规则 IOC 补全：dcsync 属性 GUID、lsass Sysmon Event 10、C2 `-nop`、powershell_exec 去 `powershell` 过宽词、mobile_malware `rat` → 具体 RAT 家族
- OWASP 规则 `improper_output_handling` / `sensitive_info_disclosure` 收敛过宽关键词
  （SQLi 载荷不再误触 AI 输出规则）
- `realtime_source.py` 解析事件保留 `data_map`（Data 的 Name 属性，供区分源/目标）

## v0.2.0 — 2026-11-13

### 新增

- **4 个防御手段**（纯 Python 标准库，零依赖）：
  - `fim.py` — 文件完整性监控（SHA-256 基线，检测新增/修改/删除）
  - `honeytoken.py` — 金丝雀诱饵（账号/凭证/文件/URL，触碰即告警）
  - `yara_engine.py` — 轻量 YARA 特征匹配（22 规则，文本/regex/hex + any/all/N 条件）
  - `block_backend.py` — 封 IP 后端抽象（`WindowsFirewallBackend` / `NullBackend` 可注入）
- **2 条检测规则**：
  - `detect_recon_scan.py` — 网络侦察（TA0043）
  - `detect_data_staging.py` — 数据收集（TA0009）
- 检测规则 **60 → 62**

### 修复

- `tool_invoker` 悬空依赖 — 补精简版纯 `subprocess` 实现，修复 `honeypot` / `threat_hunt` / `harden` / `firewall` 调用外部工具（nmap/docker 等）时 `ModuleNotFoundError`

### 合规（重要）

- 撤回 `dns_security`（香农熵属信息论技术范畴，专利保留）
- 移除 `discovery` schema（来源常量映射专利模块清单）

## v0.1.0 — 2026-10-25

- 首次发布：AI 防御端开源版（Apache-2.0），60 条检测规则跨 8 域，蜜罐/IDS/防火墙/加固/巡逻/狩猎/动态防御等核心模块。
