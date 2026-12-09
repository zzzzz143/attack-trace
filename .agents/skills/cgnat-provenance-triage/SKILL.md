---
name: cgnat-provenance-triage
description: 对具体攻击 IP、端口、账号或安全告警执行多源取证溯源、网络接入定位与 MITRE ATT&CK 跨阶段失陷闭环研判时启用。
---

# 多层 NAT 环境零幻觉攻击溯源与攻击链研判 SOP

执行安全告警调查或追查具体 IP/账号时，必须遵循确定性证据链与零先验防误判准则：

## 1. 先检查环境画像与地址拓扑角色
- 若当前环境尚未完成摸底（无有效环境画像或处于陌生网络），先启用 `env-auto-discovery` 技能探索数据源。
- 追查具体 IP 时，先调用 `classify_ip_role(ip)`（或结合已探明的 NAT 表查询并发内网主机基数）：
  - **多租户共享 NAT 出口（`is_shared_nat == true`）**：
    - **严禁**调用 `trace_l2_switch_port` 追查二层交换机端口（追到的只是网关接口而非真实终端）；
    - **严禁**仅凭公网 IP 跨时段串联攻击链（会导致多用户告警串户污染）；
    - **必须**凭「外网 IP + 源端口 + 告警时间 + 目的 IP」调用 `trace_nat_session`（或针对探明的 NAT/认证表执行窄窗口联合探针）收敛至唯一内网会话。
  - **动态接入终端或常规认证缺口**：
    - 按环境可用数据源依次联动 `probe_bras_session`、`probe_wireless_ac_client`、`probe_dns_footprint` 或 `run_readonly_sql_probe` 交叉印证终端实名账号、MAC 与接入位置。
  - **非共享单机/静态服务器资产**：
    - 调用 `trace_l2_switch_port` 沿 `ARP → MAC → 交换机级联端口` 下钻定位物理接入点。

## 2. 跨阶段 ATT&CK 攻击链闭环研判
- 锁定唯一真实账号或确认单机资产后，调用 `correlate_entity_kill_chain` 及 `search_historical_reports`：
  - 区分**单向边界试探（尤其是已被阻断的扫描探测）**与**双向失陷闭环（入向漏洞利用成功后出现出向远控回连、恶意域名解析、算力劫持或横向扩散）**。

## 3. 零幻觉输出契约（Fail-Closed）
- 正文中明确断言的 `归属账号：\`xxx\`` 或 `终端 MAC：\`xxx\`` 必须严格出自本次工具回执（`proved_accounts` / `proved_macs` 或只读 SQL 实测结果）。
- 若存在时间窗多候选冲突、NAT 端口未命中或日志缺失，如实输出证据缺口与待核查项，绝不猜测指认。
