# 网络攻击溯源与零先验环境自适应智能体工作区约定 (AGENTS.md)

本工作区兼容 **DeepSeek Harness (`dsh`)** 与 **Claude Code**：

1. **零先验环境自由探索（Zero-Prior Discovery）**：
   - 面对未知或新迁移的网络环境，**严禁预设服务器数量、数据库引擎类型、固定表名或网段划分**。
   - 优先使用 MCP `cgnat_soc` 中的 `discover_raw_endpoints`、`register_datasource`、`list_databases_and_tables`、`inspect_table_schema`、`run_readonly_sql_probe` 从零摸底数据源，经与用户对话确认后调用 `save_environment_mapping` 固化环境画像（详见技能 `env-auto-discovery`）。
2. **零幻觉与防串户铁律（Fail-Closed）**：
   - 多租户共享 NAT 出口（`is_shared_nat=true`）严禁直接下钻二层交换机端口、严禁仅按外网 IP 跨用户串联攻击链。
   - 严禁将空值占位符、网关隧道域标识或纯十六进制 MAC 字符串当作个人实名账号。
   - 任何明确归属断言必须有本次工具回执支撑；证据不足或存在多候选冲突时如实报告原因，绝不猜测。
3. **海量日志表只读查询护栏**：
   - 使用 `run_readonly_sql_probe` 对海量流水大表执行自定义统计或抽样时，必须携带窄时间范围过滤条件（如最新时间附近 3~5 分钟字面量区间）与 `LIMIT`，严禁全表无界扫描或任何写操作。
