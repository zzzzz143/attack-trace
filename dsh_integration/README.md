# DeepSeek Harness (`dsh`) & Claude-Code 无侵入式框架绑定说明

本目录将「校园网多层 CGNAT 攻击溯源与环境自发现系统」按 **DeepSeek Harness 官方 Cordis 全插件规范**挂载到你本地的 `D:\MoveToD\Desktop\dsh-desktop\deepseek-harness`（同时兼容 `C:\Users\20605\Desktop\Claude-Code`），**对上游两个框架仓库零文件改动、零污染**。

## 1. 目录结构与映射关系

| 文件 | 对应框架机制 | 作用 |
| :--- | :--- | :--- |
| `soc-provenance.patch.yml` | DeepSeek Harness `--patch` Overlay | 覆写 `system-prompt` 为安全溯源与环境自发现专家人设、开启 SQLite 会话检索，并通过 `@deepseek-ai/dsh-mcp-client` 将项目根目录的 `mcp_server.py`（13 个探针与溯源工具）注册进 `ctx.tools`（`mcp__cgnat_soc__*`） |
| `soc-sdk.patch.yml` | DeepSeek Harness `--profile sdk` Overlay | 供 Python 主程序通过官方 `deepseek_harness` JSON-RPC SDK 后台调用 `dsh` 会话 |
| `plugins/dsh-cgnat-epistemic-guard.mjs` | 原生 Cordis 插件 (`tools/post-execute` + `agent/turn-stopping`) | 在 Harness 事件总线上实时记录工具证实的 `proved_accounts` / `proved_macs` 回执，并在轮次结束时拦截无回执脑补归因 |
| `harness_bridge.py` | 官方 `deepseek-harness/python/sdk` 桥接器 | 动态加载本地 `deepseek_harness.DeepSeekHarness`，绑定隔离 `.dsh_home` 与持久化 `session_id` |
| `../.agents/skills/*/SKILL.md` | `@deepseek-ai/dsh-skill-filesystem` & Claude Skills | 提供 `env-auto-discovery`（陌生网络多轮对话摸底 SOP）与 `cgnat-provenance-triage`（五元组防串户溯源 SOP） |
| `../.mcp.json` & `../AGENTS.md` | Claude-Code 兼容入口 | 在本项目目录下启动 Claude-Code 时自动挂载同一套 `cgnat_soc` MCP 服务与规范 |

## 2. 快速启动方式

### 方式一：启动 DeepSeek Harness 官方 Web 多轮对话界面（推荐对话式环境探测体验）
1. 首次使用前初始化构建一次 `deepseek-harness` 依赖（只需跑一次）：
   ```powershell
   .\dsh_integration\launch_dsh.ps1 -Mode init
   ```
2. 启动带全套安全溯源工具与 Skills 的 DeepSeek Harness Web 对话界面（可在界面 Models 设置页填入你的 DeepSeek 官方 API Key 或科大校内 API）：
   ```powershell
   .\dsh_integration\launch_dsh.ps1 -Mode web
   ```
3. 打开界面后即可直接用自然语言多轮对话，例如：
   - *“我刚连上这三台数据库，请按 env-auto-discovery 技能帮我看看有哪些表、哪些表断流了、哪些公网 IP 是 CGNAT 出口？”*
   - *“帮我深挖 202.38.64.1 的攻击链和物理交换机接口。”*

### 方式二：在本项目自带可视化大屏 (`http://127.0.0.1:5050`) 中协同使用
- 本项目的 `web_platform.py` 已内置 `super_agent/` 运行时与 `harness_bridge.py` 状态检测；配置 `DEEPSEEK_API_KEY` / `LLM_API_KEY` 后，即可在大屏的 `🤖 Super-Agent 协同中枢` 中进行多轮对话派单与 P0 契约审批。
## Super-Agent 工单研判

设置 `SA_WORKER_BACKEND=harness` 后，工单由项目 Worker 收集证据，再交给 Harness 复核。研判使用单独的 `soc-review.patch.yml`，关闭文件和终端工具。工单归属及审批状态由现有 Watchdog 核验。

在 Super-Agent 页的模型配置中填写 OpenAI 兼容服务的 Base URL、模型名和 API Key，保存后当前服务进程会直接使用它。Harness 原生配置可通过 `DEEPSEEK_API_KEY`、`DSH_MODEL` 和 `DEEPSEEK_BASE_URL` 提供。原生配置在网页模型未配置时生效，留空 `DEEPSEEK_BASE_URL` 使用 SDK 默认端点。缺少凭据或 SDK 调用失败时，工单保留内置 Worker 的结论。

GPU 的研判配置已验证 `deepseek-harness-sdk==0.2.3a3` 及其同版本运行时。使用私有 SSH 转发时，安装 `requests-unixsocket`，并设置 `CH_SOCKET`、`CH2_SOCKET`、`DB_SOCKET`。
