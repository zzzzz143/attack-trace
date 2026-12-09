# DSH 精简评估：把「攻击溯源」做成智能体，该留什么、砍什么

> 评估对象：`C:\Users\20605\Desktop\dsh-desktop`（含上游子模块 `deepseek-harness/`，v0.2.2-rc.3，MIT）
> 评估基准：当前项目（Python 确定性管线 + LLM 润色），目标改为「智能体负责泛化」
> 口径：源码行数只统计 `packages/*/*/src` 下 `.ts/.tsx`，不含测试、样式、文档、生成物

---

## 0. 一句话结论

**你不需要「精简 DSH 源码」，你需要「只组合它的内核，把领域能力做成插件」。**

- DSH 全仓 **374 个包 / 52 万行** TS，但那是一个「桌面产品」的体量，不是「一个智能体」的体量。
- 与你的目标**明确无关**的代码约 **37 万行（71%）**：Web 前端 71 包、实验特性 63 包、Remote BFF、Cordis 自修改、Office、遥测；再加桌面壳 7.2 万行，整体闲置率约 **80%**。
- 真正要挂进进程的是 **约 60–70 个插件行**（≈130 个包 / 11 万行依赖闭包，含 40% 你不碰的胶水），其中你要读懂的 core + 工具层 **约 3.6 万行**，会改的 **< 1 万行**。
- 你要写的「泛化」代码在**领域层**（预计 3–5 千行 TS 或 Python），不在内核。
- 因此推荐路径是 **profile 化（加层）**，不是 **删减式 fork**：前者升级只需重跑回归，后者每次跟版都要手工 rebase。

---

## 1. 先认清：`dsh-desktop` 是三层，不是一层

| 层 | 位置 | 体量 | 对你 |
| :--- | :--- | ---: | :--- |
| 桌面壳 | `dsh-desktop/`（Electron：窗口/托盘/终端/更新/市场/Beta 镜像） | 自有 TS ≈ 7.2 万行 | **完全不要** |
| 上游框架 | `dsh-desktop/deepseek-harness/`（固定子模块，自己不改） | 374 包 / 52 万行 | **取子集** |
| 运行时 | npm 包 `@deepseek-ai/dsh`（`latest`=0.2.2-rc.1，`next`=0.2.2-rc.3） | — | **建议直接用 npm 版，先不编译仓库** |

要点：

1. **别从桌面壳起步。** 桌面壳的价值是「窗口 + 托盘 + 自动更新 + 插件市场」，你是跑批处理/研究，一样都用不上；它还会把你锁死在 Electron 的启动链里（Host generation、profile 私有目录、pnpm 服务）。
2. **别直接改子模块。** 上游仓库自己的 AGENTS.md 明确禁止在桌面分支里改它；对你同样成立——一旦改了，你就失去了「随时拉上游」这个最大的工程红利。
3. **可以用 npm 版跑起来。** `npm i -g @deepseek-ai/dsh@next` 即可得到 `dsh` 命令与 `web / headless / sdk / sdk-minimal / acp` 五个内置 profile 模板，不必先啃 374 包的构建。

---

## 2. 量化：不同 profile 会拖进来多少

依赖闭包（从 profile 的组合包出发，沿 `dependencies`/`peerDependencies` 递归）：

| 起点 | 包数 | src 行数 | 说明 |
| :--- | ---: | ---: | :--- |
| `dsh-web-app`（Web GUI） | 230 | 309,915 | 拖进全部 client 插件 |
| `dsh-base`（共享底座） | 164 | 140,874 | headless/web/sdk/acp 的第一层 |
| `dsh-headless` + base | 165 | 141,809 | 无 Host/HTTP/浏览器，一次性 runner |
| `dsh-sdk-minimal` | 125 | 120,699 | 显式手写整棵树，最接近「内核参考」 |
| **手挑内核**（sdk-minimal 去掉 SDK 服务层） | 85–95 | ~82,600 | 你实际要的运行时下限 |
| **内核 + 领域能力**（skill/web/subagent/审批/存储…） | ~130 | ~113,800 | 我建议的目标形态 |

> 注意「闭包行数」不等于「你要读的代码」：其中 40% 是 `session-format-v0..v4` 迁移、`util`、`boot` 这类你不碰的胶水。**你要读的面 ≈ core 1.4 万 + fs/shell/subprocess/sandbox 2.2 万 ≈ 3.6 万行，实际会改的 < 1 万行。**

---

## 3. 判定表（核心）

### 3.1 必须留：智能体的「操作系统」

这些少了就不是 agent 了，逐项都对应你现在的某个环节（括号里是它替你干的事）。

| 包/组 | 行数 | 作用 | 对应你现在的 |
| :--- | ---: | :--- | :--- |
| `core/agent`、`agent-loop`、`tools`、`system-prompt`、`agent-default-model` | ~7,900 | 轮次循环、工具注册与执行流水线、提示词组装 | `main_orchestrator` 的调度骨架 |
| `core/session` + `session-persistence-jsonl` + `session-format-*` | ~15,200 | 事件溯源日志、断点恢复、格式迁移 | `state.db` + 租约/续跑 |
| `llm/llm` + `llm-retry` + 一个适配器（`llm-pi-ai` 或 `llm-deepseek-api-key`） | 8,700 | 流式调用、重试、多模型 | `llm_analyzer` 的调用层 |
| `fs/*`（seam/local/sandbox/tool-fs/tool-fs-search） | 6,800 | read/write/edit/glob/grep | 报告落盘、读 CSV/证据 |
| `shell/*`（shell + bash/pwsh-local + sandbox 版 + tool-pwsh） | 4,600 | 受控命令执行（含后台任务） | `run_to_1000.ps1`、调试脚本 |
| `subprocess`、`sandbox`、`sandbox-policy` | ~10,100 | 进程树管理、写入边界、模式切换 | 并发闸、超时 |
| `interaction`（`user-approval`、`permission-presets`、`user-questions`） | ~2,800 | 审批/澄清/权限预设 | 「宁可未归属就问人」 |
| `compaction`、`spill`、`token-meter` | ~5,300 | 长会话压缩、大结果落盘、token 计量 | 你的 LLM 长度裁剪与缓存 |
| `context`（`agent-instructions`、`time-context`） | ~2,300 | AGENTS.md、当前时间上下文 | 「时间窗 ±6 小时」必须给模型 |
| `workspace`、`working-directory`、`storage`、`settings`、`credentials` | ~5,400 | 工作目录、KV、配置、密钥 | `.env` + `config.py` |
| `jobs`（+`tool-jobs`）、`todo`、`guard` | ~2,900 | 后台长任务、待办、防死循环 | 3–6 小时全量跑批 |
| `skill` + `skill-filesystem` + `tool-skill` | ~2,300 | **方法论即文件**（见 §5） | `项目梳理.md` 的内化 |
| `mcp/mcp-client` + `mcp-resources` | 2,050 | 把 Python 确定性能力挂成工具 | **你的主集成通道** |

### 3.2 建议留：直接服务于「泛化」

| 包/组 | 行数 | 为什么值 |
| :--- | ---: | :--- |
| `subagent` + spawn/fork + `tool-subagent` + control | ~6,000 | 多假设并行（同一告警 3 条解释各派一个子 agent 验证），是泛化最便宜的杠杆 |
| `tool-web` + `web` + 搜索/抓取 provider | ~3,500 | 查 CVE、指纹、ASN、威胁情报 |
| `plan`（plan-mode）、`goal`（+tool/round-driver）、`ask_user` | ~3,100 | 「先出方案再动手」「跨多轮收敛」「歧义澄清」 |
| `deliverables` + `tool-present` + `attachment` | ~3,400 | 报告即交付物；图片/证据快照 |
| `session-query` + `session-query-sqlite` | ~3,700 | 历史案例检索（「上次这类怎么判的」），泛化的记忆底座 |
| `schedule` + `tool-schedule` | 3,800 | 每日定时跑批（替代 PS1 计划任务） |

### 3.3 按需：取决于你要不要 GUI / 多机 / 自动化

| 组 | 包/行数 | 判定 |
| :--- | :--- | :--- |
| `client/*`（Web 浏览器端 71 包） | 171,435 | **只有在要做分析员工时**才要；否则一行不挂。`dsh-web-app` 一个 bundle 就把它全拖进来 |
| `host/*`（Web 服务、目录选择、静态资源） | 4,193 | 同 client，绑定一起 |
| `api/*`（Remote BFF、session/workspace controller） | 22,769 | 同 client；纯本地跑批不需要 RPC 网关 |
| `typert/*`（类型图生成/加载） | 10,153 | Remote 的类型基建，无 GUI 即无用 |
| `terminal` + `terminal-bash`（PTY 持久 shell） | 1,903 | 交互式场景才要；一次性命令用 `tool-pwsh` 足够 |
| `ssh/*` | 1,932 | 若你只在本地连库，不要；要远程执行再开 |
| `lsp/*` | 2,327 | 不是代码项目，不要 |
| `document` + `tool-office` | 1,917 | 你已经有 Python 的 docx/pptx 工具链，不要 |
| `workflow` + `ptc-runtime`（JS 编排沙箱） | 5,553 | **不要**。你的编排语言是 Python；PTC 会额外引入一套 sandboxed JS 语义 |
| `team`（共享任务板） | 1,231 | 单人/单 agent 不要；`subagent` 已够 |
| `sdk/*`（JSON-RPC 客户端/服务端） | 2,835 | 只有当你要「Python 主程序驱动 DSH」时才装（可行的替代架构） |
| `acp` | 1,664 | 面向 ZED 等编辑器，不要 |
| `preset`（agent preset 注册表） | 1,101 | 当你需要「巡检 agent / 溯源 agent / 报告 agent」三种能力集时再上 |
| `boot/plugin-manager` + `plugin-market` + `config-editor` + `hmr` | 7,300 | 运行时装插件、热重载：开发期有用，生产可关 |
| `bundle/*` | 1,446 | 保留你要用的那个模板即可 |

### 3.4 明确不要（与你无关的 71%）

| 组 | 包 | 行数 | 理由 |
| :--- | ---: | ---: | :--- |
| `client/*` | 71 | 171,435 | 浏览器 UI（chat、sidebar、dockkit、主题…） |
| `experimental/*` | 63 | 109,723 | liveshare、forge、voice、CUA、browser-use、webhook、ralph… |
| `extensions/*` | 4 | 25,436 | 让模型在运行时改自己插件树（`tool-cordis`），高风险且非目标 |
| `api/*` | 9 | 22,769 | Remote BFF |
| `typert/*` | 4 | 10,153 | 见上 |
| `test-support/*` | 8 | 10,983 | 测试基建，不装 |
| `host/*` | 9 | 4,193 | Web Host |
| `document`、`lsp`、`sdk`、`acp`、`workflow`、`ptc-runtime`、`telemetry`、`identity`、`feedback`、`computer-use`、`browser-use` | 20 | 15,552 | 逐项无需求 |
| **小计** | **188** | **370,244** | **= 全仓 src 的 71%** |
| 桌面壳（外层仓库自有） | — | ~72,000 | Electron 宿主、市场、Beta 镜像 |

另外两处「隐形负担」：

- **`dsh-base` 里的 DeepSeek 官方特性**：`deepseek-account`（1,442 行登录态）、`session-log-deepseek`、`deepseek-llm-api-extensions`、`plugin-package-inventory-deepseek`。你用校内 OpenAI 兼容端点，这几个都该关——它们只对官方 API 有意义。
- **遥测链**：`otel` + `session-telemetry-otel` + `anonymous-user-id` + `command-feedback`（约 1.2 千行 + 后台网络请求）。研究与内网场景默认关闭。

---

## 4. 三个可选方案（推荐 A）

### 方案 A：profile 化（推荐，零 fork）

```
dsh --profile trace --from-default-profile headless   # 复制 headless 为模板
dsh --profile trace --dump-config                     # 看清生效的组合树
dsh --profile trace "追溯 2026-11-02 的 inbound 告警，先给方案"
```

- `headless` 的设计目标就是「无 Host、无 HTTP、无浏览器的一次性 agent」——正是你要的壳。
- 裁剪 = 在 `$DSH_HOME/profiles/trace/cordis.patch.yml` 里给行打 `disabled: true`，**不删代码**。
- 扩展 = `dsh plugin add <你的包>`，或把包写进 profile 的 `dsh.profile.bundles`，用 bundle patch 插入自己的行。
- 升级 = `npm i -g @deepseek-ai/dsh@x.y.z` + 重跑回归；你的补丁层天然可复用。

**代价**：装下来的 `node_modules` 仍是完整发行包（磁盘占用大，但进程里不加载）。若你介意体积，用方案 A′：以 `sdk-minimal` 的写法自建一个「显式整棵树」的 bundle（30 行左右），只依赖需要的包——这一步可选，不建议一上来就做。

可直接开工的补丁骨架（行 id 取自 `packages/bundle/base/cordis.patch.yml`）：

```yaml
# $DSH_HOME/profiles/trace/cordis.patch.yml
# —— 关掉与目标无关的行 ——
- id: otel
  disabled: true
- id: session-telemetry-otel
  disabled: true
- id: command-feedback
  disabled: true
- id: deepseek-account
  disabled: true
- id: llm-deepseek-account
  disabled: true
- id: session-log-deepseek
  disabled: true
- id: deepseek-llm-api-extensions
  disabled: true
- id: plugin-package-inventory-deepseek
  disabled: true
- id: plugin-manager
  disabled: true
- id: tool-plugin-manager
  disabled: true
- id: config-editor
  disabled: true
- id: typert-gateway          # 无 Remote 时可试关，失败再恢复
  disabled: true
- id: remote-access
  disabled: true
- id: ptc-runtime
  disabled: true
- id: workflow-ptc
  disabled: true
- id: tool-workflow
  disabled: true
- id: agent-team
  disabled: true
- id: tool-agent-team
  disabled: true
- id: session-title-llm       # 每次开会话多一次模型调用，跑批时是纯浪费
  disabled: true
- id: session-query-sqlite    # 不做历史检索可关（openAt: never 已是默认）
  disabled: true

# —— 换成校内端点 ——
- id: llm-deepseek          # 只走校内端点时可关；保留也无害（只是多一条无密钥的路由）
  disabled: true
- id: llm-pi-ai
  config:
    providers:
      ustc:
        api: openai-completions
        baseURL: https://api.llm.ustc.edu.cn/v1
        apiKeyEnv: LLM_API_KEY
        models:
          - id: deepseek-flash-2
            contextWindow: 128000
- id: agent-default-model
  config:
    provider: ustc
    model: deepseek-flash-2

# —— 挂自己的领域工具（TS 插件包）——
- insert:
    - id: trace-tools
      name: 'dsh-trace-tools'
```

> 说明：`typert-gateway`/`remote-access` 属于 Remote 链，headless 下大概率可关，但**必须**用一次真实任务冒烟验证（`--dump-config` 只证明组合成功，不证明行为正确）。`session-title-llm` 关掉后标题退化为首句截断，正好。

### 方案 A′：自建「显式树」bundle（可选，追求体积/可控）

照抄 `packages/bundle/sdk-minimal/cordis.patch.yml` 的写法：不用 `dsh-base`，把 30–40 行显式写全，只留你要的服务。优点是「进程里有什么一目了然」，缺点是你得自己维护这棵树的服务依赖顺序（漏一行就是启动期报错）。**建议先跑通 A，再考虑 A′。**

### 方案 B：加层式 fork（只在必须改内核时才做）

如果你确实要改 `agent-loop`（比如把「证据不足 → 强制转人工」写进循环）：

- fork 只做**加法**：新增 `packages/domain/trace-*`，不改上游文件；
- 必须改上游行为时，优先用它的扩展点：`agent/pre-step`、`tools/pre-execute`、`tools/post-execute`、`agent/turn-stopping`、`system-prompt` 注册、`ctx.tools.guard()`；
- 真到不得不 patch 上游时，把改动压成 `patches/`（上游仓库本来就有 `patches/` 目录与 pnpm patch 机制），保持可 `rebase`。

### 方案 C：不用 DSH，自建循环（不推荐，但要知道代价）

一个「LLM + 工具 + 循环 + 会话持久化」的最小实现约 1.5–2 千行。你省下的是 6 万行依赖，付出的是：压缩策略、工具并发/取消、断点恢复、子 agent、审批、沙箱、MCP 接入全要自己写，且每一条都是你已经踩过坑的那类问题（超时、租约、幂等）。**除非你打算把「智能体框架」本身作为研究产出，否则不值。**

---

## 5. 泛化性不来自 DSH，来自这四层

这是本文最该被记住的部分。DSH 只提供「循环 + 工具 + 会话」，它不会让你的溯源更泛化。泛化要靠你把现有确定性能力**重新切分**：

### 5.1 工具层：把「函数」变成「可组合的证据原语」

你现在有 `utils.py` 里的一整套原语，它们是最值钱的资产。切成工具时遵守三条：

| 原则 | 做法 | 反例 |
| :--- | :--- | :--- |
| 返回**结构化证据**，不返回散文 | `{hops: [...], confidence: "port_exact", matched_at: "...", rule: "nat_l2"}` | 返回「该地址疑似由 222.195.81.x 转换」 |
| **一个工具只回答一个问题** | `reverse_nat` / `resolve_identity` / `device_trace` / `ip_verdict` 分开 | `trace_everything(ip)` 一把梭 |
| 失败也要**可判定** | `{status: "no_coverage" \| "no_session" \| "exhausted", evidence: {...}}` | 抛异常 / 返回空 |

建议第一批工具（直接映射现有函数）：

| 工具 | 底层 | 用途 |
| :--- | :--- | :--- |
| `alerts_list(date, direction?, severity?, category?, limit?)` | `raw_alerts` / 聚合 | 取待分析事件 |
| `nat_reverse(ip, port?, at, window_s?)` | `reverse_nat` / `natlog_pairs` | 出向/入向 NAT 反查，返回每一跳 |
| `identity_resolve(ip, at, window_s?)` | `resolve_identity` / `wired_crosscheck` | 账号归属 + 三种「没有结果」 |
| `device_locate(ip)` | `device_trace` / `arp_table` / `mac_table` | 交换机/端口/VLAN + 直连判定 |
| `ip_classify(ip)` | `ip_verdict` / `ip_classes` | 八类判定（含「未判定」） |
| `nat_ports_share(egress, port, at)` | `nat_sharing` / `ip_exclusive` | 端口是否唯一（共用出口判定） |
| `claim_audit(report)` | `claim_audit.py` | 复核报告里的账号 |
| `report_write(event_id, facts)` | `save_report` / `save_evidence` | 用工具返回值渲染模板（**模型不填数字**） |

> 落地形态二选一：**Python MCP server**（`mcp` 官方库，零 TS，`dsh-mcp-client` 直接挂）或 **TS 插件包**（`defineTool`，一个工具约 40 行，走 `ctx.tools.register`）。**建议先 MCP**：你的数据访问全在 Python，MCP 让你「一次改造，两处可用（DSH / 自己的脚本 / 未来别的框架）」。

### 5.2 方法论层：把「判定规则」写成 skill，而不是代码分支

`skill-filesystem` 会扫描目录下的 `SKILL.md`，模型按需加载。你现有的领域知识正好是「程序性知识」，天生适合 skill：

- `nat-two-layer/SKILL.md`：层由地址关系定义、不由表定义；校内持公网只转一次的两个坑；
- `unattributed-taxonomy/SKILL.md`：`no_session` / `no_coverage` / `exhausted` 三者的区别与措辞；
- `shared-egress/SKILL.md`：共用出口不指人，只做「出口+端口+时刻」反查；
- `device-side/SKILL.md`：MAC 数 1–8 才是接入口、VLAN 不承载即过期邻居、下游无此 MAC 就停；
- `report-contract/SKILL.md`：报告章节、置信度措辞、未归属必须写具体原因。

**这就是「泛化」的载体**：换一个校区/换一套数据源，你改的是 `SKILL.md` 和网段配置，不是改 Python，也不是改 DSH。这句话如果用一句话向外解释你的改进，就是它。

### 5.3 规划层：让 agent 决定「查什么、按什么顺序」

DSH 给的原语可以直接对上：

- `plan-mode`：先出「追溯方案」（查哪几张表、窗口多大、判据是什么），人批准后再执行；
- `todo_write`：把一次溯源拆成「取告警 → NAT → 身份 → 设备 → 交叉校验 → 出报告」，进度可见、可续；
- `subagent`：同一告警的多种解释并行验证（例如「是账号 A 的临时 IP」vs「是地址回收后的账号 B」），各带自己的证据回来；
- `jobs`：设备库大表查询易 90 秒超时 → 后台跑、轮询、可取消；
- `goal`：跨轮收敛（「把 11-02 的 inbound 跑完，未归属的逐条给原因」）。

### 5.4 验收层：把「不自证」变成可执行约束

你的项目最硬的资产是「模型不编数字」。在 agent 里要显式保住它：

1. `report_write` 只接受**工具返回值**的结构化 facts，数字由代码渲染；模型只产出「叙述段落」；
2. `claim_audit` 作为**可被模型调用的工具**（而不是事后脚本），agent 出报告前必须自检；
3. 每个结论带 `confidence` 与 `evidence_ref`，没有证据的结论落成 `unresolved` 并写原因；
4. 评估集：50–100 条已人工标注告警（跨 2–3 天、跨网段），指标见 §7。

---

## 6. 与现有 Python 的边界（别一步到位重写）

```
DSH 进程（Node）                          你的 Python（保留）
├─ agent-loop / session / tools           ├─ utils.py        数据访问与判定原语
├─ tool-pwsh（受控执行）                   ├─ analyze_*.py    分析器（可保留为批处理）
├─ mcp-client ──stdio──▶ trace_mcp_server ├─ graph.py        图
├─ skill-filesystem（方法论）               └─ state.db        队列/状态
└─ report 目录（fs 工具写）
```

- **不要**把 NAT 判定搬进 prompt；
- **不要**让 agent 直接写 SQL；SQL 只出现在工具内部（你已有 `guard_sql`）；
- **保留** `main_orchestrator` 作为「无人值守批处理」，agent 作为「疑难/交互/泛化验证」通道——两条路共用同一套 Python 原语，谁也不挡谁；
- 只有当某段编排被证明「每次都要人写 if/else」时，才把它升级成 agent 的 skill 或工具。

---

## 7. 落地路线（按周，可交付）

### P0（约 1 周）：跑通一条告警

1. `npm i -g @deepseek-ai/dsh@next`，`dsh --profile trace --from-default-profile headless`；
2. 用方案 A 的补丁关掉无关行，接校内端点（`openai-completions`），**先验证 function calling 稳定**（这是最大未知数）；
3. 写 `trace_mcp_server.py`，只暴露 4 个只读工具：`alerts_list` / `nat_reverse` / `identity_resolve` / `device_locate`；
4. 写 1 个 skill（`nat-two-layer`）；
5. 验收：给 3 条真实告警，agent 能自己调工具、给出链路、并且**不出现工具没返回的数字**。

### P1（约 2–3 周）：从「能查」到「能判」

- 加 `ip_classify` / `nat_ports_share` / `claim_audit` / `report_write`；
- 上 `plan` + `todo` + `subagent`；把「三种没有结果」写进 skill；
- 建评估集（50 条标注）与回归脚本：`归属准确率`、`未归属原因正确率`、`工具调用成功率`、`平均步数/成本`、`数字幻觉率`（报告数字与工具返回值不一致的条数，**目标 0**）。

### P2（约 1–2 月）：泛化与产品化

- 多站点配置化：把「网段/出口/NAT 层/认证源」外置成 YAML，agent 按配置选工具（这才是「换环境不改代码」）；
- 若要给人用，再考虑 `web-app`（+17 万行运行时）或直接用现有 `console/` 静态页 + 后端 API；
- 定时批处理交回 `schedule` 或继续用计划任务；
- 只有当 `headless` 的默认服务行为挡住你时，才考虑 A′ 显式树或 B 加层 fork。

**明确不要做**：全量 fork 374 包；一上来做 Web GUI；把 PTC/workflow 当编排层；接 computer-use/browser-use；在 prompt 里重写 NAT 规则。

---

## 8. 风险清单

| 风险 | 影响 | 缓解 |
| :--- | :--- | :--- |
| **预发布版本**（0.2.2-rc.3，`latest` 还是 rc.1） | API 漂移、包名/行 id 变化 | 锁死精确版本；升级只在有回归脚本时做；补丁层集中在一个文件 |
| **模型 tool calling 能力** | 端点若不稳，agent 架构失效 | P0 第一件事就是 20 条冒烟：并行调用、参数合法性、长上下文、超时 |
| **Cordis 心智模型**（服务/事件/可逆副作用） | 上手 1–2 天，团队推广成本 | 只让 1 人维护内核层；其他人只写 MCP 工具与 skill |
| **Windows 原生依赖**（node-pty、ACL 沙箱） | 安装/启动失败 | 用 `tool-pwsh` 而非持久 PTY；沙箱先 `workspace-write`，需要时 `danger-full-access` |
| **agent 有执行权 + 库凭据** | 越权操作、误删证据 | DB 只读账号；`sandbox-policy` + `user-approval`；报告目录写白名单 |
| **会话日志含内网 IP/账号** | 合规 | `$DSH_HOME` 指到受控盘；保留策略；必要时关 `session-log-deepseek` 与遥测 |
| **「泛化」被误解为「换个提示词」** | 评估不可信 | 用 §7 的 5 个指标，尤其「数字幻觉率」与「未归属原因正确率」 |

---

## 9. 附：数据口径与可复现命令

统计脚本（PowerShell，注册表口径：`packages/*/*/src/*.ts(x)`）：

```powershell
$root = 'C:\Users\20605\Desktop\dsh-desktop\deepseek-harness\packages'
$rows = Get-ChildItem $root -Directory | ForEach-Object {
  $group = $_.Name
  Get-ChildItem $_.FullName -Directory | ForEach-Object {
    $pj = Join-Path $_.FullName 'package.json'
    if (-not (Test-Path $pj)) { return }
    $j = Get-Content $pj -Raw | ConvertFrom-Json
    $f = Get-ChildItem (Join-Path $_.FullName 'src') -Recurse -File -Include *.ts,*.tsx -ErrorAction SilentlyContinue
    [pscustomobject]@{
      group = $group
      pkg   = $j.name
      loc   = ($f | ForEach-Object { (Get-Content $_.FullName | Measure-Object -Line).Lines } |
               Measure-Object -Sum).Sum
    }
  }
}
# 实测输出：pkgs=374 loc=520153
$rows | Group-Object group | Sort-Object Count -Descending |
  Select-Object Name, Count, @{ n = 'loc'; e = { ($_.Group | Measure-Object loc -Sum).Sum } }
```

依赖闭包：从 `packages/bundle/<name>/package.json` 的 `workspace:*` 依赖出发做 BFS，可复现上表 230/165/125 三个数。

关键文件位置（便于你自己核对）：

- 组合底座：`deepseek-harness/packages/bundle/base/cordis.patch.yml`（99 行插件清单，本文所有「行 id」都出自这里）
- 最小参考树：`deepseek-harness/packages/bundle/sdk-minimal/cordis.patch.yml`（30 行手写全树）
- 一次性 runner：`deepseek-harness/packages/bundle/headless/cordis.patch.yml`
- 工具作者规范：`deepseek-harness/docs/cookbook/adding-a-tool.md`（40 行一个工具）
- 扩展点地图：`deepseek-harness/docs/architecture.zh.md`（「新行为的归属位置」表）
- profile/patch 语义：`deepseek-harness/packages/boot/app-boot/README.zh.md#profiles`
- 多provider接入：`deepseek-harness/packages/llm/llm-pi-ai/README.md`（`baseURL`/`api: openai-completions`/`apiKeyEnv`）

---

## 10. 最后：三句话

1. **DSH 你要的只有六十来行插件**：循环、会话、工具、文件、shell、审批、压缩、skill、MCP。其余 71% 是别人的产品需求。
2. **裁的方式是 profile + patch，不是删代码**；真要改内核，用扩展点，别 diff 上游。
3. **泛化写在 skill 和工具契约里**，不在 prompt 里，也不在 DSH 里。DSH 只是让「换环境只改文件」这件事在工程上成立。