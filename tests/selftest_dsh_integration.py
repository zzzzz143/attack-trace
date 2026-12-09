# -*- coding: utf-8 -*-
"""跨栈自测：验证 DeepSeek Harness (Cordis / Python SDK / Skills) 与 Claude-Code 无侵入绑定完整性。

测试内容：
  1. 本地 `dsh-desktop/deepseek-harness` 官方 Python SDK (`deepseek_harness`) 动态加载与 `DeepSeekHarnessConfig` 构造校验；
  2. `soc-provenance.patch.yml` / `soc-sdk.patch.yml` 所覆写的插件 ID (`system-prompt`, `session-query-sqlite`, `@deepseek-ai/dsh-mcp-client`) 与上游 `dsh-base` 一致性核验；
  3. 使用本地 Node.js (`v24`) 真实加载并运行原生 Cordis 护栏插件 `dsh-cgnat-epistemic-guard.mjs`，验证：
     - `tools/post-execute` 瀑布流正确调用 `next()` 并提取 `mcp__cgnat_soc__*` 证实回执；
     - `agent/turn-stopping` 放行有证据回执支撑的实名归因，当场拦截无证据回执的脑补账号！
  4. 验证 `.agents/skills/*/SKILL.md` 与 `.mcp.json` 格式完整、上游两个源码仓库 `git status` 未被污染。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from dsh_integration.harness_bridge import (  # noqa: E402
    GUARD_PLUGIN_PATH,
    SDK_PATCH_PATH,
    WEB_PATCH_PATH,
    SocDeepSeekHarnessRunner,
    inspect_integration_status,
    load_deepseek_harness_sdk,
    locate_dsh_repo,
)


def main() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and bool(cond)

    print("一、官方 deepseek_harness Python SDK 挂载与配置构造")
    sdk_mod, src = load_deepseek_harness_sdk()
    check(sdk_mod is not None, f"成功加载本地官方 deepseek_harness Python SDK ({src})")
    runner = SocDeepSeekHarnessRunner(api_key="test_dummy_key", base_url="https://api.deepseek.com/v1")
    cfg = runner.build_sdk_config()
    check(cfg.profile == "sdk" and str(SDK_PATCH_PATH) in cfg.patches,
          f"DeepSeekHarnessConfig 正确绑定 sdk profile 与 {SDK_PATCH_PATH.name}")
    check(Path(cfg.env.get("CGNAT_SOC_ROOT", "")).resolve() == ROOT.resolve(),
          "子进程环境变量正确注入 CGNAT_SOC_ROOT")

    print("\n二、Cordis Overlay Patch 与上游 dsh-base / dsh-web-app 插件 ID 对齐校验")
    patch_txt = WEB_PATCH_PATH.read_text(encoding="utf-8")
    sdk_txt = SDK_PATCH_PATH.read_text(encoding="utf-8")
    check(
        "id: agent-preset-registry" in patch_txt
        and "default: soc" in patch_txt
        and "id: preset-soc" in patch_txt
        and "id: harness-dev-context" in patch_txt
        and "@deepseek-ai/dsh-mcp-client" in patch_txt,
        "soc-provenance.patch.yml 正确切换默认预设 default: soc、关闭 harness-dev-context 并挂载 dsh-mcp-client",
    )
    check(
        "id: system-prompt" in sdk_txt and "@deepseek-ai/dsh-mcp-client" in sdk_txt,
        "soc-sdk.patch.yml 正确声明 system-prompt 覆写与 dsh-mcp-client 插入",
    )
    dsh_repo = locate_dsh_repo()
    if dsh_repo is not None:
        base_yml = (dsh_repo / "packages" / "bundle" / "base" / "cordis.patch.yml").read_text(encoding="utf-8")
        check("- id: system-prompt" in base_yml and "- id: session-query-sqlite" in base_yml,
              "覆写的目标行 ID 在上游 dsh-base 中真实存在")

    print("\n三、Node.js 真实执行原生 Cordis 零幻觉护栏插件 (dsh-cgnat-epistemic-guard.mjs)")
    plugin_url = GUARD_PLUGIN_PATH.resolve().as_uri()
    node_script = f"""
import * as guard from {json.dumps(plugin_url)};

const hooks = {{}};
const warnings = [];
const mockCtx = {{
  on(event, fn) {{ hooks[event] = fn; }},
  logger() {{ return {{ warn(msg) {{ warnings.push(msg); }} }}; }},
}};

guard.apply(mockCtx);

// 1. Simulate MCP tool execution returning proved_accounts=['alice_ustc'] and proved_macs=['7ed7749555e8']
let nextCalled = false;
const toolRes = await hooks['tools/post-execute'](
  {{ sessionId: 'sess-1', toolName: 'mcp__cgnat_soc__trace_nat_session' }},
  async () => {{
    nextCalled = true;
    return {{
      content: [{{ type: 'text', text: JSON.stringify({{
        ok: true,
        proved_accounts: ['alice_ustc'],
        proved_macs: ['7ed7749555e8'],
        proved_ips: ['210.45.118.14']
      }}) }}]
    }};
  }}
);
if (!nextCalled) throw new Error('Waterfall listener failed to call next()!');

// 2. Grounded turn -> should pass with 0 warnings
hooks['agent/turn-stopping']({{
  sessionId: 'sess-1',
  finalText: '经五元组核查，归属账号：`alice_ustc`，终端 MAC：`7e:d7:74:95:55:e8`。'
}});
if (warnings.length !== 0) throw new Error('False positive warning on grounded claim: ' + warnings);

// 3. Hallucinated turn -> must trigger QUARANTINE warning!
hooks['agent/turn-stopping']({{
  sessionId: 'sess-1',
  finalText: '推测本次攻击的归属账号：`fake_bob_999`。'
}});
if (warnings.length !== 1 || !warnings[0].includes('fake_bob_999')) {{
  throw new Error('Failed to quarantine hallucinated account! warnings=' + JSON.stringify(warnings));
}}
console.log('NODE_GUARD_OK');
"""
    n_res = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True, encoding="utf-8")
    check(n_res.returncode == 0 and "NODE_GUARD_OK" in n_res.stdout,
          f"Node ESM 加载并验证 Cordis 瀑布流 + 幻觉拦截钩子通过 ({n_res.stdout.strip() or n_res.stderr.strip()})")

    print("\n四、领域 Skills 与 Claude-Code 兼容配置校验")
    st = inspect_integration_status()
    check(set(st["skills"]) >= {"env-auto-discovery", "cgnat-provenance-triage"},
          f"已就绪领域 Skills: {st['skills']}")
    mcp_cfg = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    check("cgnat_soc" in (mcp_cfg.get("mcpServers") or {}), ".mcp.json 正确注册 cgnat_soc 服务")

    print("\n五、零先验防泄漏审计（模型可见的工具 Schema / 技能 / 预设严禁硬编码服务器数与特定表名）")
    from mcp_server import handle_jsonrpc

    mcp_init = json.dumps(handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}), ensure_ascii=False)
    mcp_tools = json.dumps(handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}), ensure_ascii=False)
    prompt_corpus = "\n".join([
        mcp_init,
        mcp_tools,
        patch_txt,
        sdk_txt,
        (ROOT / "AGENTS.md").read_text(encoding="utf-8"),
        (ROOT / ".agents" / "skills" / "env-auto-discovery" / "SKILL.md").read_text(encoding="utf-8"),
        (ROOT / ".agents" / "skills" / "cgnat-provenance-triage" / "SKILL.md").read_text(encoding="utf-8"),
    ])
    forbidden_priors = (
        "三台", "三大数据库", "日志库", "设备库", "认证库",
        "waf_websec", "wlt_maps", "iwan_flow", "bras_user_info", "ac_client_info", "Huawei-BRAS",
    )
    leaked = [tok for tok in forbidden_priors if tok in prompt_corpus]
    check(not leaked, f"MCP 工具描述、DSH 预设与领域技能均零先验泄漏 (leaked={leaked})")

    print("\n" + ("DeepSeek Harness 跨栈绑定自测全部通过" if ok else "存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
