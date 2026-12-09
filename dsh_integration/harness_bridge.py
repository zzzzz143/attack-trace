# -*- coding: utf-8 -*-
"""Bridge between our CGNAT SOC Provenance System and the local DeepSeek Harness (`deepseek_harness`) SDK.

Non-invasively binds to `D:\\MoveToD\\Desktop\\dsh-desktop\\deepseek-harness` (without modifying
a single file inside `dsh-desktop` or `Claude-Code`):
  1. Dynamically loads the official `deepseek_harness` Python SDK (`DeepSeekHarness`, `DeepSeekHarnessConfig`);
  2. Configures an isolated `DSH_HOME` (`dsh_integration/.dsh_home`) and injects
     `dsh_integration/soc-sdk.patch.yml` so every `dsh` session automatically mounts our
     13-tool `cgnat_soc` MCP server, custom SOC persona, and `.agents/skills/*`;
  3. Maps each SOC Ticket (`TKT-...`) to a durable `dsh` `session_id` (supporting `resume_session`),
     while keeping our Out-of-Loop Epistemic Watchdog active on every returned turn!
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import config

INTEGRATION_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = INTEGRATION_DIR.parent
ISOLATED_DSH_HOME = INTEGRATION_DIR / ".dsh_home"
WEB_PATCH_PATH = INTEGRATION_DIR / "soc-provenance.patch.yml"
SDK_PATCH_PATH = INTEGRATION_DIR / "soc-sdk.patch.yml"
REVIEW_PATCH_PATH = INTEGRATION_DIR / "soc-review.patch.yml"
REVIEW_RUNTIME_VERSION = "0.2.3a3"
GUARD_PLUGIN_PATH = INTEGRATION_DIR / "plugins" / "dsh-cgnat-epistemic-guard.mjs"

# Candidate paths for the user's local DeepSeek Harness & Claude-Code repositories
DSH_DESKTOP_CANDIDATES = (
    Path(r"D:\MoveToD\Desktop\dsh-desktop"),
    Path(r"C:\Users\20605\Desktop\dsh-desktop"),
)
CLAUDE_CODE_CANDIDATES = (
    Path(r"C:\Users\20605\Desktop\Claude-Code"),
    Path(r"D:\MoveToD\Desktop\Claude-Code"),
)


def locate_dsh_repo() -> Path | None:
    env_override = os.environ.get("DSH_REPO_DIR")
    if env_override and Path(env_override).is_dir():
        return Path(env_override).resolve()
    for base in DSH_DESKTOP_CANDIDATES:
        sub = base / "deepseek-harness"
        if sub.is_dir():
            return sub.resolve()
    return None


def locate_claude_code_repo() -> Path | None:
    for p in CLAUDE_CODE_CANDIDATES:
        if p.is_dir():
            return p.resolve()
    return None


def load_deepseek_harness_sdk() -> tuple[Any | None, str]:
    """Import official `deepseek_harness` SDK from pip or local `dsh-desktop/deepseek-harness/python/sdk/src`."""
    try:
        import deepseek_harness  # type: ignore
        return deepseek_harness, "installed_package"
    except ImportError:
        pass

    repo = locate_dsh_repo()
    if repo is not None:
        sdk_src = repo / "python" / "sdk" / "src"
        if (sdk_src / "deepseek_harness" / "__init__.py").is_file():
            s_path = str(sdk_src)
            if s_path not in sys.path:
                sys.path.insert(0, s_path)
            try:
                import deepseek_harness  # type: ignore
                return deepseek_harness, str(sdk_src)
            except Exception as exc:  # noqa: BLE001
                return None, f"import_failed: {type(exc).__name__}: {exc}"
    return None, "not_found"


def resolve_dsh_executable() -> tuple[str | None, tuple[str, ...] | None, str]:
    """Locate an executable `dsh` launcher (global `dsh` bin or built `apps/cli/lib/bin.js`)."""
    sibling = Path(sys.executable).with_name("dsh.exe" if os.name == "nt" else "dsh")
    if sibling.is_file():
        return str(sibling), None, "virtualenv_dsh"
    which_dsh = shutil.which("dsh")
    if which_dsh:
        return which_dsh, None, "system_path_dsh"

    repo = locate_dsh_repo()
    if repo is not None:
        # Check built CLI artifact (`pnpm run build:artifacts`)
        for rel in ("apps/cli/lib/bin.js", "apps/cli/dist/bin.js", "apps/cli/bin/dsh.js"):
            cand = repo / rel
            if cand.is_file() and (repo / "node_modules").is_dir():
                node_bin = shutil.which("node") or "node"
                args = (
                    node_bin,
                    str(cand),
                    "--profile",
                    "sdk",
                    "--patch",
                    str(SDK_PATCH_PATH),
                )
                return None, args, f"built_artifact:{cand}"
    return None, None, "not_built_yet"


def inspect_integration_status(api_key_override: str = "") -> dict[str, Any]:
    dsh_repo = locate_dsh_repo()
    cc_repo = locate_claude_code_repo()
    sdk_mod, sdk_src = load_deepseek_harness_sdk()
    dsh_bin, launch_args, bin_state = resolve_dsh_executable()
    has_key = bool(api_key_override or os.environ.get("DEEPSEEK_API_KEY"))
    if config.SA_WORKER_BACKEND != "harness":
        has_key = has_key or bool(config.LLM_API_KEY)

    return {
        "framework": "DeepSeek Harness (Cordis All-Plugin Architecture)",
        "dsh_repo": str(dsh_repo) if dsh_repo else "",
        "dsh_repo_found": dsh_repo is not None,
        "dsh_node_modules_built": bool(dsh_repo and (dsh_repo / "node_modules").is_dir()),
        "dsh_executable_state": bin_state,
        "dsh_ready_to_spawn": bool((dsh_bin or launch_args) and sdk_mod and has_key),
        "python_sdk_loaded": sdk_mod is not None,
        "python_sdk_source": sdk_src,
        "claude_code_repo": str(cc_repo) if cc_repo else "",
        "claude_code_compatible": (WORKSPACE_ROOT / ".mcp.json").is_file(),
        "has_api_key": has_key,
        "isolated_dsh_home": str(ISOLATED_DSH_HOME),
        "overlays": {
            "web_and_headless_patch": str(WEB_PATCH_PATH),
            "sdk_patch": str(SDK_PATCH_PATH),
            "epistemic_guard_plugin": str(GUARD_PLUGIN_PATH),
        },
        "skills": [
            p.parent.name
            for p in sorted((WORKSPACE_ROOT / ".agents" / "skills").glob("*/SKILL.md"))
        ],
        "launch_commands": {
            "init_once": r".\dsh_integration\launch_dsh.ps1 -Mode init",
            "launch_dsh_web": r".\dsh_integration\launch_dsh.ps1 -Mode web",
            "launch_dsh_headless": r'.\dsh_integration\launch_dsh.ps1 -Mode headless -Task "帮我探测当前三台数据库的表结构与断流状态"',
            "launch_claude_code": r".\dsh_integration\launch_dsh.ps1 -Mode claude",
        },
    }


class SocDeepSeekHarnessRunner:
    """Thin wrapper around `deepseek_harness.DeepSeekHarness` bound to our SOC overlays & workspace."""

    def __init__(
        self,
        *,
        api_key: str = "",
        base_url: str = "",
        model: str = "deepseek-v4-flash",
    ):
        self.api_key = api_key or os.environ.get("DEEPSEEK_API_KEY") or config.LLM_API_KEY
        self.review_base_url = base_url or os.environ.get("DEEPSEEK_BASE_URL")
        self.base_url = base_url or os.environ.get("DEEPSEEK_BASE_URL") or config.LLM_BASE_URL
        self.model = model

    def build_sdk_config(self) -> Any:
        sdk_mod, src = load_deepseek_harness_sdk()
        if sdk_mod is None:
            raise RuntimeError(f"无法加载 deepseek_harness Python SDK ({src})")

        ISOLATED_DSH_HOME.mkdir(parents=True, exist_ok=True)
        dsh_bin, _launch_args, _ = resolve_dsh_executable()
        env = {
            "CGNAT_SOC_ROOT": str(WORKSPACE_ROOT),
            "DSH_TELEMETRY_DISABLED": "1",
        }
        return sdk_mod.DeepSeekHarnessConfig(
            provider="deepseek-official",
            model=self.model,
            cwd=str(WORKSPACE_ROOT),
            dsh_bin=dsh_bin,
            profile="sdk",
            patches=(str(SDK_PATCH_PATH),),
            dsh_home=str(ISOLATED_DSH_HOME),
            env=env,
            base_url=self.base_url if self.base_url else None,
            api_key=self.api_key if self.api_key else None,
            initialize_timeout_seconds=45.0,
            request_timeout_seconds=180.0,
        )

    def review_evidence(self, prompt: str, *, session_id: str, openai_compatible: bool = False) -> str:
        """Review evidence collected by the worker with the verified text-only profile."""
        sdk_mod, _ = load_deepseek_harness_sdk()
        if sdk_mod is None or not self.api_key:
            raise RuntimeError("Harness SDK 或模型凭据未配置")
        if version("deepseek-harness-runtime-bin") != REVIEW_RUNTIME_VERSION:
            raise RuntimeError("当前 Harness 运行时尚未验证研判配置")
        with TemporaryDirectory(prefix="soc-review-") as home:
            workspace = Path(home) / "workspace"
            workspace.mkdir()
            patches = (str(REVIEW_PATCH_PATH),)
            env = {"DSH_TELEMETRY_DISABLED": "1"}
            provider = "deepseek-official"
            if openai_compatible:
                provider = "soc-gateway"
                env["SOC_DSH_GATEWAY_KEY"] = self.api_key
                gateway_patch = Path(home) / "gateway.patch.yml"
                gateway_patch.write_text(json.dumps([{"insert": [{
                    "id": "llm-pi-ai",
                    "name": "@deepseek-ai/dsh-llm-pi-ai",
                    "config": {"providers": {provider: {
                        "api": "openai-completions",
                        "apiKeyEnv": "SOC_DSH_GATEWAY_KEY",
                        "baseURL": self.review_base_url,
                        "compat": {"maxTokensField": "max_tokens"},
                        "models": [{"id": self.model}],
                    }}},
                }]}]), encoding="utf-8")
                patches += (str(gateway_patch),)
            cfg = sdk_mod.DeepSeekHarnessConfig(
                provider=provider,
                model=self.model,
                cwd=str(workspace),
                profile="sdk-minimal",
                patches=patches,
                dsh_home=home,
                env=env,
                api_key=None if openai_compatible else self.api_key,
                base_url=None if openai_compatible else self.review_base_url,
                max_tokens=2048,
                initialize_timeout_seconds=20.0,
                request_timeout_seconds=45.0,
            )
            with sdk_mod.DeepSeekHarness(cfg) as harness:
                result = harness.run(prompt, session_id=session_id)
            return str(result.final_response or "").strip()[:3000]

    def run_turn(self, prompt: str, session_id: str = "soc-main") -> dict[str, Any]:
        sdk_mod, _ = load_deepseek_harness_sdk()
        if sdk_mod is None:
            raise RuntimeError("deepseek_harness SDK 未就绪")
        dsh_bin, launch_args, state = resolve_dsh_executable()
        if not dsh_bin and not launch_args:
            raise RuntimeError(f"dsh 运行时未构建 ({state})；请先执行 .\\dsh_integration\\launch_dsh.ps1 -Mode init")

        cfg = self.build_sdk_config()
        kwargs = {"_launch_args": launch_args} if launch_args else {}
        with sdk_mod.DeepSeekHarness(cfg, **kwargs) as harness:
            result = harness.run(prompt, session_id=session_id)
            return {
                "session_id": result.session_id,
                "final_response": result.final_response,
                "finish_reason": result.finish_reason,
                "event_count": len(result.events),
            }
