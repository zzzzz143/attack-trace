param(
    [ValidateSet("status", "init", "web", "headless", "claude")]
    [string]$Mode = "status",
    [string]$Task = "你好！请加载 env-auto-discovery 技能，从零探测当前环境有哪些可达数据源端点与表结构。",
    [string]$ApiKey = ""
)

$ErrorActionPreference = "Stop"
$SocRoot = Split-Path -Parent $PSScriptRoot
$DshRepo = if ($env:DSH_REPO_DIR) { $env:DSH_REPO_DIR } elseif (Test-Path "C:\Users\20605\Desktop\dsh-desktop\deepseek-harness") { "C:\Users\20605\Desktop\dsh-desktop\deepseek-harness" } else { "D:\MoveToD\Desktop\dsh-desktop\deepseek-harness" }
$ClaudeRepo = if ($env:CLAUDE_REPO_DIR) { $env:CLAUDE_REPO_DIR } else { "C:\Users\20605\Desktop\Claude-Code" }
$IsolatedHome = Join-Path $PSScriptRoot ".dsh_home"
$PatchFile = Join-Path $PSScriptRoot "soc-provenance.patch.yml"

$env:CGNAT_SOC_ROOT = $SocRoot
$env:DSH_HOME = $IsolatedHome
$env:DSH_TELEMETRY_DISABLED = "1"
if ($ApiKey -ne "") {
    $env:DEEPSEEK_API_KEY = $ApiKey
}

if (!(Test-Path $IsolatedHome)) {
    New-Item -ItemType Directory -Path $IsolatedHome | Out-Null
}

switch ($Mode) {
    "status" {
        Set-Location $SocRoot
        python -c "import json; from dsh_integration.harness_bridge import inspect_integration_status; print(json.dumps(inspect_integration_status(), ensure_ascii=False, indent=2))"
    }
    "init" {
        Write-Host "[*] 正在初始化 DeepSeek Harness 依赖与构建产物（不修改上游源码）..." -ForegroundColor Cyan
        Push-Location $DshRepo
        try {
            pnpm install
            pnpm run build:artifacts
            Write-Host "[√] DeepSeek Harness 构建完成！现在可运行 -Mode web 启动原生对话界面。" -ForegroundColor Green
        } finally {
            Pop-Location
        }
    }
    "web" {
        Write-Host "[*] 启动 DeepSeek Harness 原生 Web 对话台（已挂载 CGNAT 溯源 MCP + 领域 Skills）..." -ForegroundColor Cyan
        Write-Host "    工作区: $SocRoot"
        Write-Host "    隔离 DSH_HOME: $IsolatedHome"
        Set-Location $SocRoot
        if (Get-Command dsh -ErrorAction SilentlyContinue) {
            dsh --profile web --patch "$PatchFile"
        } else {
            Push-Location $DshRepo
            try { pnpm dsh --profile web --patch "$PatchFile" } finally { Pop-Location }
        }
    }
    "headless" {
        if (-not $env:DEEPSEEK_API_KEY) {
            Write-Warning "请先在环境变量或 -ApiKey 参数中提供 DEEPSEEK_API_KEY！"
        }
        $SdkPatchFile = Join-Path $PSScriptRoot "soc-sdk.patch.yml"
        Set-Location $SocRoot
        if (Get-Command dsh -ErrorAction SilentlyContinue) {
            dsh --profile headless --patch "$SdkPatchFile" "$Task"
        } else {
            Push-Location $DshRepo
            try { pnpm dsh --profile headless --patch "$SdkPatchFile" "$Task" } finally { Pop-Location }
        }
    }
    "claude" {
        Write-Host "[*] 在本溯源工作区启动 Claude-Code（自动加载 .mcp.json 与 .agents/skills）..." -ForegroundColor Cyan
        Set-Location $SocRoot
        bun --cwd "$ClaudeRepo" run dev
    }
}
