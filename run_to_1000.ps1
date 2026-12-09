# Drive the orchestrator in rounds until behavior_report has $Target .md files.
# ASCII only: Windows PowerShell 5.1 reads BOM-less .ps1 as ANSI.
param(
    [int]$Target = 1000,
    [int]$Batch = 200,
    [int]$Concurrency = 8,
    [string]$Date = "2026-11-02",
    [int]$MaxStuckRounds = 6
)

$ErrorActionPreference = "Continue"
$root = $PSScriptRoot
$dir = Join-Path $root "behavior_report"
$log = Join-Path $root "_run_to_1000.log"
$env:REPORT_DIR = $dir

function Get-ReportCount {
    (Get-ChildItem -Path $dir -Recurse -File -Filter *.md -ErrorAction SilentlyContinue |
        Measure-Object).Count
}

$stuck = 0
$last = Get-ReportCount
Add-Content -Path $log -Value ("start: reports=" + $last + " target=" + $Target)

while ($true) {
    $n = Get-ReportCount
    if ($n -ge $Target) {
        Add-Content -Path $log -Value ("target reached: " + $n)
        break
    }
    if ($n -le $last) { $stuck++ } else { $stuck = 0 }
    if ($stuck -ge $MaxStuckRounds) {
        Add-Content -Path $log -Value ("no progress for " + $stuck + " rounds, stop at " + $n)
        break
    }
    $last = $n

    $t0 = Get-Date
    & python (Join-Path $root "main_orchestrator.py") --date $Date --limit $Batch --concurrency $Concurrency *>> $log
    $code = $LASTEXITCODE
    $dt = ((Get-Date) - $t0).TotalSeconds
    $after = Get-ReportCount
    $delta = $after - $n
    $perReport = 0
    if ($delta -gt 0) { $perReport = [math]::Round($dt / $delta, 1) }
    Add-Content -Path $log -Value ("round done: reports " + $n + " -> " + $after + " (+" + $delta + ") in " + [math]::Round($dt,0) + "s, " + $perReport + " s/report")
    if ($code -ne 0) {
        Add-Content -Path $log -Value ("orchestrator exit " + $code + ", stop")
        break
    }
}

Add-Content -Path $log -Value ("done: total " + (Get-ReportCount))