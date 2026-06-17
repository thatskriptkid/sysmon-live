param(
    [string]$SkillRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$ServerName = "sysmon-live",
    [string]$Python = "python",
    [string]$Codex = "codex",
    [string]$SysmonExe = "C:\Windows\Sysmon64.exe",
    [switch]$ApplyQuietConfig
)

$ErrorActionPreference = "Stop"

$serverScript = Join-Path $SkillRoot "scripts\sysmon_live_mcp.py"
$requirements = Join-Path $SkillRoot "scripts\requirements.txt"
$quietConfig = Join-Path $SkillRoot "assets\sysmon-quiet.xml"

if (-not (Test-Path -LiteralPath $serverScript)) {
    throw "MCP server script not found: $serverScript"
}

& $Python -m pip install -r $requirements
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed"
}

& $Codex mcp remove $ServerName 2>$null
& $Codex mcp add $ServerName -- $Python $serverScript
if ($LASTEXITCODE -ne 0) {
    throw "codex mcp add failed"
}

if ($ApplyQuietConfig) {
    if (-not (Test-Path -LiteralPath $SysmonExe)) {
        throw "Sysmon executable not found: $SysmonExe"
    }
    & $SysmonExe -c $quietConfig
    if ($LASTEXITCODE -ne 0) {
        throw "Applying Sysmon quiet config failed"
    }
}

Write-Host "Installed Codex MCP server '$ServerName'. Restart Codex to load the tool schema."
