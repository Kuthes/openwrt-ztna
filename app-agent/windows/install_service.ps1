<#
.SYNOPSIS
    Installs and locks down the AppGate Single-App Enforcer Agent as a Windows SYSTEM service.
.DESCRIPTION
    1. Locks config.json ACLs to NT AUTHORITY\SYSTEM and BUILTIN\Administrators only (no standard user read access).
    2. Installs the AppGateAgent Windows service running as LocalSystem (using NSSM if available, or sc.exe).
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "AppGateSingleAppAgent",
    [string]$InstallDir = "$PSScriptRoot\..",
    [string]$ConfigPath = "$env:ProgramData\AppGateAgent\config.json",
    [string]$PythonExe = "python.exe",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator privileges are required to install or lock down the Windows service."
    }
}

Assert-Admin

if ($Uninstall) {
    $nssm = Get-Command nssm.exe -ErrorAction SilentlyContinue
    if ($nssm) {
        & $nssm.Source stop $ServiceName 2>$null | Out-Null
        & $nssm.Source remove $ServiceName confirm
    } else {
        sc.exe stop $ServiceName 2>$null | Out-Null
        sc.exe delete $ServiceName
    }
    Write-Host "Removed service $ServiceName."
    exit 0
}

$resolvedInstall = (Resolve-Path $InstallDir).Path
$agentScript = Join-Path $resolvedInstall "app_agent.py"
if (-not (Test-Path $agentScript)) {
    throw "Cannot locate app_agent.py at $agentScript"
}

$configDir = Split-Path -Parent $ConfigPath
if (-not (Test-Path $configDir)) {
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
}

# Lock directory and config.json to SYSTEM and Administrators only (standard users denied).
icacls $configDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "Administrators:(OI)(CI)(F)" | Out-Null
if (Test-Path $ConfigPath) {
    icacls $ConfigPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
} else {
    Write-Warning "Config file $ConfigPath does not exist yet. Create it before starting the service and re-run icacls."
}

$resolvedPython = (Get-Command $PythonExe -ErrorAction Stop).Source
$argsLine = "`"$agentScript`" --config `"$ConfigPath`""

$nssmCmd = Get-Command nssm.exe -ErrorAction SilentlyContinue
if ($nssmCmd) {
    & $nssmCmd.Source install $ServiceName $resolvedPython $argsLine
    & $nssmCmd.Source set $ServiceName AppDirectory $resolvedInstall
    & $nssmCmd.Source set $ServiceName ObjectName LocalSystem
    & $nssmCmd.Source set $ServiceName Start SERVICE_AUTO_START
    & $nssmCmd.Source set $ServiceName AppStdout (Join-Path $configDir "agent.stdout.log")
    & $nssmCmd.Source set $ServiceName AppStderr (Join-Path $configDir "agent.stderr.log")
    Write-Host "Installed $ServiceName via NSSM under LocalSystem."
} else {
    # Fallback using sc.exe (wrap in cmd.exe only if python service wrapper is not installed)
    $binPath = "`"$resolvedPython`" $argsLine"
    sc.exe create $ServiceName binPath= $binPath start= auto obj= LocalSystem DisplayName= "AppGate Single-App Enforcer Agent"
    Write-Warning "NSSM not found; registered raw sc.exe service. For production restarts/SCM control signals, install NSSM (https://nssm.cc) and re-run."
}

Write-Host "Config ACLs locked to SYSTEM & Administrators on $ConfigPath."
