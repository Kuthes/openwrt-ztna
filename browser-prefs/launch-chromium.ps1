<#
.SYNOPSIS
Launch Chrome, Edge, or Brave on Windows with QUIC/HTTP3 and AsyncDns disabled for AppGate PoC testing.
.EXAMPLE
.\launch-chromium.ps1 -Browser edge
#>
param(
    [ValidateSet("chrome", "edge", "brave")]
    [string]$Browser = "chrome",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$candidates = switch ($Browser) {
    "chrome" {
        @(
            "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
            "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
            "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
        )
    }
    "edge" {
        @(
            "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
            "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
            "$env:LocalAppData\Microsoft\Edge\Application\msedge.exe"
        )
    }
    "brave" {
        @(
            "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
            "${env:ProgramFiles(x86)}\BraveSoftware\Brave-Browser\Application\brave.exe",
            "$env:LocalAppData\BraveSoftware\Brave-Browser\Application\brave.exe"
        )
    }
}

$exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exe) {
    Write-Error "Could not locate $Browser executable in standard install paths."
    exit 1
}

$flags = @("--disable-quic", "--disable-features=AsyncDns")
if ($ExtraArgs) { $flags += $ExtraArgs }

Write-Host "[appgate] Launching $exe $($flags -join ' ')"
Write-Host "[appgate] Reminder: disable 'Use secure DNS' (DoH) in browser Security settings."
Start-Process -FilePath $exe -ArgumentList $flags
