# =============================================================================
#  vmssh installer for Windows (local checkout OR one-line remote install)
# -----------------------------------------------------------------------------
#  One-line remote install (PowerShell):
#      irm https://raw.githubusercontent.com/ShamWuo/vmssh/main/install.ps1 | iex
#
#  Local install:
#      powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
# =============================================================================

[CmdletBinding()]
param(
    [string]$BinDir = (Join-Path $env:LOCALAPPDATA 'vmssh'),
    [string]$DefaultUser = '',
    [string]$Repo = 'ShamWuo/vmssh',
    [string]$Branch = 'main',
    [switch]$NoInit,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

if ($Uninstall) {
    if (Test-Path -LiteralPath $BinDir) {
        Remove-Item -LiteralPath $BinDir -Recurse -Force
        Write-Host "[ OK ] Removed $BinDir" -ForegroundColor Green
    }
    Write-Host "[ *  ] Your SSH keys and .ssh\config were left untouched." -ForegroundColor Cyan
    return
}

if (-not (Test-Path -LiteralPath $BinDir)) {
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
}

$ScriptPath = $MyInvocation.MyCommand.Path
$ScriptDir  = if ($ScriptPath) { Split-Path -Parent $ScriptPath } else { '' }
$LocalPs1   = if ($ScriptDir) { Join-Path $ScriptDir 'vmssh.ps1' } else { '' }
$LocalPy    = if ($ScriptDir) { Join-Path $ScriptDir 'vmssh.py' } else { '' }

$TargetPs1 = Join-Path $BinDir 'vmssh.ps1'
$TargetPy  = Join-Path $BinDir 'vmssh.py'

if ($LocalPs1 -and (Test-Path -LiteralPath $LocalPs1) -and (Test-Path -LiteralPath $LocalPy)) {
    Write-Host "[ *  ] Installing from local directory: $ScriptDir" -ForegroundColor Cyan
    Copy-Item -LiteralPath $LocalPs1 -Destination $TargetPs1 -Force
    Copy-Item -LiteralPath $LocalPy  -Destination $TargetPy  -Force
} else {
    $rawBase = "https://raw.githubusercontent.com/$Repo/$Branch"
    Write-Host "[ *  ] Downloading vmssh from https://github.com/$Repo ($Branch) ..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "$rawBase/vmssh.py"  -OutFile $TargetPy
    Invoke-WebRequest -UseBasicParsing -Uri "$rawBase/vmssh.ps1" -OutFile $TargetPs1
}

$shimPath = Join-Path $BinDir 'vmssh.cmd'
$shimBody = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$TargetPs1`" %*`r`n"
Set-Content -LiteralPath $shimPath -Value $shimBody -Encoding ascii
Write-Host "[ OK ] Installed shim: $shimPath" -ForegroundColor Green

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $userPath) { $userPath = '' }
$entries = $userPath.Split(';') | Where-Object { $_ -ne '' }
if ($entries -notcontains $BinDir) {
    $newPath = ($entries + $BinDir) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    $env:Path = "$env:Path;$BinDir"
    Write-Host "[ OK ] Added $BinDir to User PATH (restart open terminals if needed)." -ForegroundColor Green
} else {
    Write-Host "[ OK ] $BinDir is already on User PATH." -ForegroundColor Green
}

if (-not $NoInit) {
    Write-Host "[ *  ] Running initial vmssh setup ..." -ForegroundColor Cyan
    $initArgs = @('init')
    if ($DefaultUser) { $initArgs += @('--user', $DefaultUser) }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $TargetPs1 @initArgs
}
