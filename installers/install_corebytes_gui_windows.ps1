# CoreBytes - Windows desktop app installer
#
# Installs the PyInstaller GUI bundle from corebytes-gui.zip into the user's
# LOCALAPPDATA, adds corebytes-gui.cmd to PATH and creates Start Menu and
# Desktop shortcuts. No admin rights are needed.

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\CoreBytes')
)

$ErrorActionPreference = 'Stop'

$ArchiveDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LibDir = Join-Path $InstallDir 'lib'
$BinDir = Join-Path $InstallDir 'bin'
$TargetDir = Join-Path $LibDir 'corebytes-gui'
$Target = Join-Path $TargetDir 'corebytes-gui.exe'

$nested = Join-Path $ArchiveDir 'corebytes-gui\corebytes-gui.exe'
$flat = Join-Path $ArchiveDir 'corebytes-gui.exe'
if (-not (Test-Path $nested) -and -not (Test-Path $flat)) {
    Write-Host "[FAIL] corebytes-gui bundle not found next to this script." -ForegroundColor Red
    exit 1
}

Write-Host "[1/4] Copying the app to $LibDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
if (Test-Path $nested) {
    Copy-Item -Recurse -Force (Join-Path $ArchiveDir 'corebytes-gui\*') $TargetDir
} else {
    Copy-Item -Recurse -Force (Join-Path $ArchiveDir '*') $TargetDir
}
if (-not (Test-Path $Target)) { Write-Host "[FAIL] copy finished without corebytes-gui.exe" -ForegroundColor Red; exit 1 }

Write-Host "[2/4] Adding corebytes-gui.cmd to PATH" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$shim = Join-Path $BinDir 'corebytes-gui.cmd'
@"
@echo off
"$Target" %*
"@ | Set-Content -Path $shim -Encoding Ascii
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$BinDir*") {
    [Environment]::SetEnvironmentVariable('Path', "$BinDir;$userPath", 'User')
}

Write-Host "[3/4] Creating shortcuts" -ForegroundColor Cyan
$shell = New-Object -ComObject WScript.Shell
$icon = Join-Path $TargetDir '_internal\Logo\Logo.ico'
if (-not (Test-Path $icon)) {
    $icon = Join-Path $TargetDir 'Logo\Logo.ico'
}
if (-not (Test-Path $icon)) {
    $icon = $Target
}
$menuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\CoreBytes'
New-Item -ItemType Directory -Force -Path $menuDir | Out-Null
foreach ($place in @($menuDir, [Environment]::GetFolderPath('Desktop'))) {
    $shortcut = $shell.CreateShortcut((Join-Path $place 'CoreBytes.lnk'))
    $shortcut.TargetPath = $Target
    $shortcut.WorkingDirectory = Split-Path $Target
    $shortcut.IconLocation = $icon
    $shortcut.Description = 'CoreBytes - Interactive Malware Analysis'
    $shortcut.Save()
}

Write-Host "[4/4] Done" -ForegroundColor Cyan
Write-Host "  Search for 'CoreBytes' in the Start menu, or run corebytes-gui in a new terminal." -ForegroundColor Yellow
