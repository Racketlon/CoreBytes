# CoreBytes - MSI dependency bootstrap
#
# Runs as a WiX deferred custom action during the MSI install and installs
# the three runtime components the Windows sandbox and AI verdicts need:
#   1. Sandboxie-Plus   - the confinement box (Start.exe + driver)
#   2. Sysmon + config  - the trace source (the Windows "strace")
#   3. Ollama + gemma3  - the local model that writes AI verdicts
#
# The MSI already runs elevated, so every installer below can touch the
# machine without extra UAC prompts. Everything is logged to
#   %LOCALAPPDATA%\CoreBytes\dependency-install.log
# Failures are deliberately non-fatal: a missing dependency must not roll
# back the CoreBytes application install. The log tells the user what to
# fix by hand.
#
# This script is packaged next to main.exe in the MSI install folder, so
# $PSScriptRoot is that folder and the Sysmon XML travels with it.

$ErrorActionPreference = 'Continue'

$Local   = Join-Path $env:LOCALAPPDATA 'CoreBytes'
$Tools   = Join-Path $Local 'tools'
$LogFile = Join-Path $Local 'dependency-install.log'
$SysmonXml = Join-Path $PSScriptRoot 'sysmon-corebytes.xml'
New-Item -ItemType Directory -Force -Path $Tools | Out-Null

$script:step = 0
function Step([string]$msg) {
    $script:step++
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $script:step, $msg)
}
function Good([string]$msg) { Write-Host "[OK]  $msg" }
function Bad([string]$msg)  { Write-Host "[!!]  $msg" }
function Note([string]$msg) { Write-Host "      $msg" }

$TranscriptStarted = $false
try { Start-Transcript -Path $LogFile -Append -ErrorAction Stop | Out-Null; $TranscriptStarted = $true } catch { }
Write-Host ""
Write-Host "==> CoreBytes dependency bootstrap"
Write-Host "    log: $LogFile"
if (-not $TranscriptStarted) { Bad("Start-Transcript refused - log will be thin") }

# ---------------------------------------------------------------------------
# 1. Sandboxie-Plus
# ---------------------------------------------------------------------------
Step "Sandboxie-Plus (confinement runtime)"
$startCandidates = @(
    (Join-Path ${env:ProgramFiles} 'Sandboxie-Plus\Start.exe'),
    (Join-Path ${env:ProgramFiles} 'Sandboxie\Start.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Sandboxie-Plus\Start.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Sandboxie\Start.exe')
)
$sandboxieStart = $startCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($sandboxieStart) {
    Good("already installed: $sandboxieStart")
} else {
    try {
        $setup = Join-Path $Tools 'Sandboxie-Plus-x64-latest.exe'
        $release = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/sandboxie-plus/Sandboxie/releases/latest' -TimeoutSec 60
        $asset = $release.assets | Where-Object { $_.name -match '^Sandboxie-Plus-x64-.*\.exe$' } | Select-Object -First 1
        if (-not $asset) { throw "no Sandboxie-Plus-x64-*.exe asset in the latest release" }
        Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $setup -TimeoutSec 600
        Good("downloaded $($asset.name)")
        # NSIS: /S is silent. The driver can request a reboot; /norestart
        # keeps the MSI from being interrupted mid-install.
        $proc = Start-Process -FilePath $setup -ArgumentList '/S','/norestart' -Wait -PassThru
        Note("Sandboxie installer rc=$($proc.ExitCode)")
    } catch {
        Bad("Sandboxie-Plus install failed: $($_.Exception.Message)")
        Note("manual install: https://github.com/sandboxie-plus/Sandboxie/releases")
    }
    $sandboxieStart = $startCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($sandboxieStart) { Good("Sandboxie-Plus ready: $sandboxieStart") }
    else { Bad("Sandboxie-Plus still missing - sandbox runs will not work until it is installed") }
}

# The silent install never runs the Plus first-run wizard that creates
# Sandboxie.ini. Plant the minimal default config so boxes can start.
$ini = Join-Path $env:SystemRoot 'Sandboxie.ini'
if (-not (Test-Path $ini) -and -not (Test-Path (Join-Path $env:SystemRoot 'Sandboxie-Plus.ini'))) {
    try {
        Set-Content -Path $ini -Value "[DefaultBox]`r`nEnabled=y`r`n" -Encoding Ascii
        if ($sandboxieStart) { & $sandboxieStart '/reload' | Out-Null; Note("planted $ini and reloaded the driver") }
        else { Note("planted $ini (reload skipped - no Start.exe yet)") }
    } catch { Bad("could not plant Sandboxie.ini: $($_.Exception.Message)") }
}

# ---------------------------------------------------------------------------
# 2. Sysmon + the CoreBytes config
# ---------------------------------------------------------------------------
Step "Sysmon64 (trace source)"
$sysmonExe = Join-Path $env:SystemRoot 'Sysmon64.exe'
$hasSysmon = (Get-Service Sysmon64 -ErrorAction SilentlyContinue) -or (Test-Path $sysmonExe)
if (-not (Test-Path $SysmonXml)) { Bad("sysmon-corebytes.xml missing next to main.exe - Sysmon config will be skipped") }
if (-not $hasSysmon) {
    try {
        $zip = Join-Path $Tools 'Sysmon.zip'
        $sysDir = Join-Path $Tools 'Sysmon'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -TimeoutSec 300
        if (Test-Path $sysDir) { Remove-Item -Recurse -Force $sysDir }
        Expand-Archive -Path $zip -DestinationPath $sysDir -Force
        $sysDirExe = Join-Path $sysDir 'Sysmon64.exe'
        if (-not (Test-Path $sysDirExe)) { throw "Sysmon64.exe not in Sysmon.zip" }
        $cfgArg = if (Test-Path $SysmonXml) { @('-accepteula','-i',"$SysmonXml") } else { @('-accepteula','-i') }
        Start-Process -FilePath $sysDirExe -ArgumentList $cfgArg -Wait -Verb RunAs
        Good("Sysmon installed from the Sysinternals download")
    } catch {
        Bad("Sysmon install failed: $($_.Exception.Message)")
        Note("manual install: https://download.sysinternals.com/files/Sysmon.zip")
    }
} else {
    Good("Sysmon64 already installed")
}
$svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if ($svc -and (Test-Path $SysmonXml)) {
    try {
        $exe = if (Test-Path $sysmonExe) { $sysmonExe } else { (Get-CimInstance Win32_Service -Filter "Name='Sysmon64'" -ErrorAction SilentlyContinue).PathName }
        if ($exe) {
            & $exe -c "$SysmonXml" 2>&1 | ForEach-Object { Note("$_") }
            if ($svc.Status -ne 'Running') { Start-Service Sysmon64 -ErrorAction SilentlyContinue }
            Good("Sysmon64 running with the CoreBytes config")
        }
    } catch { Bad("could not apply the Sysmon config: $($_.Exception.Message)") }
}

# ---------------------------------------------------------------------------
# 3. Ollama + gemma3:1b (local AI verdict model)
# ---------------------------------------------------------------------------
Step "Ollama + gemma3:1b (local AI verdicts)"
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
$ollamaExe = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
if (-not $ollamaCmd -and -not (Test-Path $ollamaExe)) {
    # winget is by far the fastest route - it pulls a signed package with
    # its own download manager instead of us fetching the ~200 MB setup
    # over PowerShell. Fall back to the direct download only when winget
    # is unavailable or fails.
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        try {
            & $winget.Source install --id Ollama.Ollama --silent `
                --accept-package-agreements --accept-source-agreements `
                --disable-interactivity 2>&1 | ForEach-Object { Note("$_") }
            if ($LASTEXITCODE -eq 0) { Good("Ollama installed via winget") }
            else { throw "winget exited with $LASTEXITCODE" }
        } catch {
            Bad("winget install of Ollama failed: $($_.Exception.Message)")
            Note("falling back to the direct setup download")
        }
    }
}
if (-not (Get-Command ollama -ErrorAction SilentlyContinue) -and -not (Test-Path $ollamaExe)) {
    try {
        $setup = Join-Path $Tools 'OllamaSetup.exe'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://ollama.com/download/OllamaSetup.exe' -OutFile $setup -TimeoutSec 600
        Good("downloaded OllamaSetup.exe")
        # Never use -Wait here: the Ollama installer launches the tray app,
        # and -Wait blocks on the whole process tree. With the tray app alive
        # the MSI custom action hangs forever. Wait on the installer process
        # itself with a hard timeout and carry on either way.
        $proc = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT','/NORESTART' -PassThru
        if ($proc.WaitForExit(600000)) { Note("Ollama installer rc=$($proc.ExitCode)") }
        else { Bad("Ollama installer still running after 10 min - continuing") }
    } catch {
        Bad("Ollama install failed: $($_.Exception.Message)")
        Note("manual install: https://ollama.com/download")
    }
}
$env:Path = [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User')
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
$ollamaBin = if ($ollamaCmd) { $ollamaCmd.Source } elseif (Test-Path $ollamaExe) { $ollamaExe } else { $null }
if ($ollamaBin) {
    Good("Ollama ready: $ollamaBin")
    try {
        # 'ollama pull' starts the local server on demand. The first token
        # download is sizeable, so give it a generous but bounded window;
        # an unbounded -Wait here would hang the MSI on a slow/absent network.
        $proc = Start-Process -FilePath $ollamaBin -ArgumentList @('pull','gemma3:1b') -WindowStyle Hidden -PassThru
        if ($proc.WaitForExit(1800000)) {
            if ($proc.ExitCode -eq 0) { Good("model gemma3:1b pulled") }
            else { Bad("ollama pull gemma3:1b exited with $($proc.ExitCode)") }
        } else {
            Bad("gemma3:1b pull still running after 30 min - finishing in the background")
            Note("check with: ollama list")
        }
    } catch {
        Bad("could not pull gemma3:1b: $($_.Exception.Message)")
        Note("run later: ollama pull gemma3:1b")
    }
} else {
    Bad("Ollama not on PATH after install - open a new terminal and run: ollama pull gemma3:1b")
}

Step "Done"
Note("Dependency log: $LogFile")
if ($TranscriptStarted) { Stop-Transcript | Out-Null }
exit 0
