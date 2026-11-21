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

# The silent install never runs the Plus first-run wizard, and Plus may
# write Sandboxie.ini as UTF-16. CoreBytes appends its box section as UTF-8,
# which produces a mixed-encoding file Sandboxie rejects; the sandbox then
# never starts (exit -1). Normalize ANY existing config to UTF-8 (no BOM)
# before CoreBytes touches it, and plant a UTF-8 default when missing.
$ini = Join-Path $env:SystemRoot 'Sandboxie.ini'
$iniAlt = Join-Path $env:SystemRoot 'Sandboxie-Plus.ini'
if (Test-Path $ini) {
    $raw = [IO.File]::ReadAllBytes($ini)
    if ($raw.Length -ge 2 -and $raw[0] -eq 0xFF -and $raw[1] -eq 0xFE) {
        $text = [Text.Encoding]::Unicode.GetString($raw)
        Note("Sandboxie.ini was UTF-16 - converting to UTF-8")
    } elseif ($raw.Length -ge 2 -and $raw[0] -eq 0xFE -and $raw[1] -eq 0xFF) {
        $text = [Text.Encoding]::BigEndianUnicode.GetString($raw)
        Note("Sandboxie.ini was UTF-16BE - converting to UTF-8")
    } else {
        $text = [Text.Encoding]::UTF8.GetString($raw)
    }
    $text = $text.TrimStart([char]0xFEFF)
    try {
        [IO.File]::WriteAllText($ini, $text.TrimEnd() + "`r`n", [Text.UTF8Encoding]::new($false))
        if ($sandboxieStart) { & $sandboxieStart '/reload' | Out-Null }
        Note("Sandboxie.ini normalized to UTF-8")
    } catch { Bad("could not normalize Sandboxie.ini: $($_.Exception.Message)") }
} elseif (-not (Test-Path $iniAlt)) {
    try {
        [IO.File]::WriteAllText($ini, "[DefaultBox]`r`nEnabled=y`r`n", [Text.UTF8Encoding]::new($false))
        if ($sandboxieStart) { & $sandboxieStart '/reload' | Out-Null; Note("planted $ini and reloaded the driver") }
        else { Note("planted $ini (reload skipped - no Start.exe yet)") }
    } catch { Bad("could not plant Sandboxie.ini: $($_.Exception.Message)") }
}

# ---------------------------------------------------------------------------
# 2. Sysmon - user places the extracted folder, installer does the rest
# ---------------------------------------------------------------------------
# The user downloads Sysmon.zip, extracts it and moves the Sysmon folder to a
# well-known location (see README). CoreBytes then installs it with -accepteula
# and the shipped config - the user never runs a command or sees the EULA.
Step "Sysmon64 (trace source)"
$sysmonExe = Join-Path $env:SystemRoot 'Sysmon64.exe'
$sysmonCandidates = @(
    (Join-Path ${env:ProgramFiles} 'Sysmon\Sysmon64.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Sysmon\Sysmon64.exe'),
    (Join-Path $env:SystemDrive 'Sysmon\Sysmon64.exe'),
    (Join-Path $Tools 'Sysmon\Sysmon64.exe'),
    $sysmonExe
)
$sysmonSource = $sysmonCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue

if (-not $svc) {
    if (-not $sysmonSource) {
        Bad("Sysmon64.exe not found - extract Sysmon.zip to C:\Program Files\Sysmon and re-run")
        Note("download: https://download.sysinternals.com/files/Sysmon.zip")
        Note("CoreBytes cannot monitor the sandbox until Sysmon is installed.")
    } else {
        try {
            Note("installing Sysmon from $sysmonSource (EULA accepted automatically)")
            # Use the call operator (&), NOT Start-Process -ArgumentList:
            # the latter mangles the config path when it contains spaces
            # ("Program Files (x86)"), producing rc=87. & passes it intact.
            & $sysmonSource -accepteula -i "$SysmonXml" 2>&1 | ForEach-Object { Note("$_") }
            $rc = $LASTEXITCODE
            if ($rc -ne 0) {
                Note("Sysmon install rc=$rc - retrying once")
                Start-Sleep -Seconds 2
                & $sysmonSource -accepteula -i "$SysmonXml" 2>&1 | ForEach-Object { Note("$_") }
                $rc = $LASTEXITCODE
            }
            $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
            if ($rc -eq 0 -and $svc) { Good("Sysmon64 installed with the CoreBytes config") }
            else { Bad("Sysmon install failed (rc=$rc) - sandbox tracing unavailable") }
        } catch {
            Bad("Sysmon install failed: $($_.Exception.Message)")
            Note("install manually: Sysmon64.exe -accepteula -i sysmon-corebytes.xml")
        }
    }
} else {
    Good("Sysmon64 already installed")
}

$svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Running') {
        Start-Service Sysmon64 -ErrorAction SilentlyContinue
        $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    }
    if (Test-Path $SysmonXml) {
        try {
            $exe = if (Test-Path $sysmonExe) { $sysmonExe } else { (Get-CimInstance Win32_Service -Filter "Name='Sysmon64'" -ErrorAction SilentlyContinue).PathName }
            $exe = ($exe -replace '^"([^"]+)".*$', '$1')
            if ($exe -and (Test-Path $exe)) {
                & $exe -c "$SysmonXml" 2>&1 | ForEach-Object { Note("$_") }
                Good("Sysmon64 running with the CoreBytes config")
            }
        } catch { Bad("could not apply the Sysmon config: $($_.Exception.Message)") }
    }
    if ($svc.Status -ne 'Running') { Bad("Sysmon64 service is not running") }
}

# 3. Ollama + gemma3:1b (local AI verdict model)
# ---------------------------------------------------------------------------
Step "Ollama + gemma3:1b (local AI verdicts)"
# A deferred MSI custom action starts with the MACHINE PATH only; winget is
# a per-user App Installer alias under %LOCALAPPDATA%\Microsoft\WindowsApps.
# Refresh PATH from Machine+User BEFORE probing for winget, otherwise the
# check silently fails and the script always falls back to Invoke-WebRequest.
$env:Path = [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User')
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
