# CoreBytes - Windows standalone installer
#
# Installs the bundled, self-contained CoreBytes CLI (PyInstaller onedir
# bundle, no Python needed on the target) and wires up everything the
# Windows sandbox backend needs. It is the twin of install_corebytes.sh
# on Linux, including its habits:
#
#   1. copies the bundle to %LOCALAPPDATA%\Programs\CoreBytes\lib
#   2. puts a `corebytes` command on the user PATH
#   3. installs the confinement runtime: Sandboxie-Plus (winget or the
#      official installer download)
#   4. installs/updates the trace source: Sysmon + the CoreBytes Sysmon
#      config (the Windows strace)
#   5. installs Ollama for local AI verdicts (OPTIONAL, prompted; the
#      pipeline works without it, only the AI panels say so)
#   6. runs `corebytes --setup`
#
# Every step is logged - the full transcript lands in
#   %LOCALAPPDATA%\CoreBytes\install.log
# and the same text is mirrored on screen. Send that file back when the
# run misbehaves; it contains every command and its output.
#
# Usage (from the unpacked archive, in a PowerShell with internet):
#     powershell -NoProfile -ExecutionPolicy Bypass -File .\install_corebytes_windows.ps1
# Options:
#     -InstallDir <dir>   override the lib target (default %LOCALAPPDATA%\Programs\CoreBytes)
#     -SkipSetup          do not run `corebytes --setup` at the end
#     -NoOllama           skip the Ollama question entirely
#     -Force              redo copies/PATH edits even if they look done

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\CoreBytes'),
    [switch]$SkipSetup,
    [switch]$NoOllama,
    [switch]$Force
)

# 'Continue' on purpose: $ErrorActionPreference='Stop' turns native-tool
# stderr (winget, tar, curl) into terminating errors in PowerShell 5.1.
# Failure detection is explicit $LASTEXITCODE / Test-Path guarding.
$ErrorActionPreference = 'Continue'

$ArchiveDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LibDir     = Join-Path $InstallDir 'lib'
$BinDir     = Join-Path $InstallDir 'bin'
$Local      = Join-Path $env:LOCALAPPDATA 'CoreBytes'
$Tools      = Join-Path $Local 'tools'
$LogFile    = Join-Path $Local 'install.log'
$SysmonXml  = Join-Path $ArchiveDir 'sysmon-corebytes.xml'

$script:step = 0
function Step([string]$msg) {
    $script:step++
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $script:step, $msg) -ForegroundColor Cyan
}
function Good([string]$msg) { Write-Host "[OK]  $msg" -ForegroundColor Green }
function Bad([string]$msg)  { Write-Host "[!!]  $msg" -ForegroundColor Magenta }
function Note([string]$msg) { Write-Host "      $msg" -ForegroundColor Gray }
function Die([string]$msg)  {
    Write-Host "[FAIL] $msg" -ForegroundColor Red
    Write-Host ("Log file: " + $LogFile) -ForegroundColor Yellow
    exit 1
}

New-Item -ItemType Directory -Force -Path $Local | Out-Null
# The transcript IS the requested log file: every Write-Host, native
# command line and its output land in it, timestamped, restart-safe.
$TranscriptStarted = $false
try { Start-Transcript -Path $LogFile -Append -ErrorAction Stop | Out-Null; $TranscriptStarted = $true } catch { }
Write-Host ""
Write-Host "==> CoreBytes Windows installer" -ForegroundColor Magenta
Write-Host "    archive: $ArchiveDir"
Write-Host "    target:  $InstallDir"
Write-Host "    logging: $LogFile"
if (-not $TranscriptStarted) {
    Bad("Start-Transcript refused - commands still run, but the log file will be thin")
}

# ---------------------------------------------------------------------------
# 1. The bundle -> lib
# ---------------------------------------------------------------------------
Step "Installing the CoreBytes bundle to $LibDir"
$bundle = Join-Path $ArchiveDir 'corebytes'
$shimTarget = Join-Path $LibDir 'corebytes\corebytes.exe'
if ((Test-Path $shimTarget) -and -not $Force) {
    Note("bundle already present - reusing (-Force to recopy)")
} else {
    if (-not (Test-Path $bundle)) {
        Die("bundle folder 'corebytes' not found next to this script - unpack the whole archive")
    }
    if (Test-Path $LibDir) { Remove-Item -Recurse -Force $LibDir }
    New-Item -ItemType Directory -Force -Path $LibDir | Out-Null
    Copy-Item -Recurse -Force -Path $bundle -Destination $LibDir
    if (-not (Test-Path $shimTarget)) { Die("copy done but corebytes.exe missing at $shimTarget") }
}
Good("bundle ready: $shimTarget")

# ---------------------------------------------------------------------------
# 2. `corebytes` on the user PATH
# ---------------------------------------------------------------------------
Step "Exposing 'corebytes' on PATH via $BinDir"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$shim = Join-Path $BinDir 'corebytes.cmd'
@"
@echo off
"$LibDir\corebytes\corebytes.exe" %*
"@ | Set-Content -Path $shim -Encoding Ascii
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$BinDir*") {
    [Environment]::SetEnvironmentVariable('Path', "$BinDir;$userPath", 'User')
    Note("added $BinDir to the user PATH - open a NEW terminal afterwards")
} else {
    Note("$BinDir already on the user PATH")
}
Good("'corebytes' command ready")

# ---------------------------------------------------------------------------
# 3. Confinement runtime: Sandboxie-Plus
# ---------------------------------------------------------------------------
Step "Checking the confinement runtime (Sandboxie-Plus)"
$startCandidates = @(
    (Join-Path ${env:ProgramFiles} 'Sandboxie-Plus\Start.exe'),
    (Join-Path ${env:ProgramFiles} 'Sandboxie\Start.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Sandboxie-Plus\Start.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Sandboxie\Start.exe')
)
$sandboxieStart = $startCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($sandboxieStart) {
    Good("Sandboxie-Plus already installed: $sandboxieStart")
} else {
    Note("Sandboxie-Plus missing - installing (needs admin, an elevation prompt may appear)")
    $installed = $false
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget install --id=Sandboxie.Plus -e --silent --accept-package-agreements --accept-source-agreements 2>&1 | ForEach-Object { Note("$_") }
        $installed = ($LASTEXITCODE -eq 0)
        if (-not $installed) { Bad("winget install failed (rc=$LASTEXITCODE) - trying the direct installer") }
    }
    if (-not $installed) {
        New-Item -ItemType Directory -Force -Path $Tools | Out-Null
        $setup = Join-Path $Tools 'Sandboxie-Plus-x64-latest.exe'
        try {
            $release = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/sandboxie-plus/Sandboxie/releases/latest' -TimeoutSec 60
            $asset = $release.assets | Where-Object { $_.name -match '^Sandboxie-Plus-x64-.*\.exe$' } | Select-Object -First 1
            if (-not $asset) { throw "no Sandboxie-Plus-x64-*.exe asset in the latest release" }
            Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $setup -TimeoutSec 600
            Good("downloaded $($asset.name)")
            # The Sandboxie installer is NSIS-based: /S runs it silent.
            $proc = Start-Process -FilePath $setup -ArgumentList '/S' -Wait -PassThru
            Note("installer exited rc=$($proc.ExitCode)")
        } catch {
            Bad("direct download/install failed: $($_.Exception.Message)")
        }
    }
    $sandboxieStart = $startCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($sandboxieStart) { Good("Sandboxie-Plus installed: $sandboxieStart") }
    else {
        Bad("Sandboxie-Plus is still missing - install it from https://github.com/sandboxie-plus/Sandboxie/releases")
        Note("CoreBytes CLI still installs fine; the sandbox backend needs Sandboxie to run")
    }
}

# The silent winget/NSIS install never runs the Plus first-run wizard,
# and that wizard is what materializes Sandboxie.ini - without it the
# driver accepts no boxes at all (Start.exe /reload hangs trying to
# show a dialog, every launch reports an unknown box). Plant the
# minimal config in the installed-mode location (where the Plus UI on
# this machine keeps its config too); the CoreBytes box handling
# appends its own sections and reloads the driver itself.
$sandboxieIni = Join-Path $env:SystemRoot 'Sandboxie.ini'
if (-not (Test-Path $sandboxieIni)) {
    if (Test-Path (Join-Path $env:SystemRoot 'Sandboxie-Plus.ini')) {
        Good("Sandboxie config found: $env:SystemRoot\Sandboxie-Plus.ini")
    } else {
        Note("no Sandboxie.ini anywhere - planting the minimal default config")
        Set-Content -Path $sandboxieIni -Value "[DefaultBox]`r`nEnabled=y`r`n" -Encoding Ascii
        if ($sandboxieStart) {
            & $sandboxieStart '/reload' | Out-Null
            Good("Sandboxie.ini planted at $sandboxieIni (driver reloaded)")
        } else {
            Good("Sandboxie.ini planted at $sandboxieIni (reload skipped - no Start.exe yet)")
        }
        Note("the first boxed run may show a one-time 'Software Compatibility' dialog - click OK once")
    }
} else {
    Good("Sandboxie config found: $sandboxieIni")
}

# ---------------------------------------------------------------------------
# 4. Sysmon - user places the extracted folder, installer does the rest
# ---------------------------------------------------------------------------
# The user downloads Sysmon.zip, extracts it and moves the Sysmon folder to a
# well-known location (see README). CoreBytes then installs it with -accepteula
# and the shipped config - the user never runs a command or sees the EULA.
Step "Checking the trace source (Sysmon64)"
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
if (-not (Test-Path $SysmonXml)) { Die("sysmon-corebytes.xml not found next to this script - unpack the whole archive") }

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

# 5. Ollama (optional) - the local AI that writes the verdict reports
# ---------------------------------------------------------------------------
if (-not $NoOllama) {
    Step "Ollama for local AI verdicts (optional)"
    $ollamaExe = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
    if ((Get-Command ollama -ErrorAction SilentlyContinue) -or (Test-Path $ollamaExe)) {
        Good("Ollama already installed")
    } else {
        $answer = 'n'
        try {
            $answer = Read-Host "Install Ollama for local AI verdicts? (y/N)"
        } catch { Note("no interactive input available - skipping Ollama") }
        if ($answer -match '^[Yy]') {
            try {
                # The official Ollama Windows installer: it downloads and
                # installs Ollama unattended and puts ollama.exe on PATH. It
                # replaces the old winget route (winget is not present on every
                # Windows, and failed silently on the machines that lacked it).
                Note("installing Ollama via the official script (irm https://ollama.com/install.ps1 | iex)")
                Invoke-RestMethod -UseBasicParsing https://ollama.com/install.ps1 | Invoke-Expression
                # The installer extends the user PATH; refresh this session.
                $env:Path = [System.Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path','User')
                $ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
                if ($ollamaCmd -or (Test-Path $ollamaExe)) {
                    Good("Ollama installed")
                    Note("pulling the verdict model gemma3:1b in the background (first AI verdict may take a minute)")
                    $pullExe = if ($ollamaCmd) { $ollamaCmd.Source } else { $ollamaExe }
                    Start-Process -FilePath $pullExe -ArgumentList @('pull','gemma3:1b') -WindowStyle Hidden
                } else { Bad("Ollama installed but not on PATH yet - open a new terminal and run: ollama pull gemma3:1b") }
            } catch { Bad("Ollama install failed: $($_.Exception.Message)") }
        } else {
            Note("skipping Ollama - install later with: irm https://ollama.com/install.ps1 | iex")
        }
    }
} else {
    Note("Ollama step skipped (-NoOllama)")
}

# ---------------------------------------------------------------------------
# 6. Proof
# ---------------------------------------------------------------------------
Step "Smoke test: corebytes --help"
& (Join-Path $BinDir 'corebytes.cmd') --help 2>&1 | ForEach-Object { Note("$_") }
$rc = $LASTEXITCODE
if ($rc -ne 0) { Bad("corebytes --help failed (rc=$rc) - details in $LogFile") }
else { Good("CoreBytes CLI runs") }

Write-Host ""
if (-not $SkipSetup) {
    Step "Running 'corebytes --setup' (API keys, interactive)"
    & (Join-Path $BinDir 'corebytes.cmd') --setup
    $rc = $LASTEXITCODE
    if ($rc -ne 0) { Bad("setup rc=$rc - rerun later with: corebytes --setup") }
}

Stop-Transcript | Out-Null
Write-Host ""
Good("CoreBytes is installed.")
Write-Host ""
Write-Host "  corebytes apps                 # list known apps" -ForegroundColor Yellow
Write-Host "  corebytes app notepad          # GUI app in a sandbox" -ForegroundColor Yellow
Write-Host "  corebytes run cmd.exe /c whoami" -ForegroundColor Yellow
Write-Host "  corebytes detonate <sample>    # malware detonation (Sandboxie + Sysmon)" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Open a NEW terminal so 'corebytes' is on PATH." -ForegroundColor Yellow
Write-Host ("  Full install log: " + $LogFile) -ForegroundColor DarkCyan
