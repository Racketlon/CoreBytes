# CoreBytes - Windows standalone installer BUILDER
#
# Builds dist\corebytes-installer-windows.zip, the twin of
# dist\corebytes-installer.tar.gz on Linux: a self-contained PyInstaller
# onedir bundle of the CLI plus install_corebytes_windows.ps1, README and
# the Sysmon config. The zip is what install_corebytes_windows.ps1 ships.
#
# The build is OFFLINE-capable: the assets\ kit carries a standalone
# CPython 3.12 (yara-python and friends publish no Python 3.14 Windows
# wheels) and every wheel the bundle needs, so no target-side downloads
# happen. What it does need is a repo checkout and, once, `uv` on PATH.
#
# Usage (Windows, from the repo root):
#     powershell -NoProfile -ExecutionPolicy Bypass -File installers\build_corebytes_windows.ps1
#
# Output: dist\corebytes-installer-windows.zip

param(
    [switch]$Force,   # rebuild even if the venv already looks complete
    [switch]$WithGui  # also build dist\corebytes-gui-installer.zip (GUI release asset)
)

$ErrorActionPreference = 'Continue'

$Root    = Split-Path -Parent $PSScriptRoot   # repo root (script sits in installers/)
$Assets  = Join-Path $PSScriptRoot 'assets'
$Wheels  = Join-Path $Assets 'build-wheels'
$PyTar   = Get-ChildItem $Assets -Filter 'cpython-3.12.*-install_only.tar.gz' | Select-Object -First 1
$Dist    = Join-Path $Root 'dist'
$BuildVenv = Join-Path $Root '.venv-build'
$PyInstallerDir = Join-Path $Dist 'corebytes'
$GuiDir = Join-Path $Dist 'corebytes-gui'

$script:step = 0
function Step([string]$msg) {
    $script:step++
    Write-Host ""
    Write-Host ("[{0}] {1}" -f $script:step, $msg) -ForegroundColor Cyan
}
function Good([string]$msg) { Write-Host "[OK]  $msg" -ForegroundColor Green }
function Bad([string]$msg)  { Write-Host "[!!]  $msg" -ForegroundColor Magenta }
function Note([string]$msg) { Write-Host "      $msg" -ForegroundColor Gray }
function Die([string]$msg)  { Write-Host "[FAIL] $msg" -ForegroundColor Red; exit 1 }

# Build the native engine (CoreBytes 2.0) and install its .pyd into the build
# venv so PyInstaller bundles it. Requires a Rust toolchain + maturin; the
# refactor build fails rather than silently shipping without the engine. Called
# after the venv is populated (and again after the GUI wheel step, since the
# engine is not managed by the offline wheel kit).
function Build-Engine {
    Step "Building the native engine (corebytes_engine)"
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Die("cargo (Rust toolchain) not found - install rustup on this build host")
    }
    $maturin = Join-Path $BuildVenv 'Scripts\maturin.exe'
    if (-not (Test-Path $maturin)) {
        & $venvPy -m pip install --no-index --find-links $Wheels maturin
        if (-not (Test-Path $maturin)) {
            Die("maturin not available - add its wheel to assets\build-wheels")
        }
    }
    $engineWheels = Join-Path $Root 'rust\target\wheels'
    # Build from the crate dir so rust\rust-toolchain.toml (stable) applies.
    Push-Location (Join-Path $Root 'rust\corebytes_engine')
    & $maturin build --release -i $venvPy --out $engineWheels
    $rc = $LASTEXITCODE
    Pop-Location
    if ($rc -ne 0) { Die("engine build failed (rc=$rc)") }
    $wheel = Get-ChildItem $engineWheels -Filter 'corebytes_engine-*.whl' |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $wheel) { Die("engine wheel was not produced") }
    & $venvPy -m pip install --force-reinstall --no-deps $wheel.FullName
    if ($LASTEXITCODE -ne 0) { Die("engine wheel install failed") }
    & $venvPy -c "import corebytes_engine"
    if ($LASTEXITCODE -ne 0) { Die("corebytes_engine not importable after install") }
    Good("native engine installed into the build venv")
}

# Build the Windows box launcher (corebytes_box_launcher) and drop it into the
# package so PyInstaller bundles it where spawn_env.box_launcher_source() looks
# (sandbox\windows\bin\). It is the minimal-environment launcher that runs each
# detonation sample; without it a Windows detonation fails closed rather than
# launching a sample with an un-scrubbed environment, so the build fails here
# rather than shipping without it. Windows-only: Linux uses bubblewrap.
function Build-BoxLauncher {
    Step "Building the Windows box launcher (cb_box_launcher)"
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Die("cargo (Rust toolchain) not found - install rustup on this build host")
    }
    # Build from the crate dir so rust\rust-toolchain.toml (stable) applies; the
    # artifact lands in the shared workspace target\release\.
    Push-Location (Join-Path $Root 'rust\corebytes_box_launcher')
    & cargo build --release
    $rc = $LASTEXITCODE
    Pop-Location
    if ($rc -ne 0) { Die("box launcher build failed (rc=$rc)") }
    $built = Join-Path $Root 'rust\target\release\cb_box_launcher.exe'
    if (-not (Test-Path $built)) { Die("cb_box_launcher.exe was not produced") }
    $binDir = Join-Path $Root 'src\corebytes\sandbox\windows\bin'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    Copy-Item -Force $built (Join-Path $binDir 'cb_box_launcher.exe')
    Good("box launcher staged into the package bin\")
}

Write-Host ""
Write-Host "==> CoreBytes Windows bundle builder" -ForegroundColor Magenta
Write-Host "    repo:   $Root"
Write-Host "    assets: $Assets"

# ---------------------------------------------------------------------------
# 0. Preconditions
# ---------------------------------------------------------------------------
if (-not (Test-Path $Wheels)) { Die("wheels kit missing at $Wheels - populate installers\assets\build-wheels first (see README in installers)") }
if (-not $PyTar) { Die("standalone CPython tarball missing in $Assets - drop cpython-3.12*-install_only.tar.gz there") }
$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($uv) { $uv = $uv.Source } else { $uv = Join-Path $env:USERPROFILE '.local\bin\uv.exe' }
if (-not (Test-Path $uv)) {
    # Not fatal: the venv step falls back to python -m venv + pip.
    Write-Host "[--]  uv not found - the build will use python -m venv + pip instead" -ForegroundColor Yellow
    $uv = $null
}

# ---------------------------------------------------------------------------
# 1. Standalone CPython 3.12 (the build interpreter)
# ---------------------------------------------------------------------------
Step "Preparing the standalone CPython 3.12 build interpreter"
$BuildPy = Join-Path $Root 'buildpy\python\python.exe'
if ((Test-Path $BuildPy) -and -not $Force) {
    Note("reusing existing build interpreter")
} else {
    if (Test-Path (Join-Path $Root 'buildpy')) { Remove-Item -Recurse -Force (Join-Path $Root 'buildpy') }
    New-Item -ItemType Directory -Force -Path (Join-Path $Root 'buildpy') | Out-Null
    tar -xzf $PyTar.FullName -C (Join-Path $Root 'buildpy')
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $BuildPy)) { Die("CPython extract failed (rc=$LASTEXITCODE)") }
}
& $BuildPy -c "import sys; print(sys.version.split()[0])"
if ($LASTEXITCODE -ne 0) { Die("build interpreter does not run") }
Good("build interpreter: $BuildPy")

# ---------------------------------------------------------------------------
# 2. Build venv, filled offline from the wheels kit
# ---------------------------------------------------------------------------
Step "Creating the build venv (offline, from the wheels kit)"
$venvPy = Join-Path $BuildVenv 'Scripts\python.exe'
$marker = Join-Path $BuildVenv '.build-complete'
if ((Test-Path $venvPy) -and (Test-Path $marker) -and -not $Force) {
    Note("build venv already populated - reusing (-Force to redo)")
} else {
    if ($uv) {
        # --seed puts pip into the venv: Build-Engine installs the engine wheel
        # (and, if needed, maturin) with "$venvPy -m pip", which a bare uv venv
        # lacks. Without it the uv path fails where the python -m venv fallback
        # (which seeds pip via ensurepip) would not. --clear recreates an
        # existing venv in place, so a -Force rebuild actually re-seeds pip
        # instead of failing "virtual environment already exists" and leaving a
        # pip-less venv behind.
        & $uv venv --seed --clear --python $BuildPy $BuildVenv
        if (-not (Test-Path $venvPy)) { Die("build venv python missing") }
    } else {
        Note("uv not available - falling back to python -m venv + pip")
        & $BuildPy -m venv $BuildVenv
        if (-not (Test-Path $venvPy)) { Die("build venv python missing") }
        & $venvPy -m ensurepip 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Die("ensurepip failed in the build venv") }
    }
    # Everything pyinstaller must be able to FIND at analysis time has to
    # be importable here: the analysis extras (lief/pefile/unicorn/yara)
    # and the CLI set (ollama/rich/requests) land in the bundle.
    $pkgs = 'pyinstaller lief unicorn yara-python pefile oletools ollama rich requests python-dotenv'.Split(' ')
    if ($uv) {
        & $uv pip install --python $venvPy --no-index --find-links $Wheels $pkgs
    } else {
        & $venvPy -m pip install --no-index --find-links $Wheels $pkgs
    }
    if ($LASTEXITCODE -ne 0) { Die("wheel install failed (rc=$LASTEXITCODE)") }
    & $venvPy -c "import PyInstaller, lief, pefile, unicorn, yara, oletools.olevba, ollama, rich, requests"
    if ($LASTEXITCODE -ne 0) { Die("bundle dependencies not all importable in the build venv") }
    # Install corebytes itself, metadata only (no deps): PyInstaller's
    # --copy-metadata=corebytes needs a discoverable corebytes dist-info, exactly
    # as the Linux build gets from its `uv sync`. The engine and third-party
    # deps are installed separately; this is offline (--no-index) and builds the
    # metadata with the setuptools backend already in the kit (--no-build-
    # isolation). Editable keeps imports resolving to src\, like --paths src.
    & $venvPy -m pip install --no-index --no-build-isolation --no-deps -e $Root
    if ($LASTEXITCODE -ne 0) { Die("corebytes metadata install failed (rc=$LASTEXITCODE)") }
    Set-Content -Path $marker -Value "ok"
}
Good("build venv ready with pyinstaller + analysis deps")

Build-Engine
Build-BoxLauncher

if ($WithGui) {
    Step "Adding the GUI wheel set to the build venv"
    if ($uv) {
        & $uv pip install --python $venvPy --no-index --find-links $Wheels 'pyside6'
    } else {
        & $venvPy -m pip install --no-index --find-links $Wheels 'pyside6'
    }
    if ($LASTEXITCODE -ne 0) { Die("PySide6 wheel missing from assets\build-wheels - required for -WithGui") }
    & $venvPy -c "import PySide6"
    if ($LASTEXITCODE -ne 0) { Die("PySide6 not importable in the build venv") }
    Good("GUI dependencies ready")
    # The GUI wheel install above does not disturb the engine, but keep the
    # build idempotent and the engine present for the GUI bundle.
    Build-Engine
}

# ---------------------------------------------------------------------------
# 3. PyInstaller onedir bundle (mirrors installers/build_corebytes.sh)
# ---------------------------------------------------------------------------
Step "Building the corebytes onedir bundle"
Push-Location $Root
& $venvPy -m PyInstaller --noconfirm --clean --onedir --name corebytes `
    --add-data "src\corebytes\analysis\static\yara;corebytes\analysis\static\yara" `
    --add-data "profiles;profiles" `
    --add-binary "src\corebytes\sandbox\windows\bin\cb_box_launcher.exe;corebytes\sandbox\windows\bin" `
    --hidden-import=corebytes.config.constants `
    --hidden-import=corebytes.config.env `
    --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder `
    --hidden-import=corebytes.monitoring.linux `
    --hidden-import=corebytes.monitoring.windows `
    --exclude-module=corebytes.gui `
    --copy-metadata=corebytes `
    --collect-all=unicorn `
    --collect-all=oletools `
    --collect-all=corebytes_engine `
    --collect-submodules=corebytes.analysis `
    --collect-submodules=corebytes.appbox `
    --collect-submodules=corebytes.ai `
    --collect-submodules=corebytes.cli `
    --collect-submodules=corebytes.config `
    --collect-submodules=corebytes.core `
    --collect-submodules=corebytes.monitoring `
    --collect-submodules=corebytes.osint `
    --collect-submodules=corebytes.sandbox `
    --collect-submodules=corebytes.security `
    --collect-submodules=corebytes.utils `
    --collect-data=corebytes `
    --paths src `
    src\corebytes\cli\entry.py
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0 -or -not (Test-Path (Join-Path $PyInstallerDir 'corebytes.exe'))) {
    Die("pyinstaller build failed (rc=$rc)")
}
Good("bundle built: $PyInstallerDir")

# ---------------------------------------------------------------------------
# 3.5 Disable CFG on the bootloader (unicorn #2281 workaround)
# ---------------------------------------------------------------------------
Step "Disabling Control Flow Guard on corebytes.exe (unicorn #2281)"
# The PyInstaller bootloader is compiled with /GUARD:CF. Unicorn 2.1.4's
# internal longjmp fails CFG validation in a CFG-enabled process and the
# process dies with STATUS_STACK_BUFFER_OVERRUN (0xC0000409) in
# VCRUNTIME140!longjmp - silently, mid static analysis. Clearing the
# IMAGE_DLLCHARACTERISTICS_GUARD_CF bit in the PE header turns CFG off for
# this image (see https://github.com/unicorn-engine/unicorn/issues/2281).
& $venvPy -c @"
import struct
p = r'$PyInstallerDir\corebytes.exe'
b = bytearray(open(p, 'rb').read())
e_lfanew = struct.unpack_from('<I', b, 0x3C)[0]
opt = e_lfanew + 24
off = 0x46 if struct.unpack_from('<H', b, opt)[0] == 0x20B else 0x44
flags = struct.unpack_from('<H', b, opt + off)[0]
struct.pack_into('<H', b, opt + off, flags & ~0x4000)
open(p, 'wb').write(b)
print('DllCharacteristics 0x%04X -> 0x%04X (GUARD_CF cleared)' % (flags, flags & ~0x4000))
"@
if ($LASTEXITCODE -ne 0) { Die("CFG patch failed (rc=$LASTEXITCODE)") }
Good("CFG disabled on the bootloader - unicorn can longjmp again")

# ---------------------------------------------------------------------------
# 4. Clean the bundle: never ship developer state or caches
# ---------------------------------------------------------------------------
Step "Cleaning the bundle (dotenv, caches)"
Get-ChildItem $PyInstallerDir -Recurse -Force |
    Where-Object { -not $_.PSIsContainer -and $_.Name -eq '.env' } |
    Remove-Item -Force
Get-ChildItem $PyInstallerDir -Recurse -Directory -Force |
    Where-Object { $_.Name -eq '__pycache__' } |
    Remove-Item -Recurse -Force
Good("bundle cleaned")

# ---------------------------------------------------------------------------
# 5. Assemble + zip the installer archive
# ---------------------------------------------------------------------------
Step "Assembling dist\corebytes-installer-windows.zip"
$staging = Join-Path $Dist 'corebytes-installer-windows-staging'
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory -Force -Path $staging | Out-Null
Copy-Item -Recurse -Force $PyInstallerDir $staging
Copy-Item -Force (Join-Path $PSScriptRoot 'install_corebytes_windows.ps1') $staging
Copy-Item -Force (Join-Path $Assets 'sysmon-corebytes.xml') $staging
Copy-Item -Force (Join-Path $Root 'README.md') $staging
$zipPath = Join-Path $Dist 'corebytes-installer-windows.zip'
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $staging
if (-not (Test-Path $zipPath)) { Die("zip not created") }
$size = [math]::Round((Get-Item $zipPath).Length / 1MB, 1)
Good("installer archive: $zipPath ($size MB)")

if ($WithGui) {
    # -----------------------------------------------------------------------
    # 7. Optional GUI bundle -> dist\corebytes-gui-installer.zip, the GUI twin
    #    of corebytes-installer-windows.zip. This IS a release asset (the
    #    Windows CLI/GUI/combined trio mirrors the Linux tarballs), so it must
    #    carry the same box launcher the CLI bundle and the MSI GUI do.
    # -----------------------------------------------------------------------
    Step "Building the corebytes-gui onedir bundle"
    Push-Location $Root
    & $venvPy -m PyInstaller --noconfirm --clean --onedir --name corebytes-gui `
        --noconsole `
        --icon "Logo\Logo.ico" `
        --add-data "Logo;Logo" `
        --add-data "src\corebytes\analysis\static\yara;corebytes\analysis\static\yara" `
        --add-data "profiles;profiles" `
        --add-binary "src\corebytes\sandbox\windows\bin\cb_box_launcher.exe;corebytes\sandbox\windows\bin" `
        --hidden-import=corebytes.config.constants `
        --hidden-import=corebytes.config.env `
        --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder `
        --hidden-import=corebytes.monitoring.linux `
        --hidden-import=corebytes.monitoring.windows `
        --hidden-import=PySide6.QtNetwork `
        --collect-all=PySide6 `
        --collect-all=shiboken6 `
        --copy-metadata=corebytes `
        --collect-all=unicorn `
        --collect-all=oletools `
        --collect-all=corebytes_engine `
        --collect-submodules=corebytes.analysis `
        --collect-submodules=corebytes.ai `
        --collect-submodules=corebytes.cli `
        --collect-submodules=corebytes.config `
        --collect-submodules=corebytes.core `
        --collect-submodules=corebytes.gui `
        --collect-submodules=corebytes.monitoring `
        --collect-submodules=corebytes.osint `
        --collect-submodules=corebytes.sandbox `
        --collect-submodules=corebytes.security `
        --collect-submodules=corebytes.utils `
        --collect-data=corebytes `
        --paths src `
        src\corebytes\gui\main.py
    $guiRc = $LASTEXITCODE
    Pop-Location
    if ($guiRc -ne 0 -or -not (Test-Path (Join-Path $GuiDir 'corebytes-gui.exe'))) {
        Die("GUI pyinstaller build failed (rc=$guiRc)")
    }
    & $venvPy -c @"
import struct
p = r'$GuiDir\corebytes-gui.exe'
b = bytearray(open(p, 'rb').read())
e_lfanew = struct.unpack_from('<I', b, 0x3C)[0]
opt = e_lfanew + 24
off = 0x46 if struct.unpack_from('<H', b, opt)[0] == 0x20B else 0x44
flags = struct.unpack_from('<H', b, opt + off)[0]
struct.pack_into('<H', b, opt + off, flags & ~0x4000)
open(p, 'wb').write(b)
"@
    if ($LASTEXITCODE -ne 0) { Die("CFG patch failed for corebytes-gui.exe") }
    Get-ChildItem $GuiDir -Recurse -Force |
        Where-Object { -not $_.PSIsContainer -and $_.Name -eq '.env' } |
        Remove-Item -Force
    Get-ChildItem $GuiDir -Recurse -Directory -Force |
        Where-Object { $_.Name -eq '__pycache__' } |
        Remove-Item -Recurse -Force
    Copy-Item -Force (Join-Path $PSScriptRoot 'install_corebytes_gui_windows.ps1') $GuiDir
    $guiZip = Join-Path $Dist 'corebytes-gui-installer.zip'
    if (Test-Path $guiZip) { Remove-Item -Force $guiZip }
    Compress-Archive -Path (Join-Path $GuiDir '*') -DestinationPath $guiZip -CompressionLevel Optimal
    $guiSize = [math]::Round((Get-Item $guiZip).Length / 1MB, 1)
    Good("GUI installer archive: $guiZip ($guiSize MB)")
}

Write-Host ""
Write-Host "Ship $zipPath to the target machine, unpack, then:" -ForegroundColor Yellow
Write-Host "  powershell -NoProfile -ExecutionPolicy Bypass -File .\install_corebytes_windows.ps1" -ForegroundColor Yellow
Write-Host "  (needs internet for Sandboxie/Sysmon/Ollama downloads; the log lands in" -ForegroundColor Yellow
Write-Host "   %LOCALAPPDATA%\CoreBytes\install.log)" -ForegroundColor Yellow
