import os
import shutil
import struct
import subprocess
from pathlib import Path

# CONFIGS
# Unicorn 2.1.4 uses longjmp internally. With Control Flow Guard enabled that
# fails validation and kills the process with STATUS_STACK_BUFFER_OVERRUN
# (0xC0000409) in VCRUNTIME140 in the middle of static analysis. The CLI and
# the onedir GUI bundle already clear this bit; the onefile MSI executable
# needs the same patch.
GUARD_CF_FLAG = 0x4000
MAIN_EXE_NAME = "main.exe"
CLI_EXE_NAME = "corebytes.exe"
WIX_BASE_FOLDER = "WiX"

WIX_PACKAGES_FOLDER = "Packages"
WIX_PACKAGE_FILE = "Package.wxs"

WIX_INSTALLER_FOLDER = "Installer"
WIX_INSTALLER_FILE = "CoreBytes.msi"

WIX_VERSION = "wix7"

# Offline builds on the analysis VM use the already populated build venv.
PYINSTALLER = os.getenv("COREBYTES_PYINSTALLER", "uv run pyinstaller").split()
SKIP_SYNC = os.getenv("COREBYTES_SKIP_SYNC") == "1"


PATH = str(Path(__file__).resolve().parent.parent / WIX_BASE_FOLDER)


def check_if_wix_available() -> bool:
    """
    Checks if the WiX command is available in
    order to build .msi installer files

    Returns:
        bool: True if available else False

    """
    print("[+] Checking for WiX")
    try:
        output = subprocess.run(
            ["wix", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        if output.returncode == 0:
            return True
        else:
            return False
    except Exception:
        return False


def wix_major_version() -> str:
    """
    Read the installed WiX major version.

    Returns:
        str: "6", "7" or an empty string when WiX cannot answer.

    """
    try:
        output = subprocess.run(
            ["wix", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError:
        return ""
    text = output.stdout + output.stderr
    for token in text.split():
        if token.startswith("6."):
            return "6"
        if token.startswith("7."):
            return "7"
    return ""


def accept_wix_eula() -> bool:
    """
    Accept the WiX EULA when that WiX version has an eula command.

    WiX 6 removed the eula subcommand, so a failed command with that
    signature is not a build blocker.

    Returns:
        bool: True when the EULA is accepted or not required.

    """
    version = wix_major_version()
    if version != "7":
        print("[+] WiX EULA not required for this version")
        return True
    print("[+] Accepting EULA of WiX")
    try:
        output = subprocess.run(
            ["wix", "eula", "accept", WIX_VERSION],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return output.returncode == 0
    except OSError:
        return False


def install_wix_tools() -> bool:
    """
    Confirm the WiX CLI is usable; the MSI needs no extra extension.

    Returns:
        bool: True when WiX answers with a version.

    """
    print("[+] Checking WiX tools")
    return bool(wix_major_version())


def ensure_engine() -> bool:
    """
    Build the native engine (CoreBytes 2.0) and install it into the build venv.

    PyInstaller bundles the compiled module via ``--collect-all=corebytes_engine``,
    so it must be importable before the onefile build. On the analysis VM the
    pre-populated venv already carries it (``COREBYTES_SKIP_SYNC``), and the
    ``--collect-all`` step fails loudly if it is somehow absent; off the VM this
    builds it with maturin, mirroring the shell installers.

    Returns:
        bool: True when the engine is installed (or assumed present on the VM),
        False if the Rust build or the wheel install failed.
    """
    if SKIP_SYNC:
        # The pre-populated VM venv already holds the engine; the --collect-all
        # flag enforces its presence at build time.
        return True
    root = Path(__file__).resolve().parent.parent
    wheels = root / "rust" / "target" / "wheels"
    print("[+] Building the native engine (corebytes_engine)")
    build = subprocess.run(
        [
            "uv",
            "run",
            "maturin",
            "build",
            "--release",
            "--manifest-path",
            str(root / "rust" / "corebytes_engine" / "Cargo.toml"),
            "--out",
            str(wheels),
        ],
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        print(f"[!] engine build failed: {build.stderr}")
        return False
    built = sorted(
        wheels.glob("corebytes_engine-*.whl"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not built:
        print("[!] engine wheel was not produced")
        return False
    inst = subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--reinstall-package",
            "corebytes_engine",
            str(built[0]),
        ],
        capture_output=True,
        text=True,
    )
    if inst.returncode != 0:
        print(f"[!] engine install failed: {inst.stderr}")
        return False
    print("[+] native engine installed into the build venv")
    return True


def ensure_box_launcher() -> bool:
    """
    Build the Windows box launcher and stage it where PyInstaller bundles it.

    ``cb_box_launcher.exe`` is the minimal-environment launcher that every
    Windows detonation runs as the box target; without it a detonation fails
    closed (``SandboxLaunchError``) rather than launching a sample with an
    un-scrubbed, analyst-identifying environment. It is a plain cargo binary
    (std only), so it builds offline from the committed source. Both frozen
    exes (``main.exe`` GUI and ``corebytes.exe`` CLI) bundle it via
    ``--add-binary``, so it must exist in the package ``bin/`` before either
    PyInstaller run. Windows-only: Linux uses bubblewrap.

    Returns:
        bool: True when the launcher is built and staged, False if the cargo
        build failed or produced no binary.
    """
    root = Path(__file__).resolve().parent.parent
    crate = root / "rust" / "corebytes_box_launcher"
    built = root / "rust" / "target" / "release" / "cb_box_launcher.exe"
    dest_dir = root / "src" / "corebytes" / "sandbox" / "windows" / "bin"
    print("[+] Building the Windows box launcher (cb_box_launcher)")
    build = subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(crate / "Cargo.toml"),
        ],
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        print(f"[!] box launcher build failed: {build.stderr}")
        return False
    if not built.exists():
        print("[!] cb_box_launcher.exe was not produced")
        return False
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built, dest_dir / "cb_box_launcher.exe")
    print("[+] box launcher staged into the package bin/")
    return True


def prepare_environment() -> bool:
    """
    Install the GUI + analysis extras PyInstaller needs at analysis time.
    """
    print("[+] Preparing the GUI build environment")
    if SKIP_SYNC:
        print("[+] Using the pre-populated build environment")
        return ensure_engine() and ensure_box_launcher()
    try:
        output = subprocess.run(
            ["uv", "sync", "--extra", "gui", "--extra", "analysis", "--extra", "dev"],
            capture_output=True,
            text=True,
        )
        if output.returncode == 0:
            return ensure_engine() and ensure_box_launcher()
        print(f"uv sync Error: {output.stderr}")
        return False
    except Exception as exc:
        print(f"Exception: {exc}")
        return False


def disable_guard_cf(executable: Path) -> None:
    """
    Clear the Control Flow Guard bit in a PE image header.

    Args:
        executable (Path): The PE image to patch in place.


    Raises:
        OSError: The image cannot be read or written.
        ValueError: The file has no supported PE optional header.
        struct.error: The header is truncated.

    """
    data = bytearray(executable.read_bytes())
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    optional = e_lfanew + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"unsupported PE magic: {magic:#x}")
    offset = 0x46 if magic == 0x20B else 0x44
    flags = struct.unpack_from("<H", data, optional + offset)[0]
    struct.pack_into("<H", data, optional + offset, flags & ~GUARD_CF_FLAG)
    executable.write_bytes(data)
    print(
        f"[+] GUARD_CF cleared on {executable.name}: "
        f"{flags:#06x} -> {flags & ~GUARD_CF_FLAG:#06x}"
    )


def create_exe_file() -> bool:
    """
    Creates the .exe file for WiX, with the same CFG workaround the CLI uses.

    Returns:
        bool: True if created successfully else False

    """
    print("[+] Creating main.exe")
    try:
        output = subprocess.run(
            [
                *PYINSTALLER,
                "--clean",
                "-F",
                # Both onefile targets have a main.py entry; without an explicit
                # name they both default to "main" and share the build/ work
                # dir, which cross-contaminates the second build (the CLI then
                # silently loses recent code, e.g. --version). Give each a
                # distinct name and work path so the two builds stay isolated.
                "--name",
                "main",
                "--workpath",
                "build/gui",
                "-i",
                "Logo/Logo.ico",
                "--add-data",
                f"Logo{os.pathsep}Logo",
                "--add-data",
                "src/corebytes/analysis/static/yara"
                + os.pathsep
                + "corebytes/analysis/static/yara",
                # Ship the official app-box profiles where OFFICIAL_PROFILES_DIR
                # resolves them in the frozen app (sys._MEIPASS/profiles), so
                # `corebytes run --profile <name>` finds them.
                "--add-data",
                "profiles" + os.pathsep + "profiles",
                # The Windows box launcher: bundle it where box_launcher_source()
                # resolves it inside the frozen app, so a detonation never falls
                # back to an un-scrubbed launch (it fails closed without it).
                "--add-binary",
                "src/corebytes/sandbox/windows/bin/cb_box_launcher.exe"
                + os.pathsep
                + "corebytes/sandbox/windows/bin",
                "--hidden-import=corebytes.config.constants",
                "--hidden-import=corebytes.config.env",
                "--hidden-import=corebytes.analysis.static.decoders.unicorn_decoder",
                "--hidden-import=corebytes.monitoring.linux",
                "--hidden-import=corebytes.monitoring.windows",
                "--hidden-import=PySide6.QtNetwork",
                "--collect-all=unicorn",
                # The oletools import in document_analyzer is lazy, so
                # PyInstaller's static analysis misses it; collect it explicitly
                # or the frozen MSI loses macro execution-indicator detection.
                "--collect-all=oletools",
                # The native engine (CoreBytes 2.0): bundle its compiled module.
                "--collect-all=corebytes_engine",
                # Bundle the distribution metadata so importlib.metadata can
                # resolve the version inside the frozen app (--version).
                "--copy-metadata=corebytes",
                "--collect-submodules=corebytes.analysis",
                "--collect-submodules=corebytes.appbox",
                "--collect-submodules=corebytes.ai",
                "--collect-submodules=corebytes.cli",
                "--collect-submodules=corebytes.config",
                "--collect-submodules=corebytes.core",
                "--collect-submodules=corebytes.gui",
                "--collect-submodules=corebytes.monitoring",
                "--collect-submodules=corebytes.osint",
                "--collect-submodules=corebytes.sandbox",
                "--collect-submodules=corebytes.security",
                "--collect-submodules=corebytes.utils",
                "--collect-data=corebytes",
                "--noconsole",
                "--paths",
                "src",
                "src/corebytes/gui/main.py",
                "--distpath",
                str(Path(PATH) / WIX_PACKAGES_FOLDER),
            ],
            capture_output=True,  # Modern way to get stdout/stderr
            text=True,  # Returns strings instead of bytes
        )
        if output.returncode != 0:
            # Print the error so you can actually see WHY it failed
            print(f"PyInstaller Error: {output.stderr}")
            return False
        # PyInstaller derives the output name from the entry script: on
        # Windows that is main.exe, on Linux it is main. WiX always packages
        # a Windows payload named main.exe, so normalise the name here before
        # patching CFG and handing the file to the WiX harvester.
        package_dir = Path(PATH) / WIX_PACKAGES_FOLDER
        built = package_dir / Path(MAIN_EXE_NAME).stem
        target = package_dir / MAIN_EXE_NAME
        if not target.exists() and built.exists():
            built.rename(target)
        try:
            disable_guard_cf(target)
        except (OSError, ValueError, struct.error) as exc:
            print(f"CFG patch failed for main.exe: {exc}")
            return False
        return True
    except Exception as e:
        print(f"Exception: {e}")
        return False


def create_cli_exe_file() -> bool:
    """
    Build a console-enabled companion CLI exe and CFG-patch it.

    The MSI ships a GUI (main.exe, --noconsole) and this terminal CLI
    (corebytes.exe) plus a corebytes.cmd PATH shim. Both share the same
    registry/policy/cache structures, so a run launched from either one is
    visible in the other.

    Returns:
        bool: True if created successfully else False.

    """
    print("[+] Creating corebytes.exe (terminal CLI)")
    try:
        output = subprocess.run(
            [
                *PYINSTALLER,
                "--clean",
                "-F",
                # Distinct name + work path from the GUI build above; see the
                # note there. This produces corebytes.exe directly.
                "--name",
                "corebytes",
                "--workpath",
                "build/cli",
                "-i",
                "Logo/Logo.ico",
                "--add-data",
                f"Logo{os.pathsep}Logo",
                "--add-data",
                "src/corebytes/analysis/static/yara"
                + os.pathsep
                + "corebytes/analysis/static/yara",
                # Ship the official app-box profiles where OFFICIAL_PROFILES_DIR
                # resolves them in the frozen app (sys._MEIPASS/profiles), so
                # `corebytes run --profile <name>` finds them.
                "--add-data",
                "profiles" + os.pathsep + "profiles",
                # The Windows box launcher: bundle it where box_launcher_source()
                # resolves it inside the frozen app, so a detonation never falls
                # back to an un-scrubbed launch (it fails closed without it).
                "--add-binary",
                "src/corebytes/sandbox/windows/bin/cb_box_launcher.exe"
                + os.pathsep
                + "corebytes/sandbox/windows/bin",
                "--hidden-import=corebytes.config.constants",
                "--hidden-import=corebytes.config.env",
                "--hidden-import=corebytes.analysis.static.decoders.unicorn_decoder",
                "--hidden-import=corebytes.monitoring.linux",
                "--hidden-import=corebytes.monitoring.windows",
                "--hidden-import=PySide6.QtNetwork",
                "--collect-all=unicorn",
                # The oletools import in document_analyzer is lazy, so
                # PyInstaller's static analysis misses it; collect it explicitly
                # or the frozen MSI loses macro execution-indicator detection.
                "--collect-all=oletools",
                # The native engine (CoreBytes 2.0): bundle its compiled module.
                "--collect-all=corebytes_engine",
                # Bundle the distribution metadata so importlib.metadata can
                # resolve the version inside the frozen app (--version).
                "--copy-metadata=corebytes",
                "--collect-submodules=corebytes.analysis",
                # app boxes: entry.py's `run` mode lazily imports this; collect
                # it so `corebytes run --profile ...` resolves in the frozen CLI.
                "--collect-submodules=corebytes.appbox",
                "--collect-submodules=corebytes.ai",
                "--collect-submodules=corebytes.cli",
                "--collect-submodules=corebytes.config",
                "--collect-submodules=corebytes.core",
                "--collect-submodules=corebytes.sandbox",
                "--collect-submodules=corebytes.security",
                "--collect-submodules=corebytes.utils",
                "--collect-data=corebytes",
                "--paths",
                "src",
                # Enter through cli/entry.py (the console-script entry point),
                # NOT cli/main.py: entry.py runs _force_utf8_stdio() (so a cp1252
                # console cannot crash the banner) and the executable-mode
                # dispatch (run/daemon/helper/settings). Freezing main.py directly
                # bypassed both, so `corebytes run --profile ...` crashed in
                # welcome() on a legacy console instead of launching an app box.
                "src/corebytes/cli/entry.py",
                "--distpath",
                str(Path(PATH) / WIX_PACKAGES_FOLDER),
            ],
            capture_output=True,
            text=True,
        )
        if output.returncode != 0:
            print(f"PyInstaller Error: {output.stderr}")
            return False
        package_dir = Path(PATH) / WIX_PACKAGES_FOLDER
        built = package_dir / Path(CLI_EXE_NAME).stem
        target = package_dir / CLI_EXE_NAME
        if not target.exists() and built.exists():
            built.rename(target)
        try:
            disable_guard_cf(target)
        except (OSError, ValueError, struct.error) as exc:
            print(f"CFG patch failed for corebytes.exe: {exc}")
            return False
        return True
    except Exception as e:
        print(f"Exception: {e}")
        return False


def stage_dependency_files() -> None:
    """
    Copy the runtime bootstrap files next to main.exe so WiX packages them.

    The install-time custom action in Package.wxs runs
    ``setup-dependencies.ps1`` and needs the Sysmon config beside it. Both
    live in the repo (WiX/Packages and installers/assets) and are staged
    into the WiX package folder on every build so the MSI is self-contained.


    """
    root = Path(__file__).resolve().parent.parent
    packages = root / WIX_BASE_FOLDER / WIX_PACKAGES_FOLDER
    shutil.copy2(
        root / "installers" / "assets" / "sysmon-corebytes.xml",
        packages / "sysmon-corebytes.xml",
    )
    # setup-dependencies.ps1 is a checked-in source file in WiX/Packages;
    # keep it there. main.exe is produced by create_exe_file().
    print("[+] Staged Sysmon config for the dependency bootstrap")


def build_msi_file() -> bool:
    """
    Builds the .msi installer file

    Returns:
        bool: True if built successfully else False

    """
    print(f"[+] Building {WIX_INSTALLER_FILE}")
    stage_dependency_files()
    (Path(PATH) / WIX_INSTALLER_FOLDER).mkdir(parents=True, exist_ok=True)
    try:
        output = subprocess.run(
            [
                "wix",
                "build",
                str(Path(PATH) / WIX_PACKAGES_FOLDER / WIX_PACKAGE_FILE),
                "-d",
                "ProjectRoot=" + str(Path(__file__).resolve().parent.parent),
                "-ext",
                "WixToolset.UI.wixext",
                "-o",
                str(Path(PATH) / WIX_INSTALLER_FOLDER / WIX_INSTALLER_FILE),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if output.returncode == 0:
            return True
        else:
            return False
    except Exception:
        return False


if __name__ == "__main__":
    if check_if_wix_available():
        if accept_wix_eula():
            if install_wix_tools():
                if prepare_environment():
                    if create_exe_file():
                        if create_cli_exe_file():
                            if build_msi_file():
                                print(
                                    f"Successfully built {WIX_INSTALLER_FILE} and saved to {PATH}\\{WIX_INSTALLER_FOLDER}"
                                )
                            else:
                                print(f"Failed to built {WIX_INSTALLER_FILE}")
                        else:
                            print("Failed to create corebytes.exe")
                    else:
                        print("Failed to create main.exe")
                else:
                    print("Failed to prepare the GUI build environment")
            else:
                print("Failed to install WiX tools")
        else:
            print(
                "Failed to accept EULA. Refer to https://docs.firegiant.com/wix/osmf/ for more help."
            )
    else:
        print(
            "WiX does not exist yet. Refer to https://github.com/wixtoolset/wix/releases/ and install WiX and restart your shell"
        )
