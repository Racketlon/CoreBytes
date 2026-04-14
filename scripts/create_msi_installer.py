import subprocess
from pathlib import Path

# CONFIGS
WIX_BASE_FOLDER = "WiX"

WIX_PACKAGES_FOLDER = "Packages"
WIX_PACKAGE_FILE = "Package.wxs"

WIX_INSTALLER_FOLDER = "Installer"
WIX_INSTALLER_FILE = "CoreBytes.msi"

WIX_TOOLS = "WixToolset.UI.wixext"

WIX_VERSION = "wix7"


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


def accept_wix_eula() -> bool:
    """
    Accepts the EULA of WiX

    Returns:
        bool: True if accepted successfully else False
    """
    print("[+] Accepting EULA of WiX")
    try:
        output = subprocess.run(
            ["wix", "eula", "accept", WIX_VERSION],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if output.returncode == 0:
            return True
        else:
            return False
    except Exception:
        return False


def install_wix_tools() -> bool:
    """
    Installs necessary WiX packages for
    building the .msi installer file

    Returns:
        bool: True if installed successfully else False
    """
    print("[+] Installing WiX tools")
    try:
        output = subprocess.run(
            ["wix", "extension", "add", WIX_TOOLS],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if output.returncode == 0:
            return True
        else:
            return False
    except Exception:
        return False


def create_exe_file() -> bool:
    """
    Creates the .exe file for WiX

    Returns:
        bool: True if created successfully else False
    """
    print("[+] Creating main.exe")
    try:
        output = subprocess.run(
            [
                "uv",
                "run",
                "pyinstaller",
                "--clean",
                "-F",
                "-i",
                ".\\Logo\\Logo.ico",
                "--add-data",
                ".\\Logo\\Logo.png;Logo",
                "--noconsole",
                "--paths",
                ".\\src",
                ".\\src\\corebytes\\gui\\main.py",
                "--distpath",
                f"{PATH}\\{WIX_PACKAGES_FOLDER}",
            ],
            capture_output=True,  # Modern way to get stdout/stderr
            text=True,  # Returns strings instead of bytes
        )
        if output.returncode == 0:
            return True
        else:
            # Print the error so you can actually see WHY it failed
            print(f"PyInstaller Error: {output.stderr}")
            return False
    except Exception as e:
        print(f"Exception: {e}")
        return False


def build_msi_file() -> bool:
    """
    Builds the .msi installer file

    Returns:
        bool: True if built successfully else False
    """
    print(f"[+] Building {WIX_INSTALLER_FILE}")
    try:
        output = subprocess.run(
            [
                "wix",
                "build",
                f"{PATH}\\{WIX_PACKAGES_FOLDER}\\{WIX_PACKAGE_FILE}",
                "-ext",
                WIX_TOOLS,
                "-o",
                f"{PATH}\\{WIX_INSTALLER_FOLDER}\\{WIX_INSTALLER_FILE}",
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
                if create_exe_file():
                    if build_msi_file():
                        print(
                            f"Successfully built {WIX_INSTALLER_FILE} and saved to {PATH}\\{WIX_INSTALLER_FOLDER}"
                        )
                    else:
                        print(f"Failed to built {WIX_INSTALLER_FILE}")
                else:
                    print("Failed to create main.exe")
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
