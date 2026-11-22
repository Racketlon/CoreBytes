#!/usr/bin/env bash
# CoreBytes - combined Linux installer (CLI, GUI or both).
#
# The archive carries two onedir bundles next to this script: corebytes/ (the
# terminal CLI) and corebytes-gui/ (the PySide6 desktop app). The user picks
# which one to install; both share ~/.corebytes for policies, profiles, the
# analysis cache and the background-instance registry, so either interface
# sees what the other created.
set -euo pipefail

ARCHIVE_DIR="$(cd "$(dirname "$0")" && pwd)"
LIB_DIR="${HOME}/.local/lib/corebytes"
BIN_DIR="${HOME}/.local/bin"
APPS_DIR="${HOME}/.local/share/applications"

# Non-interactive installs set COREKBYTES_INSTALL_MODE=cli|gui|both.
MODE="${COREKBYTES_INSTALL_MODE:-}"

if [ -z "${MODE}" ]; then
  echo "CoreBytes installer"
  echo "  1) CLI only  - terminal commands and the sandbox backend"
  echo "  2) GUI only  - desktop app with tray icon"
  echo "  3) Both      - recommended; they share the same state"
  read -r -p "Choose [1/2/3] (default 3): " choice
  case "${choice}" in
    1) MODE="cli" ;;
    2) MODE="gui" ;;
    *) MODE="both" ;;
  esac
fi

case "${MODE}" in
  cli|gui|both) ;;
  *) echo "Invalid COREKBYTES_INSTALL_MODE='${MODE}' (use cli, gui or both)." >&2; exit 1 ;;
esac

install_cli() {
  if [ ! -d "${ARCHIVE_DIR}/corebytes" ]; then
    echo "corebytes bundle not found next to this script." >&2
    exit 1
  fi
  echo "Installing the CoreBytes CLI to ${LIB_DIR}/corebytes"
  mkdir -p "${LIB_DIR}" "${BIN_DIR}"
  rm -rf "${LIB_DIR}/corebytes"
  cp -R "${ARCHIVE_DIR}/corebytes/." "${LIB_DIR}/corebytes/"
  chmod +x "${LIB_DIR}/corebytes/corebytes" 2>/dev/null || true
  ln -sfn "${LIB_DIR}/corebytes/corebytes" "${BIN_DIR}/corebytes"
}

install_gui() {
  if [ ! -d "${ARCHIVE_DIR}/corebytes-gui" ]; then
    echo "corebytes-gui bundle not found next to this script." >&2
    exit 1
  fi
  local app_dir="${LIB_DIR}/corebytes-gui"
  echo "Installing the CoreBytes GUI to ${app_dir}"
  mkdir -p "${app_dir}" "${BIN_DIR}" "${APPS_DIR}"
  cp -R "${ARCHIVE_DIR}/corebytes-gui/." "${app_dir}/"
  chmod +x "${app_dir}/corebytes-gui" 2>/dev/null || true
  ln -sfn "${app_dir}/corebytes-gui" "${BIN_DIR}/corebytes-gui"

  local icon="${app_dir}/_internal/Logo/Logo.png"
  if [ ! -f "${icon}" ]; then icon="${app_dir}/Logo/Logo.png"; fi
  cat > "${APPS_DIR}/corebytes.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CoreBytes
GenericName=Malware Analysis
Comment=Interactive Malware Analysis
Exec=${BIN_DIR}/corebytes-gui
Icon=${icon}
Terminal=false
Categories=Utility;Security;
EOF
  chmod +x "${APPS_DIR}/corebytes.desktop" 2>/dev/null || true
}

add_path() {
  local rc="$1"
  [ -f "${rc}" ] || touch "${rc}"
  if ! grep -qF 'export PATH="$HOME/.local/bin:$PATH"' "${rc}"; then
    printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "${rc}"
  fi
}

if [ "${MODE}" = "cli" ] || [ "${MODE}" = "both" ]; then
  install_cli
fi
if [ "${MODE}" = "gui" ] || [ "${MODE}" = "both" ]; then
  install_gui
fi

add_path "${HOME}/.bashrc"
add_path "${HOME}/.zshrc"
add_path "${HOME}/.profile"
export PATH="${BIN_DIR}:${PATH}"

# bubblewrap is the actual confinement backend; strace alone cannot sandbox.
if command -v bwrap >/dev/null 2>&1; then
  echo "bubblewrap already installed."
elif command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -qq && sudo apt-get install -y bubblewrap
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -Sy --noconfirm bubblewrap
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y bubblewrap
elif command -v zypper >/dev/null 2>&1; then
  sudo zypper install -y bubblewrap
elif command -v apk >/dev/null 2>&1; then
  sudo apk add bubblewrap
else
  echo "Install bubblewrap manually (apt/pacman/dnf/zypper/apk): the sandbox needs it."
fi

# The sandbox monitor needs strace; both interfaces use it for detonations.
if command -v strace >/dev/null 2>&1; then
  echo "strace already installed."
elif command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -qq && sudo apt-get install -y strace
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -Sy --noconfirm strace
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y strace
elif command -v zypper >/dev/null 2>&1; then
  sudo zypper install -y strace
elif command -v apk >/dev/null 2>&1; then
  sudo apk add strace
else
  echo "Install strace manually (apt/pacman/dnf/zypper/apk): sandbox tracing needs it."
fi

# Ollama is optional; both the CLI verdicts and the GUI Investigation use it.
if command -v ollama >/dev/null 2>&1; then
  echo "Ollama already installed."
else
  read -r -p "Install Ollama for local AI verdicts? (y/N): " answer
  if [[ "${answer}" =~ ^[Yy]$ ]]; then
    curl -fsSL https://ollama.com/install.sh | sh
    ollama pull gemma3:1b
  else
    echo "Skipping Ollama; install it later with: curl -fsSL https://ollama.com/install.sh | sh"
  fi
fi

echo
echo "CoreBytes installed (${MODE}). Open a new shell and run:"
if [ "${MODE}" = "cli" ] || [ "${MODE}" = "both" ]; then
  echo "  corebytes --help"
fi
if [ "${MODE}" = "gui" ] || [ "${MODE}" = "both" ]; then
  echo "  corebytes-gui   (or the CoreBytes entry in your application menu)"
fi

# --setup is a CLI command; keys entered there are shared with the GUI.
if [ "${MODE}" = "cli" ] || [ "${MODE}" = "both" ]; then
  echo
  exec "${LIB_DIR}/corebytes/corebytes" --setup
fi
