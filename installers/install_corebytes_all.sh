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

# --- dependency components -------------------------------------------------
# bubblewrap and strace are REQUIRED: without them CoreBytes cannot confine or
# trace a sample, so they install unconditionally (and warn hard, never continue
# silently without the sandbox backend). ollama and upx are OPTIONAL and the
# user selects them. A non-interactive install sets COREBYTES_COMPONENTS to
# "all", "none" or a comma list (e.g. "ollama,upx").

# Install one package by its per-distro name, trying whichever manager exists.
# Args: human label, then the apt / pacman / dnf / zypper / apk package names.
pkg_install() {
  local label="$1" apt_pkg="$2" pac_pkg="$3" dnf_pkg="$4" zyp_pkg="$5" apk_pkg="$6"
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y "${apt_pkg}"
  elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm "${pac_pkg}"
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y "${dnf_pkg}"
  elif command -v zypper >/dev/null 2>&1; then
    sudo zypper install -y "${zyp_pkg}"
  elif command -v apk >/dev/null 2>&1; then
    sudo apk add "${apk_pkg}"
  else
    echo "Install ${label} manually (apt/pacman/dnf/zypper/apk)."
    return 1
  fi
}

echo
echo "CoreBytes components:"
echo "  [required] bubblewrap - run every untrusted sample inside the real sandbox"
echo "  [required] strace     - record the syscalls a detonated sample makes"
echo "  [optional] ollama     - local AI that explains findings in plain words (~1 GB)"
echo "  [optional] upx        - unpack UPX-packed executables before static analysis"

# Which optional components to install. Interactive default is the recommended
# set; the user may decline or type a comma list. This is provisioning only, so
# a choice here weakens no confinement boundary (invariant 2 concerns detonation,
# not dependency install).
WANT="${COREBYTES_COMPONENTS:-}"
if [ -z "${WANT}" ]; then
  read -r -p "Install the optional components? [ollama,upx] (Y/n, or a comma list): " ans
  case "${ans}" in
    ""|[Yy]*) WANT="ollama,upx" ;;
    [Nn]*)    WANT="" ;;
    *)        WANT="${ans}" ;;
  esac
fi
case "${WANT}" in all) WANT="ollama,upx" ;; none) WANT="" ;; esac
want() { case ",${WANT}," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# Required: bubblewrap (confinement) and strace (tracing).
if command -v bwrap >/dev/null 2>&1; then
  echo "bubblewrap already installed."
else
  pkg_install "bubblewrap" bubblewrap bubblewrap bubblewrap bubblewrap bubblewrap \
    || echo "WARNING: bubblewrap is missing - CoreBytes cannot sandbox until it is installed."
fi
if command -v strace >/dev/null 2>&1; then
  echo "strace already installed."
else
  pkg_install "strace" strace strace strace strace strace \
    || echo "WARNING: strace is missing - detonation tracing will be degraded."
fi

# Optional: upx. The packer unpacker runs 'upx -d' inside a bubblewrap box to
# reveal a packed sample's real payload for static analysis; without upx that
# step fails closed and the packed bytes are analysed as-is. On Debian/Ubuntu
# the package is 'upx-ucl'; elsewhere it is 'upx'.
if want upx; then
  if command -v upx >/dev/null 2>&1; then
    echo "upx already installed."
  else
    pkg_install "upx" upx-ucl upx upx upx upx \
      || echo "Skipping upx; UPX-packed samples will be analysed without unpacking."
  fi
fi

# Optional: ollama (local AI verdict writer; both the CLI and the GUI use it).
if want ollama; then
  if command -v ollama >/dev/null 2>&1; then
    echo "Ollama already installed."
  else
    curl -fsSL https://ollama.com/install.sh | sh
    ollama pull gemma3:1b
  fi
elif ! command -v ollama >/dev/null 2>&1; then
  echo "Skipping Ollama; install it later with: curl -fsSL https://ollama.com/install.sh | sh"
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
