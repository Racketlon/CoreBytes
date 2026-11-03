#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${HOME}/.local/bin"
LIB_DIR="${HOME}/.local/lib/corebytes"
ARCHIVE_DIR="$(cd "$(dirname "$0")" && pwd)"

rm -rf "${LIB_DIR}"
mkdir -p "${LIB_DIR}" "${INSTALL_DIR}"
cp -R "${ARCHIVE_DIR}/corebytes/." "${LIB_DIR}/"
chmod +x "${LIB_DIR}/corebytes"

ln -sf "${LIB_DIR}/corebytes" "${INSTALL_DIR}/corebytes"

add_path() {
  local rc="$1"
  [ -f "${rc}" ] || touch "${rc}"
  if ! grep -qF 'export PATH="$HOME/.local/bin:$PATH"' "${rc}"; then
    printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "${rc}"
  fi
}

add_path "${HOME}/.bashrc"
add_path "${HOME}/.zshrc"
add_path "${HOME}/.profile"

export PATH="${INSTALL_DIR}:${PATH}"

echo "CoreBytes installed to ${INSTALL_DIR}/corebytes"
echo "A new shell will be able to run 'corebytes'. Continuing in this shell:"
echo

# ---------------------------------------------------------------------------
# strace: the sandbox runtime monitor needs it to see syscalls. Install it
# automatically with the distribution's package manager.
# ---------------------------------------------------------------------------
if command -v strace >/dev/null 2>&1; then
  echo "strace already installed - sandbox tracing is ready."
else
  echo "strace is missing; the sandbox monitor needs it for syscall tracing."
  if command -v apt-get >/dev/null 2>&1; then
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
    echo "Could not detect a package manager. Install strace manually:"
    echo "  • Debian/Ubuntu/Kali: sudo apt install strace"
    echo "  • Arch/CachyOS:       sudo pacman -S strace"
    echo "  • Fedora:             sudo dnf install strace"
  fi
fi

# ---------------------------------------------------------------------------
# Ollama: the local AI that writes the verdict reports. Voluntary - the
# pipeline also works without it, only the AI panels say so.
# ---------------------------------------------------------------------------
if command -v ollama >/dev/null 2>&1; then
  echo "Ollama already installed."
else
  echo
  read -r -p "Install Ollama for local AI verdicts? (y/N): " answer
  if [[ "${answer}" =~ ^[Yy]$ ]]; then
    curl -fsSL https://ollama.com/install.sh | sh
    echo "Pulling the model CoreBytes asks for (gemma3:1b)..."
    ollama pull gemma3:1b
  else
    echo "Skipping Ollama. You can install it later with:"
    echo "  curl -fsSL https://ollama.com/install.sh | sh"
  fi
fi

echo
exec "${LIB_DIR}/corebytes" --setup
