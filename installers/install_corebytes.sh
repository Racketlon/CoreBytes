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
echo "For syscall tracing during sandbox runs, install strace:"
echo "  • Debian/Ubuntu/Kali: sudo apt install strace"
echo "  • Arch/CachyOS:       sudo pacman -S strace"
echo

exec "${LIB_DIR}/corebytes" --setup
