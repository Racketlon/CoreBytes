#!/usr/bin/env bash
# Installs the CoreBytes desktop app from corebytes-gui-installer.tar.gz.
set -euo pipefail

ARCHIVE_DIR="$(cd "$(dirname "$0")" && pwd)"
LIB_DIR="${HOME}/.local/lib/corebytes"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${LIB_DIR}/corebytes-gui"

if [ ! -d "${ARCHIVE_DIR}/corebytes-gui" ]; then
  echo "corebytes-gui bundle not found next to this script." >&2
  exit 1
fi

echo "Installing CoreBytes GUI to ${APP_DIR}"
mkdir -p "${APP_DIR}" "${BIN_DIR}"
cp -R "${ARCHIVE_DIR}/corebytes-gui/." "${APP_DIR}/"
chmod +x "${APP_DIR}/corebytes-gui" 2>/dev/null || true
ln -sfn "${APP_DIR}/corebytes-gui" "${BIN_DIR}/corebytes-gui"

APPS_DIR="${HOME}/.local/share/applications"
mkdir -p "${APPS_DIR}"
ICON="${APP_DIR}/_internal/Logo/Logo.png"
if [ ! -f "${ICON}" ]; then
  ICON="${APP_DIR}/Logo/Logo.png"
fi
cat > "${APPS_DIR}/corebytes.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=CoreBytes
GenericName=Malware Analysis
Comment=Interactive Malware Analysis
Exec=${BIN_DIR}/corebytes-gui
Icon=${ICON}
Terminal=false
Categories=Utility;Security;
EOF
chmod +x "${APPS_DIR}/corebytes.desktop" 2>/dev/null || true

echo
echo "CoreBytes installed. Open it from your application menu or run:"
echo "  corebytes-gui"
