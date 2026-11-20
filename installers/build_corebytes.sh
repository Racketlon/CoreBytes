#!/usr/bin/env bash
set -euo pipefail

echo "Building standalone CoreBytes executable..."
uv sync --extra cli --extra analysis --extra dev
uv pip install --system pyinstaller >/dev/null 2>&1 || uv add --dev pyinstaller
uv run pyinstaller --noconfirm --onedir --name corebytes \
  --add-data "src/corebytes/analysis/static/yara:corebytes/analysis/static/yara" \
  --hidden-import=corebytes.config.constants \
  --hidden-import=corebytes.config.env \
  --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder \
  --hidden-import=corebytes.monitoring.linux \
  --hidden-import=corebytes.monitoring.windows \
  --exclude-module=corebytes.gui \
  --collect-all=unicorn \
  --collect-submodules=corebytes.analysis \
  --collect-submodules=corebytes.ai \
  --collect-submodules=corebytes.cli \
  --collect-submodules=corebytes.config \
  --collect-submodules=corebytes.core \
  --collect-submodules=corebytes.monitoring \
  --collect-submodules=corebytes.osint \
  --collect-submodules=corebytes.sandbox \
  --collect-submodules=corebytes.security \
  --collect-submodules=corebytes.utils \
  --collect-data=corebytes \
  src/corebytes/cli/main.py

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# The collected package must never ship the developer's dotenv: the user's
# keys belong in ~/.corebytes/.env (written by --setup), not in the bundle.
find dist/corebytes -name ".env" -type f -delete
find dist/corebytes -type d -name "__pycache__" -prune -exec rm -rf {} +
cp "${SCRIPT_DIR}/install_corebytes.sh" dist/install_corebytes.sh
cp "${SCRIPT_DIR}/../README.md" dist/README.md
chmod +x dist/install_corebytes.sh
tar -czf dist/corebytes-installer.tar.gz -C dist corebytes install_corebytes.sh README.md
echo "Installer archive: dist/corebytes-installer.tar.gz"

# Optional GUI bundle for local testing. The public installer archive above
# stays CLI-only; this produces a separate dev archive.
if [[ "${1:-}" == "--gui" ]]; then
  echo "Building standalone CoreBytes GUI executable..."
  uv sync --extra cli --extra analysis --extra gui --extra dev
  uv run pyinstaller --noconfirm --onedir --name corebytes-gui \
    --add-data "Logo:Logo" \
    --add-data "src/corebytes/analysis/static/yara:corebytes/analysis/static/yara" \
    --hidden-import=corebytes.config.constants \
    --hidden-import=corebytes.config.env \
    --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder \
    --hidden-import=corebytes.monitoring.linux \
    --hidden-import=corebytes.monitoring.windows \
    --hidden-import=PySide6.QtNetwork \
    --collect-all=unicorn \
    --collect-submodules=corebytes.analysis \
    --collect-submodules=corebytes.ai \
    --collect-submodules=corebytes.cli \
    --collect-submodules=corebytes.config \
    --collect-submodules=corebytes.core \
    --collect-submodules=corebytes.gui \
    --collect-submodules=corebytes.monitoring \
    --collect-submodules=corebytes.osint \
    --collect-submodules=corebytes.sandbox \
    --collect-submodules=corebytes.security \
    --collect-submodules=corebytes.utils \
    --collect-data=corebytes \
    src/corebytes/gui/main.py
  find dist/corebytes-gui -name ".env" -type f -delete
  find dist/corebytes-gui -type d -name "__pycache__" -prune -exec rm -rf {} +
  cp "${SCRIPT_DIR}/install_corebytes_gui.sh" dist/install_corebytes_gui.sh
  chmod +x dist/install_corebytes_gui.sh
  tar -czf dist/corebytes-gui-installer.tar.gz -C dist corebytes-gui install_corebytes_gui.sh README.md
  echo "GUI installer archive: dist/corebytes-gui-installer.tar.gz"

  # Combined archive: both bundles plus one installer that asks the user
  # whether to install the CLI, the GUI or both.
  cp "${SCRIPT_DIR}/install_corebytes_all.sh" dist/install_corebytes_all.sh
  chmod +x dist/install_corebytes_all.sh
  tar -czf dist/corebytes-installer-all.tar.gz -C dist \
    corebytes corebytes-gui install_corebytes_all.sh README.md
  echo "Combined installer archive: dist/corebytes-installer-all.tar.gz"
fi
