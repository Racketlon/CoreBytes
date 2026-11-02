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
  --collect-all=unicorn \
  --collect-all=corebytes \
  src/corebytes/cli/main.py

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cp "${SCRIPT_DIR}/install_corebytes.sh" dist/install_corebytes.sh
chmod +x dist/install_corebytes.sh
tar -czf dist/corebytes-installer.tar.gz -C dist corebytes install_corebytes.sh
echo "Installer archive: dist/corebytes-installer.tar.gz"
