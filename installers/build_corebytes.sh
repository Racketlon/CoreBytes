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
  --collect-all=unicorn \
  --collect-all=corebytes \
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
