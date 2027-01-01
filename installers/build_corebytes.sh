#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"   # repo root (script lives in installers/)
# Build into the active virtualenv when one is set (e.g. your global ~/.venv),
# otherwise the project's own .venv. Building into a non-project venv is only
# safe with COREBYTES_SKIP_SYNC=1: a plain `uv sync` resolves the *project's*
# dependency set and prunes everything else from the target env, which is why a
# global venv "loses maturin" (and anything else you installed there). With
# SKIP_SYNC the script leaves your env's packages alone and only builds+installs
# the engine and runs PyInstaller from it, so make sure that env already has the
# cli+analysis deps, maturin and pyinstaller.
TARGET_VENV="${VIRTUAL_ENV:-${ROOT}/.venv}"
VENV_PY="${TARGET_VENV}/bin/python"
MATURIN="${TARGET_VENV}/bin/maturin"
PYINSTALLER="${TARGET_VENV}/bin/pyinstaller"
ENGINE_WHEELS="${ROOT}/rust/target/wheels"

# A build interrupted while `uv` was installing the engine can leave a
# half-written corebytes_engine-*.dist-info (zero-byte direct_url.json /
# uv_cache.json) and a truncated wheel cache entry. Every later `uv` command
# then dies with "EOF while parsing a value" or "Failed to deserialize cache
# entry" before it can repair the environment. Drop those stubs up front; the
# engine is rebuilt and reinstalled below in any case.
repair_engine_install_state() {
  find "${TARGET_VENV}/lib" -path '*/corebytes_engine-*.dist-info' -type d -print0 \
    | while IFS= read -r -d '' info; do
        if [ ! -s "${info}/direct_url.json" ] || [ ! -s "${info}/uv_cache.json" ]; then
          rm -rf "${info}"
        fi
      done
  uv cache clean corebytes-engine >/dev/null 2>&1 || true
}

# Build the native engine (CoreBytes 2.0) and install it into the build venv so
# PyInstaller bundles the compiled extension. The refactor build requires a Rust
# toolchain + maturin; fail loudly rather than silently shipping without it. A
# plain `uv sync` removes packages it does not manage, so this is re-run after
# every sync, before the matching PyInstaller step.
build_and_install_engine() {
  echo "Building the native engine (corebytes_engine)..."
  command -v cargo >/dev/null 2>&1 || {
    echo "cargo (Rust toolchain) not found - install rustup" >&2
    exit 1
  }
  [ -x "${MATURIN}" ] || uv pip install maturin >/dev/null
  # Build from the crate directory so rust/rust-toolchain.toml (stable) applies.
  ( cd "${ROOT}/rust/corebytes_engine" \
      && "${MATURIN}" build --release -i "${VENV_PY}" --out "${ENGINE_WHEELS}" )
  local wheel
  wheel="$(ls -t "${ENGINE_WHEELS}"/corebytes_engine-*.whl 2>/dev/null | head -1)"
  [ -n "${wheel}" ] || { echo "engine wheel was not produced" >&2; exit 1; }
  uv pip install --reinstall-package corebytes_engine "${wheel}"
}

echo "Building standalone CoreBytes executable..."
# The analysis extra (lief/pefile/unicorn/yara/oletools) plus the default dev
# group (which carries pyinstaller) make a from-source checkout buildable; this
# sync never mutates pyproject. COREBYTES_SKIP_SYNC=1 leaves a pre-populated
# venv alone - used by the manylinux build, which syncs CLI-only because the
# dev group's PySide6 has no wheel for an old glibc baseline.
# Guard the destructive case: `uv sync` resolves the project's deps and prunes
# anything else from the target env. That is fine for the project .venv, but it
# would gut a global/active venv (removing maturin and your other tools). Refuse
# unless the caller opted into SKIP_SYNC and manages that env themselves.
if [ "${TARGET_VENV}" != "${ROOT}/.venv" ] && [ "${COREBYTES_SKIP_SYNC:-}" != "1" ]; then
  echo "Active venv ${TARGET_VENV} is not the project .venv; 'uv sync' would prune it." >&2
  echo "Re-run with COREBYTES_SKIP_SYNC=1 (ensure cli+analysis deps, maturin and pyinstaller are installed there first)." >&2
  exit 1
fi
repair_engine_install_state
if [ "${COREBYTES_SKIP_SYNC:-}" != "1" ]; then
  uv sync --extra cli --extra analysis
fi
build_and_install_engine
"${PYINSTALLER}" --version >/dev/null 2>&1 || {
  echo "pyinstaller not found in ${TARGET_VENV} (dev group / installer extra)" >&2
  exit 1
}
"${PYINSTALLER}" --noconfirm --onedir --name corebytes \
  --add-data "src/corebytes/analysis/static/yara:corebytes/analysis/static/yara" \
  --add-data "profiles:profiles" \
  --hidden-import=corebytes.config.constants \
  --hidden-import=corebytes.config.env \
  --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder \
  --hidden-import=corebytes.monitoring.linux \
  --hidden-import=corebytes.monitoring.windows \
  --exclude-module=corebytes.gui \
  --copy-metadata=corebytes \
  --collect-all=unicorn \
  --collect-all=oletools \
  --collect-all=corebytes_engine \
  --collect-submodules=corebytes.analysis \
  --collect-submodules=corebytes.appbox \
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
  src/corebytes/cli/entry.py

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
  # The GUI needs PySide6. PySide6 (>= 6.3) ships a manylinux_2_28 wheel, so this
  # DOES build portably inside the manylinux_2_28 image (glibc 2.28) - see
  # build_corebytes_manylinux.sh --gui. Building it on the dev host instead bakes
  # in the host's glibc (e.g. GLIBC_2.43) and the bundle then refuses to start on
  # older distributions; always build a release GUI in the container. SKIP_SYNC
  # is honoured so the manylinux wrapper, which pre-populates the venv with the
  # gui+installer extras, can reuse this code path.
  if [ "${COREBYTES_SKIP_SYNC:-}" != "1" ]; then
    uv sync --extra cli --extra analysis --extra gui --extra dev
  fi
  build_and_install_engine
  "${PYINSTALLER}" --noconfirm --onedir --name corebytes-gui \
    --add-data "Logo:Logo" \
    --add-data "src/corebytes/analysis/static/yara:corebytes/analysis/static/yara" \
    --hidden-import=corebytes.config.constants \
    --hidden-import=corebytes.config.env \
    --hidden-import=corebytes.analysis.static.decoders.unicorn_decoder \
    --hidden-import=corebytes.monitoring.linux \
    --hidden-import=corebytes.monitoring.windows \
    --hidden-import=PySide6.QtNetwork \
    --copy-metadata=corebytes \
    --collect-all=unicorn \
    --collect-all=oletools \
    --collect-all=corebytes_engine \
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
