#!/usr/bin/env bash
#
# Build the Linux installer(s) against an OLD glibc baseline.
#
# The dev host can run a bleeding-edge glibc (e.g. 2.44); a PyInstaller bundle
# built there only runs on equally new systems. This script runs the normal
# installers/build_corebytes.sh inside a manylinux image so the result runs on
# virtually every distribution from a few years back. It builds in an isolated
# copy of the tracked tree, so the host checkout, its .venv and rust/target are
# never touched. The artifact lands in dist-manylinux/.
#
# Usage:
#   installers/build_corebytes_manylinux.sh          # CLI installer only
#   installers/build_corebytes_manylinux.sh --gui     # CLI + GUI + combined
#
# Image baseline, picked automatically below:
#   CLI only -> manylinux_2_28 (glibc 2.28, widest reach, ~2019 on).
#   --gui    -> manylinux_2_34 (glibc 2.34): PySide6's Linux wheels floor at
#               manylinux_2_34, so an older image cannot install it. glibc 2.34
#               still covers every distribution from ~2021 on (e.g. REMnux's
#               2.39, Ubuntu 22.04's 2.35).
#
# The GUI must be built here, never on the dev host: a host build bakes in the
# host's glibc (e.g. GLIBC_2.43), which is exactly why the released desktop app
# failed to start on older distributions such as REMnux (glibc 2.39).
#
# Requires a running Docker daemon the caller can reach (membership in the
# docker group, or rootless Docker). It is a build only - no sample runs here.
set -euo pipefail

OUT="$(pwd)/dist-manylinux"
mkdir -p "${OUT}"

# Parse the single optional flag that selects whether the GUI is built too.
BUILD_GUI=0
for arg in "$@"; do
  case "${arg}" in
    --gui) BUILD_GUI=1 ;;
    *) echo "unknown argument: ${arg} (only --gui is accepted)" >&2; exit 2 ;;
  esac
done

# Pick the build image by baseline. A CLI-only build uses manylinux_2_28
# (glibc 2.28) for the widest reach. A --gui build must use manylinux_2_34
# (glibc 2.34): PySide6's Linux wheels floor at manylinux_2_34, so an older
# image cannot install it. glibc 2.34 still covers every distribution from
# ~2021 on (e.g. REMnux's 2.39, Ubuntu 22.04's 2.35). An explicit
# COREBYTES_MANYLINUX_IMAGE overrides either default.
if [ -n "${COREBYTES_MANYLINUX_IMAGE:-}" ]; then
  IMAGE="${COREBYTES_MANYLINUX_IMAGE}"
elif [ "${BUILD_GUI}" = "1" ]; then
  IMAGE="quay.io/pypa/manylinux_2_34_x86_64"
else
  IMAGE="quay.io/pypa/manylinux_2_28_x86_64"
fi

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not reachable; the manylinux build needs a running Docker daemon." >&2
  echo "Start it (e.g. 'sudo systemctl start docker', or add your user to the 'docker' group) and re-run." >&2
  exit 1
fi

echo "Building the portable Linux installer in ${IMAGE} (gui=${BUILD_GUI}) ..."
# The inner script: clean tracked-only copy (no host .venv/target/.git), install
# uv + rustup, run the standard build, then copy the artifact(s) out and record
# the highest GLIBC symbol version the bundled objects actually import.
# BUILD_GUI is passed through the container env and expanded by the inner shell.
docker run --rm \
  -e BUILD_GUI="${BUILD_GUI}" \
  -v "$(pwd)":/src:ro \
  -v "${OUT}":/out \
  "${IMAGE}" bash -euo pipefail -c '
    mkdir -p /build
    # The container runs as root over a host-owned mount, so tell git the
    # read-only checkout is trusted before reading it.
    git config --global --add safe.directory /src
    # Build the committed HEAD so a release is reproducible from a commit;
    # untracked .venv/target/dist/.git stay out.
    git -C /src archive HEAD | tar -x -C /build
    cd /build

    # Toolchains: uv drives Python + deps, rustup builds the native engine.
    curl -LsSf https://astral.sh/uv/install.sh | sh
    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- \
      -y --profile minimal
    export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

    # The image ships a STATIC CPython under /opt/python for building wheels;
    # PyInstaller needs a shared libpython. Force uv to fetch its own managed
    # python-build-standalone, which carries libpython.so and targets an even
    # older glibc than this image.
    export UV_PYTHON_PREFERENCE=only-managed

    if [ "${BUILD_GUI}" = "1" ]; then
      # Add the gui extra (PySide6, manylinux_2_28 wheel) on top of the CLI set.
      # installer extra still brings pyinstaller; --no-default-groups drops the
      # dev group so nothing pulls a host-glibc build dependency.
      uv sync --extra cli --extra analysis --extra gui --extra installer \
        --no-default-groups
      COREBYTES_SKIP_SYNC=1 bash installers/build_corebytes.sh --gui
      cp dist/corebytes-installer.tar.gz /out/
      cp dist/corebytes-gui-installer.tar.gz /out/
      cp dist/corebytes-installer-all.tar.gz /out/
      BASELINE_DIRS="dist/corebytes dist/corebytes-gui"
    else
      # CLI-only sync: the installer extra brings pyinstaller, and --no-default-
      # groups drops the dev group. Then the build runs against this venv.
      uv sync --extra cli --extra analysis --extra installer --no-default-groups
      COREBYTES_SKIP_SYNC=1 bash installers/build_corebytes.sh
      cp dist/corebytes-installer.tar.gz /out/
      BASELINE_DIRS="dist/corebytes"
    fi

    # The true baseline is the highest GLIBC_x.y any bundled ELF object needs -
    # the bootloader alone under-reports, since the native engine .so, the Qt
    # libraries and the analysis wheels can import newer symbols than it does.
    find ${BASELINE_DIRS} -type f \( -name "*.so" -o -name "*.so.*" \
        -o -name corebytes -o -name corebytes-gui \) -print0 \
      | xargs -0 -I{} sh -c "objdump -T \"{}\" 2>/dev/null | grep -oE GLIBC_[0-9.]+" \
      | sort -V | tail -1 > /out/glibc-baseline.txt
    [ -s /out/glibc-baseline.txt ] || echo "unknown" > /out/glibc-baseline.txt
  '

echo "Portable installers in ${OUT}/:"
ls -1 "${OUT}"/*.tar.gz 2>/dev/null || true
echo "Highest GLIBC symbol required by the bundles: $(cat "${OUT}/glibc-baseline.txt")"
