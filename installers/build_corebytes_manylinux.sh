#!/usr/bin/env bash
#
# Build the Linux CLI installer against an OLD glibc baseline.
#
# The dev host can run a bleeding-edge glibc (e.g. 2.44); a PyInstaller bundle
# built there only runs on equally new systems. This script runs the normal
# installers/build_corebytes.sh inside the manylinux_2_28 image (glibc 2.28, so
# the result runs on virtually every distribution from ~2019 on). It builds in
# an isolated copy of the tracked tree, so the host checkout, its .venv and
# rust/target are never touched. The artifact lands in dist-manylinux/.
#
# Requires a running Docker daemon the caller can reach (membership in the
# docker group, or rootless Docker). It is a build only - no sample runs here.
set -euo pipefail

IMAGE="${COREBYTES_MANYLINUX_IMAGE:-quay.io/pypa/manylinux_2_28_x86_64}"
OUT="$(pwd)/dist-manylinux"
mkdir -p "${OUT}"

echo "Building the portable Linux installer in ${IMAGE} ..."
# The inner script: clean tracked-only copy (no host .venv/target/.git), install
# uv + rustup, run the standard build, then copy the artifact out and record the
# highest GLIBC symbol version the CLI binary actually imports.
docker run --rm \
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

    # CLI-only sync: the installer extra brings pyinstaller, and --no-default-
    # groups drops the dev group (whose PySide6 has no old-glibc wheel). Then the
    # build runs against this pre-populated venv.
    uv sync --extra cli --extra analysis --extra installer --no-default-groups
    COREBYTES_SKIP_SYNC=1 bash installers/build_corebytes.sh

    cp dist/corebytes-installer.tar.gz /out/
    # The true baseline is the highest GLIBC_x.y any bundled ELF object needs -
    # the bootloader alone under-reports, since the native engine .so and the
    # analysis wheels can import newer symbols than it does.
    find dist/corebytes -type f \( -name "*.so" -o -name "*.so.*" \
        -o -name corebytes \) -print0 \
      | xargs -0 -I{} sh -c "objdump -T \"{}\" 2>/dev/null | grep -oE GLIBC_[0-9.]+" \
      | sort -V | tail -1 > /out/glibc-baseline.txt
    [ -s /out/glibc-baseline.txt ] || echo "unknown" > /out/glibc-baseline.txt
  '

echo "Portable installer: ${OUT}/corebytes-installer.tar.gz"
echo "Highest GLIBC symbol required by the CLI: $(cat "${OUT}/glibc-baseline.txt")"
