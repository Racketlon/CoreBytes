#!/usr/bin/env bash
#
# Install (or remove) the CoreBytes privileged sandbox helper as a local root
# service on Linux. This is OPT-IN and separate from the normal CoreBytes
# install: it adds a root-owned systemd service, so run it deliberately.
#
# What it does (install):
#   1. creates the "corebytes" group and adds the target user to it;
#   2. installs the helper binary to /usr/lib/corebytes (root-owned, 0755) -
#      the helper refuses to run privileged from any other owner/mode;
#   3. writes /etc/corebytes/helper.conf with the target user's uid as the
#      SO_PEERCRED allowlist;
#   4. installs, enables and starts corebytes-helper.service.
#
# Nothing here weakens the sandbox: the helper only ever exposes its fixed menu
# (start/stop/set_limits/status/version), validates every argument and checks
# the caller's kernel-reported uid (CLAUDE.md invariant 11).
#
# Usage:
#   sudo ./install_corebytes_helper.sh --user <name> --binary <path>
#   sudo ./install_corebytes_helper.sh --uninstall
#
set -euo pipefail

PREFIX_LIB=/usr/lib/corebytes
CONF_DIR=/etc/corebytes
UNIT_NAME=corebytes-helper.service
UNIT_DST=/etc/systemd/system/${UNIT_NAME}
GROUP=corebytes
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="${HERE}/../packaging/linux/${UNIT_NAME}"

die() { echo "error: $*" >&2; exit 1; }

[[ ${EUID} -eq 0 ]] || die "must run as root (use sudo)"

MODE=install
TARGET_USER=""
BINARY=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)      TARGET_USER="${2:-}"; shift 2 ;;
    --binary)    BINARY="${2:-}"; shift 2 ;;
    --uninstall) MODE=uninstall; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

if [[ "${MODE}" == "uninstall" ]]; then
  systemctl disable --now "${UNIT_NAME}" 2>/dev/null || true
  rm -f "${UNIT_DST}"
  systemctl daemon-reload
  rm -rf "${PREFIX_LIB}/corebytes-helper"
  echo "removed ${UNIT_NAME} and the helper binary."
  echo "left in place (remove by hand if you want): group '${GROUP}', ${CONF_DIR}."
  exit 0
fi

# --- install ---
[[ -n "${TARGET_USER}" ]] || die "pass --user <name> (the desktop user allowed to use the helper)"
id "${TARGET_USER}" >/dev/null 2>&1 || die "no such user: ${TARGET_USER}"
[[ -n "${BINARY}" ]] || die "pass --binary <path to corebytes-helper>"
[[ -f "${BINARY}" ]] || die "binary not found: ${BINARY}"
[[ -f "${UNIT_SRC}" ]] || die "unit file not found: ${UNIT_SRC}"

TARGET_UID="$(id -u "${TARGET_USER}")"

# 1. group
getent group "${GROUP}" >/dev/null 2>&1 || groupadd --system "${GROUP}"
usermod -aG "${GROUP}" "${TARGET_USER}"

# 2. binary (root-owned, not group/world-writable: the helper enforces this)
install -d -o root -g root -m 0755 "${PREFIX_LIB}"
install -o root -g root -m 0755 "${BINARY}" "${PREFIX_LIB}/corebytes-helper"

# 3. config (the SO_PEERCRED allowlist)
install -d -o root -g root -m 0755 "${CONF_DIR}"
umask 077
printf 'COREBYTES_ALLOW_UID=%s\n' "${TARGET_UID}" > "${CONF_DIR}/helper.conf"
chmod 0644 "${CONF_DIR}/helper.conf"

# 4. unit
install -o root -g root -m 0644 "${UNIT_SRC}" "${UNIT_DST}"
systemctl daemon-reload
systemctl enable --now "${UNIT_NAME}"

echo "installed ${UNIT_NAME}; allowlisted uid ${TARGET_UID} (${TARGET_USER})."
echo "note: ${TARGET_USER} must re-login for the '${GROUP}' group to take effect."
systemctl --no-pager --full status "${UNIT_NAME}" || true
