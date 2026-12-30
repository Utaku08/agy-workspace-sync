#!/usr/bin/env bash
# Zero-sudo parity synchronizer: Source <-> Installed CLI <-> Portable .pyz <-> Desktop .desktop
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

INSTALL_LIB="${HOME}/.local/lib/agy-workspace-sync"
INSTALL_PKG="${INSTALL_LIB}/agy_sync"
BIN_DIR="${HOME}/.local/bin"
CLI_SHIM="${BIN_DIR}/agy-sync"
DESKTOP_SHIM="${BIN_DIR}/agy-sync-desktop"
RUNTIME_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/agy-workspace-sync-portable"
PYZ_DST="${RUNTIME_DIR}/agy-workspace-sync.pyz"
PORTABLE_SCRIPT="${REPO_ROOT}/scripts/linux/install_portable_desktop.sh"

atomic_install() {
    local src="$1"
    local dst="$2"
    local mode="$3"
    local tmp
    mkdir -p "$(dirname "$dst")"
    tmp="$(mktemp "$(dirname "$dst")/.tmp-XXXXXX")"
    trap 'rm -f "$tmp"' RETURN
    cp -f "$src" "$tmp"
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$dst"
    trap - RETURN
}

atomic_write_mode() {
    local dst="$1"
    local mode="$2"
    local content="$3"
    local tmp
    mkdir -p "$(dirname "$dst")"
    tmp="$(mktemp "$(dirname "$dst")/.tmp-XXXXXX")"
    trap 'rm -f "$tmp"' RETURN
    printf '%s' "$content" >"$tmp"
    chmod "$mode" "$tmp"
    mv -f "$tmp" "$dst"
    trap - RETURN
}

VERSION="$(python3 - "${REPO_ROOT}/agy_sync/config.py" <<'PY'
import re, sys
from pathlib import Path
m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', Path(sys.argv[1]).read_text(encoding="utf-8"), re.M)
if not m:
    raise SystemExit("VERSION not found")
print(m.group(1))
PY
)"

[[ -f "${REPO_ROOT}/agy_workspace_sync.py" ]] || { printf '[ERROR] Missing agy_workspace_sync.py\n' >&2; exit 1; }
[[ -d "${REPO_ROOT}/agy_sync" ]] || { printf '[ERROR] Missing agy_sync/\n' >&2; exit 1; }
[[ -f "$PORTABLE_SCRIPT" ]] || { printf '[ERROR] Missing %s\n' "$PORTABLE_SCRIPT" >&2; exit 1; }

printf '==> [1/3] Syncing source -> %s (v%s)\n' "$INSTALL_LIB" "$VERSION"
mkdir -p "$INSTALL_PKG" "$BIN_DIR"
atomic_install "${REPO_ROOT}/agy_workspace_sync.py" "${INSTALL_LIB}/agy_workspace_sync.py" 755

for py_file in "${REPO_ROOT}/agy_sync"/*.py; do
    [[ -f "$py_file" ]] || continue
    atomic_install "$py_file" "${INSTALL_PKG}/$(basename "$py_file")" 644
done

# Remove stale modules no longer present in source
for dst_file in "${INSTALL_PKG}"/*.py; do
    [[ -f "$dst_file" ]] || continue
    base_name="$(basename "$dst_file")"
    if [[ ! -f "${REPO_ROOT}/agy_sync/${base_name}" ]]; then
        rm -f "$dst_file"
    fi
done

CLI_CONTENT='#!/usr/bin/env bash
set -euo pipefail
exec python3 "${HOME}/.local/lib/agy-workspace-sync/agy_workspace_sync.py" "$@"
'
DESKTOP_CONTENT='#!/usr/bin/env bash
set -euo pipefail
if (($# > 0)); then
    exec python3 "${HOME}/.local/lib/agy-workspace-sync/agy_workspace_sync.py" "$@"
fi
exec python3 "${HOME}/.local/lib/agy-workspace-sync/agy_workspace_sync.py" --web --app-window
'
atomic_write_mode "$CLI_SHIM" 755 "$CLI_CONTENT"
atomic_write_mode "$DESKTOP_SHIM" 755 "$DESKTOP_CONTENT"

printf '==> [2/3] Syncing portable .pyz + .desktop launchers\n'
bash "$PORTABLE_SCRIPT"

printf '==> [3/3] Verifying parity selftest (expected: SELFTEST_OK (v%s))\n' "$VERSION"
EXPECTED="SELFTEST_OK (v${VERSION})"
CLI_OUT="$("$CLI_SHIM" --selftest | tail -n 1)"
PYZ_OUT="$(python3 "$PYZ_DST" --portable --selftest | tail -n 1)"

printf '  CLI selftest : %s\n' "$CLI_OUT"
printf '  PYZ selftest : %s\n' "$PYZ_OUT"

if [[ "$CLI_OUT" != "$EXPECTED" ]]; then
    printf '[ERROR] CLI selftest mismatch: got %q, expected %q\n' "$CLI_OUT" "$EXPECTED" >&2
    exit 1
fi
if [[ "$PYZ_OUT" != "$EXPECTED" ]]; then
    printf '[ERROR] Portable PYZ selftest mismatch: got %q, expected %q\n' "$PYZ_OUT" "$EXPECTED" >&2
    exit 1
fi

printf '[OK] All user installs synchronized at v%s.\n' "$VERSION"
