#!/usr/bin/env bash
# Zero-sudo installer for the auto-updating portable Linux .desktop launcher & M3 SVG icon.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

LAUNCHER_SRC="${REPO_ROOT}/scripts/linux/agy-sync-portable-live"
ICON_SRC="${REPO_ROOT}/assets/agy-workspace-sync.svg"
PYZ_BUILDER="${REPO_ROOT}/scripts/build_portable_linux.py"

BIN_DIR="${HOME}/.local/bin"
BIN_DST="${BIN_DIR}/agy-sync-portable-live"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
ICON_DST="${ICON_DIR}/agy-workspace-sync.svg"
RUNTIME_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/agy-workspace-sync-portable"
PYZ_DST="${RUNTIME_DIR}/agy-workspace-sync.pyz"
MARKER_DST="${RUNTIME_DIR}/.portable"
STAMP_DST="${RUNTIME_DIR}/.build_stamp"

APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
APP_DESKTOP="${APPS_DIR}/agy-workspace-sync-portable.desktop"
BUREAU_DIR="${HOME}/Bureau"
BUREAU_DESKTOP="${BUREAU_DIR}/Agy-Workspace-Sync-Portable.desktop"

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

[[ -f "$LAUNCHER_SRC" ]] || { printf '[ERROR] Missing %s\n' "$LAUNCHER_SRC" >&2; exit 1; }
[[ -f "$ICON_SRC" ]] || { printf '[ERROR] Missing %s\n' "$ICON_SRC" >&2; exit 1; }
[[ -f "$PYZ_BUILDER" ]] || { printf '[ERROR] Missing %s\n' "$PYZ_BUILDER" >&2; exit 1; }

META="$(python3 - "$REPO_ROOT" <<'PY'
import hashlib, re, sys
from pathlib import Path

root = Path(sys.argv[1])
cfg = root / "agy_sync" / "config.py"
m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', cfg.read_text(encoding="utf-8"), re.M)
ver = m.group(1) if m else "0.0.0"
h = hashlib.sha256()
h.update(f"VERSION={ver}\n".encode("utf-8"))
files = [root / "agy_workspace_sync.py"] + sorted((root / "agy_sync").glob("*.py"))
for f in files:
    if f.is_file():
        st = f.stat()
        h.update(f"{f.name}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
print(f"{h.hexdigest()} {ver}")
PY
)"
FP="${META%% *}"
VERSION="${META#* }"

mkdir -p "$BIN_DIR" "$ICON_DIR" "$RUNTIME_DIR" "$APPS_DIR"
atomic_install "$LAUNCHER_SRC" "$BIN_DST" 755
atomic_install "$ICON_SRC" "$ICON_DST" 644

if [[ ! -f "$MARKER_DST" ]]; then
    atomic_write_mode "$MARKER_DST" 644 $'portable=1\n'
fi
python3 "$PYZ_BUILDER" --out "$PYZ_DST"
chmod 755 "$PYZ_DST"
atomic_write_mode "$STAMP_DST" 644 "$FP"

DESKTOP_CONTENT="[Desktop Entry]
Type=Application
Name=Agy-Workspace-Sync Portable
GenericName=Workspace Control Center
Comment=Agy-Workspace-Sync v${VERSION} — Centre de controle portable
Exec=${BIN_DST}
Icon=agy-workspace-sync
Terminal=false
Categories=Development;Utility;
StartupNotify=true
X-AppVersion=${VERSION}
Actions=WebApp;TuiMenu;RebuildBundle;

[Desktop Action WebApp]
Name=Ouvrir l'App Web M3 (Portable)
Exec=${BIN_DST}

[Desktop Action TuiMenu]
Name=Ouvrir le Menu TUI (Terminal)
Exec=${BIN_DST} --tui

[Desktop Action RebuildBundle]
Name=Reconstruire .pyz + .zip Portable
Exec=${BIN_DST} --rebuild-all
"

atomic_write_mode "$APP_DESKTOP" 755 "$DESKTOP_CONTENT"
printf '[OK] Installed menu entry: %s\n' "$APP_DESKTOP"

if [[ -d "$BUREAU_DIR" ]]; then
    atomic_write_mode "$BUREAU_DESKTOP" 755 "$DESKTOP_CONTENT"
    if command -v gio >/dev/null 2>&1; then
        gio set "$BUREAU_DESKTOP" metadata::trusted true >/dev/null 2>&1 || true
    fi
    printf '[OK] Installed desktop shortcut: %s\n' "$BUREAU_DESKTOP"
else
    printf '[WARN] Desktop directory not found: %s (skipped)\n' "$BUREAU_DIR"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi

printf '[OK] Installed launcher: %s\n' "$BIN_DST"
printf '[OK] Installed icon:     %s\n' "$ICON_DST"
printf '[OK] Built portable pyz: %s (v%s)\n' "$PYZ_DST" "$VERSION"
