#!/usr/bin/env python3
"""Stdlib-only native Debian/Ubuntu/Linux Mint .deb builder for agy-workspace-sync.

Builds dist/agy-workspace-sync_<VERSION>-1_all.deb + .sha256 without root
using `dpkg-deb --build --root-owner-group`.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_NAME = "agy-workspace-sync"
MAINTAINER = "Johan Crokaert <crokaertjohan@gmail.com>"
HOMEPAGE = "https://github.com/Utaku08/agy-workspace-sync"
EXCLUDED_PARTS = (".git", ".agent", "__pycache__", ".pytest_cache", ".agy-portable")

SHIM_CLI = """#!/usr/bin/env bash
set -euo pipefail
exec python3 /usr/lib/agy-workspace-sync/agy_workspace_sync.py "$@"
"""

SHIM_DESKTOP = """#!/usr/bin/env bash
set -euo pipefail
if (($# > 0)); then
    exec python3 /usr/lib/agy-workspace-sync/agy_workspace_sync.py "$@"
fi
exec python3 /usr/lib/agy-workspace-sync/agy_workspace_sync.py --web --app-window
"""

POSTINST_SCRIPT = """#!/usr/bin/env bash
set -euo pipefail
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
"""

PRERM_SCRIPT = """#!/usr/bin/env bash
set -euo pipefail
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
"""


def read_version(root: Path) -> str:
    cfg_py = root / "agy_sync" / "config.py"
    text = cfg_py.read_text(encoding="utf-8")
    m = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', text, re.M)
    if not m:
        raise RuntimeError(f"Could not find VERSION in {cfg_py}")
    return m.group(1).strip()


def write_file_mode(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def copy_file_mode(src: Path, dst: Path, mode: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, mode)


def normalize_dir_modes(base: Path) -> None:
    for root, dirs, _files in os.walk(base):
        os.chmod(root, 0o755)
        for d in dirs:
            os.chmod(Path(root) / d, 0o755)


def compute_installed_size_kb(stage: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(stage):
        rp = Path(root)
        if rp == stage / "DEBIAN" or (stage / "DEBIAN") in rp.parents:
            continue
        for fn in files:
            fp = rp / fn
            try:
                total += fp.stat().st_size
            except OSError:
                continue
    return max(1, math.ceil(total / 1024))


def build_desktop_entry(version: str) -> str:
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Agy-Workspace-Sync\n"
        "GenericName=Workspace Control Center\n"
        f"Comment=Agy-Workspace-Sync v{version} - Centre de controle multi-agents IA\n"
        "Exec=/usr/bin/agy-sync-desktop --web --app-window\n"
        "Icon=agy-workspace-sync\n"
        "Terminal=false\n"
        "Categories=Development;Utility;\n"
        "StartupNotify=true\n"
        f"X-AppVersion={version}\n"
        "Actions=WebApp;TuiMenu;\n"
        "\n"
        "[Desktop Action WebApp]\n"
        "Name=Ouvrir l'App Web M3\n"
        "Exec=/usr/bin/agy-sync-desktop --web --app-window\n"
        "\n"
        "[Desktop Action TuiMenu]\n"
        "Name=Ouvrir le Menu TUI (Terminal)\n"
        "Exec=x-terminal-emulator -e /usr/bin/agy-sync --menu\n"
    )


def build_copyright(root: Path) -> str:
    lic = root / "LICENSE"
    lic_body = lic.read_text(encoding="utf-8").strip() if lic.is_file() else "See upstream LICENSE."
    return (
        f"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        f"Upstream-Name: {PKG_NAME}\n"
        f"Upstream-Contact: {MAINTAINER}\n"
        f"Source: {HOMEPAGE}\n"
        "\n"
        "Files: *\n"
        f"Copyright: Johan Crokaert\n"
        "License: Upstream\n"
        + "\n".join(f" {line}" if line else " ." for line in lic_body.splitlines())
        + "\n"
    )


def stage_package(stage: Path, root: Path, version: str) -> None:
    lib_dir = stage / "usr" / "lib" / PKG_NAME
    bin_dir = stage / "usr" / "bin"
    apps_dir = stage / "usr" / "share" / "applications"
    icon_dir = stage / "usr" / "share" / "icons" / "hicolor" / "scalable" / "apps"
    doc_dir = stage / "usr" / "share" / "doc" / PKG_NAME
    debian_dir = stage / "DEBIAN"

    copy_file_mode(root / "agy_workspace_sync.py", lib_dir / "agy_workspace_sync.py", 0o755)
    for py_file in sorted((root / "agy_sync").glob("*.py"), key=lambda p: p.name):
        if py_file.is_file() and not py_file.name.endswith(".bak"):
            copy_file_mode(py_file, lib_dir / "agy_sync" / py_file.name, 0o644)

    write_file_mode(bin_dir / "agy-sync", SHIM_CLI, 0o755)
    write_file_mode(bin_dir / "agy-sync-desktop", SHIM_DESKTOP, 0o755)
    write_file_mode(apps_dir / f"{PKG_NAME}.desktop", build_desktop_entry(version), 0o644)

    icon_src = root / "assets" / f"{PKG_NAME}.svg"
    if not icon_src.is_file():
        raise FileNotFoundError(f"Missing icon asset: {icon_src}")
    copy_file_mode(icon_src, icon_dir / f"{PKG_NAME}.svg", 0o644)

    for doc_name in ("README.md", "CHANGELOG.md"):
        doc_src = root / doc_name
        if doc_src.is_file():
            copy_file_mode(doc_src, doc_dir / doc_name, 0o644)
    write_file_mode(doc_dir / "copyright", build_copyright(root), 0o644)

    installed_kb = compute_installed_size_kb(stage)
    control = (
        f"Package: {PKG_NAME}\n"
        f"Version: {version}-1\n"
        "Section: devel\n"
        "Priority: optional\n"
        "Architecture: all\n"
        "Depends: python3 (>= 3.11)\n"
        f"Installed-Size: {installed_kb}\n"
        f"Maintainer: {MAINTAINER}\n"
        f"Homepage: {HOMEPAGE}\n"
        "Description: Multi-agent AI workspace forensic & toolchain control center\n"
        " Zero-dependency Python stdlib CLI and local Material Design 3 Web App\n"
        " for auditing coding agent workspaces, plugins, skills, MCP configs,\n"
        " DLP findings, install parity, and verified GitHub Radar tooling.\n"
    )
    write_file_mode(debian_dir / "control", control, 0o644)
    write_file_mode(debian_dir / "postinst", POSTINST_SCRIPT, 0o755)
    write_file_mode(debian_dir / "prerm", PRERM_SCRIPT, 0o755)
    normalize_dir_modes(stage)


def verify_deb(deb_path: Path) -> None:
    info = subprocess.run(["dpkg-deb", "--info", str(deb_path)], capture_output=True, text=True, check=True)
    contents = subprocess.run(["dpkg-deb", "--contents", str(deb_path)], capture_output=True, text=True, check=True)
    print(info.stdout.strip())
    bad: list[str] = []
    for line in contents.stdout.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        entry = parts[5]
        low = entry.lower()
        if any(f"/{ex}/" in low or low.endswith(f"/{ex}") for ex in EXCLUDED_PARTS) or ".bak" in low:
            bad.append(entry)
    if bad:
        raise RuntimeError(f"Excluded files leaked into {deb_path.name}: {bad}")
    print(f"[OK] Verified {deb_path.name}: 0 excluded files.")


def write_sha256(deb_path: Path) -> Path:
    digest = hashlib.sha256(deb_path.read_bytes()).hexdigest()
    sha_path = Path(f"{deb_path}.sha256")
    sha_path.write_text(f"{digest}  {deb_path.name}\n", encoding="utf-8")
    return sha_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build native Debian/Ubuntu/Linux Mint .deb package for agy-workspace-sync."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Output directory for .deb and .sha256 (default: dist/).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned build actions without creating output artifacts.",
    )
    args = parser.parse_args(argv)

    version = read_version(REPO_ROOT)
    out_dir = args.out_dir.expanduser().resolve()
    deb_name = f"{PKG_NAME}_{version}-1_all.deb"
    deb_path = out_dir / deb_name

    if args.dry_run:
        print(f"[DRY-RUN] Would build {deb_path} (root-owner-group, no sudo)")
        print(f"[DRY-RUN] Would write {deb_path}.sha256")
        print("[DRY-RUN] Layout: /usr/lib/agy-workspace-sync, /usr/bin/agy-sync{,-desktop}, .desktop, .svg, doc")
        return 0

    if not shutil.which("dpkg-deb"):
        print("[ERROR] dpkg-deb not found in PATH.", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agy_deb_stage_") as tmp:
        stage = Path(tmp) / f"{PKG_NAME}_{version}-1_all"
        stage_package(stage, REPO_ROOT, version)
        subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(stage), str(deb_path)],
            check=True,
        )

    verify_deb(deb_path)
    sha_path = write_sha256(deb_path)
    print(f"[OK] Built:  {deb_path}")
    print(f"[OK] SHA256: {sha_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
