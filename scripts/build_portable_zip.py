#!/usr/bin/env python3
"""Stdlib-only deterministic portable ZIP + SHA-256 packager for agy-workspace-sync."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "dist"
LAUNCHER_BAT_NAME = "Lancer-Agy-Workspace-Sync.bat"
EXE_ARCNAME = "Agy-Workspace-Sync.exe"
PYZ_ARCNAME = "agy-workspace-sync.pyz"
EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".agent",
        "graphify-out",
        "tests",
        "dist",
        "__pycache__",
        ".agy-portable",
        ".pytest_cache",
    }
)
OPTIONAL_BUNDLE_FILES = (
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CHANGELOG.md",
    "assets/agy-workspace-sync.svg",
)
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
_VERSION_RE = re.compile(r'^VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


def read_version(repo_root: Path = REPO_ROOT) -> str:
    """Read VERSION from agy_sync/config.py without importing the package."""
    cfg_path = repo_root / "agy_sync" / "config.py"
    text = cfg_path.read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    if not match:
        raise RuntimeError(f"Could not find VERSION in {cfg_path}")
    return match.group(1)


def is_excluded_rel(rel_posix: str) -> bool:
    """Return True if a relative POSIX archive path violates bundle exclusions."""
    norm = rel_posix.replace("\\", "/").lstrip("/")
    if not norm:
        return True
    parts = [p for p in norm.split("/") if p]
    if any(p in EXCLUDED_DIR_NAMES for p in parts):
        return True
    name_low = parts[-1].lower()
    if ".bak" in name_low:
        return True
    if name_low.endswith((".pyc", ".pyo")):
        return True
    return False


def _render_launcher_bat() -> bytes:
    """Return CRLF ASCII launcher preferring Agy-Workspace-Sync.exe over cmd shim."""
    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        'set "ROOT=%~dp0"',
        'if exist "%ROOT%Agy-Workspace-Sync.exe" (',
        '    start "" /MIN "%ROOT%Agy-Workspace-Sync.exe" --portable --web --app-window %*',
        "    endlocal & exit /b 0",
        ")",
        'if exist "%ROOT%scripts\\windows\\agy-sync-desktop.cmd" (',
        '    call "%ROOT%scripts\\windows\\agy-sync-desktop.cmd" --portable --web --app-window %*',
        "    endlocal & exit /b %ERRORLEVEL%",
        ")",
        'echo [ERROR] Neither Agy-Workspace-Sync.exe nor scripts\\windows\\agy-sync-desktop.cmd found in "%ROOT%".',
        "pause",
        "endlocal & exit /b 1",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _build_embedded_pyz_bytes(repo_root: Path) -> bytes:
    """Build a verified Linux .pyz archive via scripts/build_portable_linux.py in memory."""
    builder_path = repo_root / "scripts" / "build_portable_linux.py"
    spec = importlib.util.spec_from_file_location("build_portable_linux", builder_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {builder_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory(prefix="agy_embed_pyz_") as tmp_dir:
        tmp_pyz = Path(tmp_dir) / PYZ_ARCNAME
        mod.build_portable_pyz(out_path=tmp_pyz, repo_root=repo_root, write_sha256=False)
        return tmp_pyz.read_bytes()


def collect_bundle_entries(
    repo_root: Path = REPO_ROOT,
    *,
    portable_marker: bool = False,
    include_exe: Path | None = None,
    include_pyz: bool = False,
    auto_detect_exe: bool = True,
) -> list[tuple[str, Path | bytes | None]]:
    """Return sorted (arcname, source_path_bytes_or_None) tuples for the portable archive."""
    entries: dict[str, Path | bytes | None] = {}

    entry_py = repo_root / "agy_workspace_sync.py"
    if not entry_py.is_file():
        raise FileNotFoundError(f"Missing entrypoint: {entry_py}")
    entries["agy_workspace_sync.py"] = entry_py

    pkg_dir = repo_root / "agy_sync"
    for py_file in sorted(pkg_dir.glob("*.py")):
        rel = f"agy_sync/{py_file.name}"
        if py_file.is_file() and not is_excluded_rel(rel):
            entries[rel] = py_file

    win_dir = repo_root / "scripts" / "windows"
    if win_dir.is_dir():
        for win_file in sorted(win_dir.iterdir()):
            if not win_file.is_file():
                continue
            rel = f"scripts/windows/{win_file.name}"
            if not is_excluded_rel(rel):
                entries[rel] = win_file

    spec_file = repo_root / "packaging" / "agy-workspace-sync.spec"
    if spec_file.is_file():
        entries["packaging/agy-workspace-sync.spec"] = spec_file

    for rel_doc in OPTIONAL_BUNDLE_FILES:
        doc_path = repo_root / rel_doc
        if doc_path.is_file() and not doc_path.is_symlink() and not is_excluded_rel(rel_doc):
            entries[rel_doc] = doc_path

    entries[LAUNCHER_BAT_NAME] = _render_launcher_bat()

    if include_exe is not None:
        resolved_exe = include_exe.resolve()
        if not resolved_exe.is_file():
            raise FileNotFoundError(f"Requested Windows executable not found: {resolved_exe}")
        entries[EXE_ARCNAME] = resolved_exe
    elif auto_detect_exe:
        auto_exe = repo_root / "dist" / EXE_ARCNAME
        if auto_exe.is_file():
            entries[EXE_ARCNAME] = auto_exe

    if include_pyz:
        entries[PYZ_ARCNAME] = None

    if portable_marker:
        entries[".portable"] = None

    return sorted(entries.items(), key=lambda item: item[0])


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=target.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def verify_archive(zip_path: Path, expected_sha256: str) -> list[str]:
    """Re-open archive, run testzip(), verify exclusions, and confirm SHA-256."""
    actual_sha = _sha256_file(zip_path)
    if actual_sha != expected_sha256:
        raise RuntimeError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise RuntimeError(f"Corrupt ZIP member: {bad_member}")
        names = zf.namelist()
    bad_excluded = [n for n in names if is_excluded_rel(n)]
    if bad_excluded:
        raise RuntimeError(f"Excluded entries leaked into archive: {bad_excluded}")
    required_members = ("agy_workspace_sync.py", "agy_sync/dashboard.py", "agy_sync/dashboard_assets.py", "agy_sync/web_app.py")
    missing_req = [m for m in required_members if m not in names]
    if missing_req:
        raise RuntimeError(f"Required runtime members missing from archive: {missing_req}")
    return sorted(names)


def build_portable_zip(
    out_dir: Path = DEFAULT_OUT_DIR,
    *,
    portable_marker: bool = False,
    include_exe: Path | None = None,
    include_pyz: bool = False,
    dry_run: bool = False,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Build and verify dist/agy-workspace-sync-v<VERSION>-portable.zip and .sha256."""
    version = read_version(repo_root)
    zip_name = f"agy-workspace-sync-v{version}-portable.zip"
    zip_path = out_dir / zip_name
    sha_path = out_dir / f"{zip_name}.sha256"
    entries = collect_bundle_entries(
        repo_root,
        portable_marker=portable_marker,
        include_exe=include_exe,
        include_pyz=include_pyz,
    )

    if dry_run:
        return {
            "version": version,
            "zip_path": zip_path,
            "sha_path": sha_path,
            "sha256": None,
            "entries": [name for name, _ in entries],
            "dry_run": True,
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=out_dir, prefix=".tmp-", suffix=".zip")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for arcname, src in entries:
                if is_excluded_rel(arcname):
                    raise RuntimeError(f"Refusing to pack excluded path: {arcname}")
                info = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_DATE)
                info.compress_type = zipfile.ZIP_DEFLATED
                mode = 0o755 if arcname in {"agy_workspace_sync.py", PYZ_ARCNAME, EXE_ARCNAME} else 0o644
                info.external_attr = (mode & 0xFFFF) << 16
                if arcname == PYZ_ARCNAME and src is None:
                    data = _build_embedded_pyz_bytes(repo_root)
                elif isinstance(src, bytes):
                    data = src
                elif src is None:
                    data = b""
                else:
                    data = src.read_bytes()
                zf.writestr(info, data)
        digest = _sha256_file(tmp_path)
        verified_names = verify_archive(tmp_path, digest)
        os.replace(tmp_path, zip_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    _atomic_write_text(sha_path, f"{digest}  {zip_name}\n")

    return {
        "version": version,
        "zip_path": zip_path,
        "sha_path": sha_path,
        "sha256": digest,
        "entries": verified_names,
        "dry_run": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build deterministic portable ZIP bundle and SHA-256 manifest."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Output directory for the ZIP and .sha256 manifest (default: dist/).",
    )
    parser.add_argument(
        "--portable-marker",
        action="store_true",
        help="Embed an empty .portable marker to enable portable mode automatically.",
    )
    parser.add_argument(
        "--include-exe",
        type=Path,
        default=None,
        metavar="PATH",
        help="Embed a Windows executable as Agy-Workspace-Sync.exe at archive root.",
    )
    parser.add_argument(
        "--include-pyz",
        action="store_true",
        help="Build and embed agy-workspace-sync.pyz for Linux at archive root.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned archive members without writing files.",
    )
    args = parser.parse_args(argv)

    result = build_portable_zip(
        out_dir=args.out_dir,
        portable_marker=args.portable_marker,
        include_exe=args.include_exe,
        include_pyz=args.include_pyz,
        dry_run=args.dry_run,
    )
    if result["dry_run"]:
        print(f"[DRY-RUN] {result['zip_path']} ({len(result['entries'])} entries)")
        for name in result["entries"]:
            print(f"  + {name}")
        return 0

    print(
        f"[OK] {result['zip_path']} ({len(result['entries'])} entries) "
        f"sha256={result['sha256']}"
    )
    print(f"[OK] {result['sha_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
