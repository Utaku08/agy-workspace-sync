#!/usr/bin/env python3
"""Stdlib-only portable Linux executable builder (.pyz zipapp + optional PyInstaller)."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PYZ_PATH = REPO_ROOT / "dist" / "agy-workspace-sync-linux-portable.pyz"
DEFAULT_BIN_PATH = REPO_ROOT / "dist" / "Agy-Workspace-Sync"
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
PYZ_SHEBANG = b"#!/usr/bin/env python3\n"
PYZ_MAIN_PY = (
    "import agy_workspace_sync\n\n"
    "if __name__ == '__main__':\n"
    "    raise SystemExit(agy_workspace_sync.main())\n"
).encode("utf-8")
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
REQUIRED_PYZ_MEMBERS = (
    "__main__.py",
    "agy_workspace_sync.py",
    "agy_sync/__init__.py",
    "agy_sync/config.py",
    "agy_sync/platform_compat.py",
    "agy_sync/web_app.py",
)


def is_excluded_rel(rel_posix: str) -> bool:
    """Return True if a relative POSIX archive path violates bundle exclusions."""
    norm = rel_posix.replace("\\", "/").lstrip("/")
    if not norm:
        return True
    parts = [p for p in norm.split("/") if p]
    if any(p in EXCLUDED_DIR_NAMES for p in parts):
        return True
    name_low = parts[-1].lower()
    return ".bak" in name_low or name_low.endswith((".pyc", ".pyo"))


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


def _ensure_within_root(path: Path, root: Path) -> Path:
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    try:
        resolved_path.relative_to(resolved_root)
    except ValueError as exc:
        raise RuntimeError(f"Refusing path outside repo root: {path} -> {resolved_path}") from exc
    return resolved_path


def collect_pyz_sources(repo_root: Path = REPO_ROOT) -> list[tuple[str, Path]]:
    """Return allowlisted (arcname, resolved_path) pairs for the .pyz archive."""
    entries: list[tuple[str, Path]] = []
    entry_py = repo_root / "agy_workspace_sync.py"
    if not entry_py.is_file():
        raise FileNotFoundError(f"Missing entrypoint: {entry_py}")
    entries.append(("agy_workspace_sync.py", _ensure_within_root(entry_py, repo_root)))

    pkg_dir = repo_root / "agy_sync"
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"Missing package directory: {pkg_dir}")
    for py_file in sorted(pkg_dir.glob("*.py")):
        rel = f"agy_sync/{py_file.name}"
        if py_file.is_file() and not is_excluded_rel(rel):
            entries.append((rel, _ensure_within_root(py_file, repo_root)))
    return entries


def verify_pyz(pyz_path: Path, expected_sha256: str) -> list[str]:
    """Verify SHA-256, ZIP CRC integrity, exclusions, and required members."""
    actual_sha = _sha256_file(pyz_path)
    if actual_sha != expected_sha256:
        raise RuntimeError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")
    with zipfile.ZipFile(pyz_path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise RuntimeError(f"Corrupt PYZ member: {bad_member}")
        names = zf.namelist()
    bad_excluded = [n for n in names if is_excluded_rel(n)]
    if bad_excluded:
        raise RuntimeError(f"Excluded entries leaked into PYZ: {bad_excluded}")
    missing_req = [m for m in REQUIRED_PYZ_MEMBERS if m not in names]
    if missing_req:
        raise RuntimeError(f"Required runtime members missing from PYZ: {missing_req}")
    return sorted(names)


def build_portable_pyz(
    out_path: Path = DEFAULT_PYZ_PATH,
    *,
    repo_root: Path = REPO_ROOT,
    dry_run: bool = False,
    write_sha256: bool = True,
) -> dict[str, Any]:
    """Build and verify an executable single-file .pyz zipapp atomically."""
    sources = collect_pyz_sources(repo_root)
    sha_path = out_path.parent / f"{out_path.name}.sha256"

    if dry_run:
        return {
            "artifact": out_path,
            "sha_path": sha_path if write_sha256 else None,
            "sha256": None,
            "entries": [rel for rel, _ in sources],
            "dry_run": True,
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=out_path.parent, prefix=".tmp-", suffix=".pyz")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        payloads: dict[str, bytes] = {"__main__.py": PYZ_MAIN_PY}
        for rel, src in sources:
            payloads[rel] = src.read_bytes()

        with tmp_path.open("wb") as out_fh:
            out_fh.write(PYZ_SHEBANG)
            with zipfile.ZipFile(
                out_fh,
                "w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=9,
            ) as zf:
                for arcname in sorted(payloads):
                    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.create_system = 3
                    info.external_attr = 0o644 << 16
                    zf.writestr(
                        info,
                        payloads[arcname],
                        compress_type=zipfile.ZIP_DEFLATED,
                        compresslevel=9,
                    )
            out_fh.flush()
            os.fsync(out_fh.fileno())
        digest = _sha256_file(tmp_path)
        verified_names = verify_pyz(tmp_path, digest)
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if write_sha256:
        _atomic_write_text(sha_path, f"{digest}  {out_path.name}\n")

    return {
        "artifact": out_path,
        "sha_path": sha_path if write_sha256 else None,
        "sha256": digest,
        "entries": verified_names,
        "dry_run": False,
    }


def _resolve_pyinstaller_cmd() -> list[str]:
    exe = shutil.which("pyinstaller")
    if exe:
        return [exe]
    if importlib.util.find_spec("PyInstaller") is not None:
        return [sys.executable, "-m", "PyInstaller"]
    raise RuntimeError(
        "PyInstaller is not installed. Install it in a user venv or use the default .pyz build."
    )


def build_pyinstaller_binary(
    out_path: Path = DEFAULT_BIN_PATH,
    *,
    repo_root: Path = REPO_ROOT,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build a standalone Linux binary via PyInstaller using the repo spec."""
    spec_path = repo_root / "packaging" / "agy-workspace-sync.spec"
    if not spec_path.is_file():
        raise FileNotFoundError(f"Missing PyInstaller spec: {spec_path}")
    sha_path = out_path.parent / f"{out_path.name}.sha256"

    if dry_run:
        return {
            "artifact": out_path,
            "sha_path": sha_path,
            "sha256": None,
            "entries": [spec_path.name],
            "dry_run": True,
        }

    pyi_cmd = _resolve_pyinstaller_cmd()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="agy_pyi_linux_") as work_tmp:
        work_root = Path(work_tmp)
        tmp_dist = work_root / "dist"
        tmp_work = work_root / "build"
        cmd = [
            *pyi_cmd,
            "--noconfirm",
            "--clean",
            "--distpath",
            str(tmp_dist),
            "--workpath",
            str(tmp_work),
            str(spec_path),
        ]
        subprocess.run(cmd, cwd=repo_root, check=True)
        built = tmp_dist / "Agy-Workspace-Sync"
        if not built.is_file():
            raise RuntimeError(f"PyInstaller did not produce expected binary: {built}")

        fd, tmp_name = tempfile.mkstemp(dir=out_path.parent, prefix=".tmp-", suffix=".bin")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            shutil.copy2(built, tmp_path)
            digest = _sha256_file(tmp_path)
            os.chmod(tmp_path, 0o755)
            os.replace(tmp_path, out_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    _atomic_write_text(sha_path, f"{digest}  {out_path.name}\n")
    return {
        "artifact": out_path,
        "sha_path": sha_path,
        "sha256": digest,
        "entries": [out_path.name],
        "dry_run": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build portable Linux executable (.pyz zipapp or optional PyInstaller binary)."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        metavar="PATH",
        help="Destination path for the built executable artifact.",
    )
    parser.add_argument(
        "--pyinstaller",
        action="store_true",
        help="Build a standalone binary with PyInstaller instead of a .pyz zipapp.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned build details without writing files.",
    )
    args = parser.parse_args(argv)

    if args.pyinstaller:
        target = args.out if args.out is not None else DEFAULT_BIN_PATH
        result = build_pyinstaller_binary(out_path=target, dry_run=args.dry_run)
    else:
        target = args.out if args.out is not None else DEFAULT_PYZ_PATH
        result = build_portable_pyz(out_path=target, dry_run=args.dry_run)

    if result["dry_run"]:
        print(f"[DRY-RUN] {result['artifact']} ({len(result['entries'])} entries)")
        for name in result["entries"]:
            print(f"  + {name}")
        return 0

    print(
        f"[OK] {result['artifact']} ({len(result['entries'])} entries) "
        f"sha256={result['sha256']}"
    )
    if result["sha_path"] is not None:
        print(f"[OK] {result['sha_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
