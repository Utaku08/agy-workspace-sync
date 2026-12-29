#!/usr/bin/env python3
"""Stdlib-only zero-install Windows standalone portable ZIP builder (official embedded Python)."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "dist"
DEFAULT_PYTHON_VERSION = "3.12.9"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "agy-workspace-sync" / "win_embed"
ALLOWED_EMBED_HOST = "www.python.org"
OPTIONAL_BUNDLE_FILES = (
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CHANGELOG.md",
    "assets/agy-workspace-sync.svg",
)
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

VBS_LAUNCHER = "Lancer-Agy-Workspace-Sync.vbs"
TUI_LAUNCHER = "Lancer-Agy-Workspace-Sync-TUI.bat"
CLI_LAUNCHER = "Lancer-Agy-Workspace-Sync-CLI.bat"
README_WIN = "LISEZ-MOI-WINDOWS.txt"

EXCLUDED_DIR_NAMES = frozenset({
    ".git", ".agent", "graphify-out", "tests", "dist", "__pycache__", ".agy-portable", ".pytest_cache",
})
_VERSION_RE = re.compile(r'^VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_PY_VER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def read_version(repo_root: Path = REPO_ROOT) -> str:
    """Read VERSION from agy_sync/config.py without importing the package."""
    cfg_path = repo_root / "agy_sync" / "config.py"
    match = _VERSION_RE.search(cfg_path.read_text(encoding="utf-8"))
    if not match:
        raise RuntimeError(f"Could not find VERSION in {cfg_path}")
    return match.group(1)


def is_excluded_rel(rel_posix: str) -> bool:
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


def _verify_sha256(path: Path, expected: str | None) -> str:
    actual = _sha256_file(path)
    if expected is not None:
        exp = expected.strip().lower()
        if not _SHA256_RE.match(exp):
            raise ValueError(f"Invalid --sha256 digest: {expected!r}")
        if not hmac.compare_digest(actual.lower(), exp):
            raise RuntimeError(f"SHA-256 mismatch for {path.name}: expected {exp}, got {actual}")
    return actual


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


def _validate_python_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != ALLOWED_EMBED_HOST:
        raise ValueError(f"Refusing non-allowlisted embed URL (must be https://{ALLOWED_EMBED_HOST}/...): {url}")
    if parsed.username or parsed.password:
        raise ValueError("Refusing URL with embedded credentials")


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        _validate_python_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _pth_name(python_version: str) -> str:
    m = _PY_VER_RE.match(python_version)
    if not m:
        raise ValueError(f"Invalid --python-version (expected X.Y.Z): {python_version!r}")
    return f"python{m.group(1)}{m.group(2)}._pth"


def fetch_embed_zip(
    python_version: str,
    cache_dir: Path,
    *,
    embed_zip: Path | None = None,
    expected_sha256: str | None = None,
) -> Path:
    """Return a validated local Python Windows embeddable x64 zip path."""
    if embed_zip is not None:
        local = embed_zip.expanduser().resolve()
        if not local.is_file():
            raise FileNotFoundError(f"Embed ZIP not found: {local}")
        _verify_sha256(local, expected_sha256)
        return local

    if not _PY_VER_RE.match(python_version):
        raise ValueError(f"Invalid --python-version (expected X.Y.Z): {python_version!r}")
    zip_name = f"python-{python_version}-embed-amd64.zip"
    cached = cache_dir.expanduser() / zip_name
    if cached.is_file():
        with zipfile.ZipFile(cached, "r") as zf:
            if zf.testzip() is not None:
                raise RuntimeError(f"Corrupt cached embed ZIP: {cached}")
        _verify_sha256(cached, expected_sha256)
        return cached

    url = f"https://{ALLOWED_EMBED_HOST}/ftp/python/{python_version}/{zip_name}"
    _validate_python_url(url)
    cache_dir.expanduser().mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(_AllowlistedRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "agy-workspace-sync-builder/8.1"})
    fd, tmp_name = tempfile.mkstemp(dir=cache_dir.expanduser(), prefix=".tmp-", suffix=".zip")
    tmp_path = Path(tmp_name)
    try:
        with opener.open(req, timeout=120) as resp:
            _validate_python_url(resp.geturl())
            with os.fdopen(fd, "wb") as fh:
                for chunk in iter(lambda: resp.read(65536), b""):
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
        with zipfile.ZipFile(tmp_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"Downloaded embed ZIP has corrupt member: {bad}")
        _verify_sha256(tmp_path, expected_sha256)
        os.replace(tmp_path, cached)
        return cached
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def patch_pth_content(raw_text: str) -> bytes:
    """Add '..' and uncomment 'import site' in pythonXY._pth with CRLF line endings."""
    lines = [ln.rstrip("\r\n") for ln in raw_text.splitlines()]
    has_parent = any(ln.strip() == ".." for ln in lines)
    saw_import_site = False
    out: list[str] = []
    for ln in lines:
        stripped = ln.strip()
        if stripped in ("#import site", "# import site"):
            out.append("import site")
            saw_import_site = True
        elif stripped == "import site":
            out.append(ln)
            saw_import_site = True
        else:
            out.append(ln)
    if not has_parent:
        out.append("..")
    if not saw_import_site:
        out.append("import site")
    return ("\r\n".join(out) + "\r\n").encode("utf-8")


def _render_vbs_launcher() -> bytes:
    lines = [
        "' Agy-Workspace-Sync zero-console Windows launcher",
        "Option Explicit",
        'Dim fso, shell, root, pyw, entry, cmd',
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        'Set shell = CreateObject("WScript.Shell")',
        "root = fso.GetParentFolderName(WScript.ScriptFullName)",
        'pyw = root & "\\runtime\\pythonw.exe"',
        'entry = root & "\\agy_workspace_sync.py"',
        'If Not fso.FileExists(pyw) Then',
        '    MsgBox "runtime\\pythonw.exe introuvable dans " & root, 16, "Agy-Workspace-Sync"',
        "    WScript.Quit 1",
        "End If",
        "shell.CurrentDirectory = root",
        'cmd = """" & pyw & """ """ & entry & """ --portable --web --app-window"',
        "shell.Run cmd, 0, False",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _render_tui_bat() -> bytes:
    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        'set "ROOT=%~dp0"',
        'if not exist "%ROOT%runtime\\python.exe" (',
        '    echo [ERROR] runtime\\python.exe introuvable dans "%ROOT%".',
        "    pause",
        "    endlocal & exit /b 1",
        ")",
        'pushd "%ROOT%"',
        '"%ROOT%runtime\\python.exe" "%ROOT%agy_workspace_sync.py" --portable --menu',
        'set "RC=%ERRORLEVEL%"',
        "popd",
        'if not "%RC%"=="0" (',
        "    echo [ERROR] Agy-Workspace-Sync s'est termine avec le code %RC%.",
        "    pause",
        ")",
        "endlocal & exit /b %RC%",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _render_cli_bat() -> bytes:
    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        'set "ROOT=%~dp0"',
        'if not exist "%ROOT%runtime\\python.exe" (',
        '    echo [ERROR] runtime\\python.exe introuvable dans "%ROOT%".',
        "    endlocal & exit /b 1",
        ")",
        '"%ROOT%runtime\\python.exe" "%ROOT%agy_workspace_sync.py" --portable %*',
        'set "RC=%ERRORLEVEL%"',
        "endlocal & exit /b %RC%",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _render_readme_win(version: str, python_version: str) -> bytes:
    lines = [
        f"Agy-Workspace-Sync v{version} — Version Windows Portable Autonome",
        "=" * 64,
        "",
        f"Inclut Python {python_version} officiel embarque (runtime\\).",
        "Aucune installation, aucun droit administrateur et aucun Python systeme requis.",
        "",
        "Demarrage rapide :",
        "  1. Dezippez cette archive ou vous voulez (Bureau, Dossier personnel, cle USB).",
        f"  2. Double-cliquez sur {VBS_LAUNCHER}",
        "     -> Ouvre l'application M3 sans fenetre noire de console.",
        "",
        "Autres lanceurs :",
        f"  - {TUI_LAUNCHER} : Menu terminal interactif (TUI)",
        f"  - {CLI_LAUNCHER} : Mode ligne de commande (ex: {CLI_LAUNCHER} --selftest)",
        "",
        "Mode portable :",
        "  Le fichier .portable garde toute la configuration et le cache dans .agy-portable\\",
        "  juste a cote de l'application (rien n'est ecrit dans AppData).",
        "",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _is_safe_zip_member(name: str) -> bool:
    norm = name.replace("\\", "/")
    if not norm or norm.startswith("/") or ":" in norm.split("/")[0]:
        return False
    return ".." not in norm.split("/")


def _write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    zf.writestr(info, data)


def build_windows_standalone(
    *,
    repo_root: Path = REPO_ROOT,
    out_path: Path | None = None,
    python_version: str = DEFAULT_PYTHON_VERSION,
    embed_zip: Path | None = None,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    expected_sha256: str | None = None,
) -> tuple[Path, str, int]:
    """Build and verify the self-contained Windows portable ZIP + .sha256 atomically."""
    version = read_version(repo_root)
    pth_filename = _pth_name(python_version)
    pth_arcname = f"runtime/{pth_filename}"
    target = out_path if out_path is not None else (DEFAULT_OUT_DIR / f"agy-workspace-sync-v{version}-windows-standalone.zip")
    target = target.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)

    embed_path = fetch_embed_zip(python_version, cache_dir, embed_zip=embed_zip, expected_sha256=expected_sha256)

    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".zip")
    os.close(fd)
    tmp_zip = Path(tmp_name)
    try:
        patched_pth_written = False
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as out_zf:
            with zipfile.ZipFile(embed_path, "r") as emb_zf:
                for member in sorted(emb_zf.infolist(), key=lambda i: i.filename):
                    if member.is_dir():
                        continue
                    rel = member.filename.replace("\\", "/").lstrip("/")
                    if not _is_safe_zip_member(rel):
                        raise RuntimeError(f"Unsafe path in embed ZIP: {member.filename!r}")
                    data = emb_zf.read(member.filename)
                    if rel.lower() == pth_filename.lower():
                        data = patch_pth_content(data.decode("utf-8", errors="replace"))
                        _write_zip_entry(out_zf, pth_arcname, data)
                        patched_pth_written = True
                    else:
                        _write_zip_entry(out_zf, f"runtime/{rel}", data)

            if not patched_pth_written:
                raise RuntimeError(f"Missing {pth_filename} inside embed ZIP {embed_path.name}")

            # App entrypoint & package
            entry_py = repo_root / "agy_workspace_sync.py"
            if not entry_py.is_file():
                raise FileNotFoundError(f"Missing entrypoint: {entry_py}")
            app_entries: dict[str, bytes] = {"agy_workspace_sync.py": entry_py.read_bytes()}

            for py_file in sorted((repo_root / "agy_sync").glob("*.py")):
                rel = f"agy_sync/{py_file.name}"
                if py_file.is_file() and not is_excluded_rel(rel):
                    app_entries[rel] = py_file.read_bytes()

            win_dir = repo_root / "scripts" / "windows"
            if win_dir.is_dir():
                for wf in sorted(win_dir.iterdir()):
                    rel = f"scripts/windows/{wf.name}"
                    if wf.is_file() and not is_excluded_rel(rel):
                        app_entries[rel] = wf.read_bytes()

            spec_file = repo_root / "packaging" / "agy-workspace-sync.spec"
            if spec_file.is_file():
                app_entries["packaging/agy-workspace-sync.spec"] = spec_file.read_bytes()

            for rel_doc in OPTIONAL_BUNDLE_FILES:
                doc_path = repo_root / rel_doc
                if doc_path.is_file() and not doc_path.is_symlink() and not is_excluded_rel(rel_doc):
                    app_entries[rel_doc] = doc_path.read_bytes()

            app_entries[".portable"] = b"portable=1\n"
            app_entries[VBS_LAUNCHER] = _render_vbs_launcher()
            app_entries[TUI_LAUNCHER] = _render_tui_bat()
            app_entries[CLI_LAUNCHER] = _render_cli_bat()
            app_entries[README_WIN] = _render_readme_win(version, python_version)

            for arcname, payload in sorted(app_entries.items()):
                _write_zip_entry(out_zf, arcname, payload)

        with zipfile.ZipFile(tmp_zip, "r") as check_zf:
            bad = check_zf.testzip()
            if bad is not None:
                raise RuntimeError(f"Corrupt output ZIP member: {bad}")
            names = set(check_zf.namelist())
        required = (
            "runtime/pythonw.exe",
            pth_arcname,
            ".portable",
            VBS_LAUNCHER,
            "agy_workspace_sync.py",
            "agy_sync/web_lifecycle.py",
        )
        missing = [r for r in required if r not in names]
        if missing:
            raise RuntimeError(f"Required members missing from output ZIP: {missing}")
        leaked = [n for n in names if is_excluded_rel(n)]
        if leaked:
            raise RuntimeError(f"Excluded entries leaked into output ZIP: {sorted(leaked)}")

        digest = _sha256_file(tmp_zip)
        os.replace(tmp_zip, target)
    except Exception:
        try:
            tmp_zip.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    _atomic_write_text(target.with_name(target.name + ".sha256"), f"{digest}  {target.name}\n")
    return target, digest, len(names)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a self-contained zero-install Windows portable ZIP with official embedded Python.",
    )
    parser.add_argument("--python-version", default=DEFAULT_PYTHON_VERSION, help="Official Python embed version (default: %(default)s)")
    parser.add_argument("--embed-zip", type=Path, default=None, help="Local Python embeddable ZIP path (offline/tests)")
    parser.add_argument("--sha256", default=None, help="Optional expected SHA-256 hex digest for the embed ZIP")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help="Cache directory for downloaded embed ZIPs")
    parser.add_argument("--out", type=Path, default=None, help="Output ZIP path (default: dist/agy-workspace-sync-v<VERSION>-windows-standalone.zip)")
    args = parser.parse_args(argv)

    out_zip, digest, count = build_windows_standalone(
        python_version=args.python_version,
        embed_zip=args.embed_zip,
        cache_dir=args.cache_dir,
        expected_sha256=args.sha256,
        out_path=args.out,
    )
    print(f"BUILT {out_zip} ({count} entries) sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
