"""agy_sync.release_hygiene — Pre-publish hygiene gate for source, staged tree & built artifacts."""
from __future__ import annotations

import os
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from .config import HOME
from .security import scan_text_for_secrets

_SKIP_DIRS = frozenset({
    ".git", ".agy-portable", "dist", "build", "node_modules", "target",
    "graphify-out", "__pycache__", ".venv", "venv",
})
_BINARY_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
    ".ttf", ".otf", ".zip", ".pyz", ".deb", ".apk", ".exe", ".so", ".dll",
    ".db", ".sqlite", ".sqlite3", ".tar", ".gz", ".xz", ".bz2", ".pdf",
})
_MAX_SOURCE_SCAN_BYTES = 512_000
_MAX_ARTIFACT_ENTRY_BYTES = 262_144

_FORBIDDEN_FILENAMES = frozenset({
    ".env", "keystore.properties", "local.properties", "google-services.json", "id_rsa",
})
_FORBIDDEN_EXTS = frozenset({".jks", ".keystore", ".pem"})
_FORBIDDEN_ARCHIVE_SUBSTRINGS = (".git/", ".agent/handoff.md", "keystore.properties", "id_rsa")
_ARTIFACT_TEXT_EXTS = frozenset({
    ".json", ".properties", ".xml", ".py", ".md", ".txt", ".yaml", ".yml",
    ".toml", ".cfg", ".ini", ".sh", ".env", ".gradle", ".kts",
})
_ARTIFACT_TEXT_PREFIXES = ("assets/", "res/raw/", "meta-inf/")
_RE_BAK = re.compile(r"\.bak(\.|$)", re.IGNORECASE)
_RE_PRIVATE_KEY_JSON = re.compile(r'"private_key"\s*:\s*"-----BEGIN', re.IGNORECASE)


def _is_test_fixture(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1].lower()
    return rel_posix.startswith("tests/") and name.startswith("test_") and name.endswith(".py")


def _personal_home_markers() -> list[str]:
    home_s, user = str(HOME).rstrip("/\\"), HOME.name.strip()
    raw = ([home_s] if len(home_s) > 4 else []) + ([f"/home/{user}", f"C:\\Users\\{user}"] if len(user) >= 3 else [])
    return list(dict.fromkeys(raw))


def _blocked_terms(cfg: dict[str, Any] | None) -> list[str]:
    raw = cfg.get("privacy_blocked_terms") if isinstance(cfg, dict) else None
    if not isinstance(raw, list):
        return []
    return [t.strip() for t in raw if isinstance(t, str) and len(t.strip()) >= 2]


def _is_forbidden_name(rel_posix: str, *, for_artifact: bool = False) -> tuple[bool, str]:
    lower = rel_posix.lower().replace("\\", "/")
    name = lower.rsplit("/", 1)[-1]
    if name in _FORBIDDEN_FILENAMES or name.startswith(".env."):
        return True, f"forbidden filename: {name}"
    if any(name.endswith(ext) for ext in _FORBIDDEN_EXTS):
        return True, f"forbidden key/cert extension: {name}"
    if for_artifact:
        if _RE_BAK.search(name):
            return True, f"backup artifact bundled: {name}"
        for sub in _FORBIDDEN_ARCHIVE_SUBSTRINGS:
            if sub in lower:
                return True, f"forbidden path in archive: {rel_posix}"
    return False, ""


def _scan_text_content(
    text: str,
    home_markers: list[str],
    terms: list[str],
    rel_label: str,
) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for f in scan_text_for_secrets(rel_label, text):
        kind = str(f.get("type") or f.get("rule") or "secret")
        hits.append(("secret", f"secret pattern detected ({kind})"))
        if len(hits) >= 5:
            return hits
    for marker in home_markers:
        if marker in text:
            hits.append(("home_path", f"personal home path leak ({marker})"))
            break
    low_txt = text.lower()
    for term in terms:
        if term.lower() in low_txt:
            hits.append(("privacy_term", f"blocked privacy term matched ({term[:24]})"))
            break
    return hits


def _git_tracked_set(project_path: Path) -> set[str]:
    if not (project_path / ".git").exists():
        return set()
    try:
        r = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(project_path),
            capture_output=True,
            timeout=6,
            shell=False,
        )
        if r.returncode == 0 and r.stdout:
            return {p.decode("utf-8", errors="ignore").replace("\\", "/") for p in r.stdout.split(b"\x00") if p}
    except Exception:
        pass
    return set()


def _git_ignored_set(project_path: Path, rel_paths: list[str]) -> set[str]:
    if not rel_paths or not (project_path / ".git").exists():
        return set()
    try:
        payload = "\x00".join(rel_paths).encode("utf-8", errors="ignore")
        r = subprocess.run(
            ["git", "check-ignore", "--stdin", "-z"],
            cwd=str(project_path),
            input=payload,
            capture_output=True,
            timeout=6,
            shell=False,
        )
        if r.returncode in (0, 1) and r.stdout:
            return {p.decode("utf-8", errors="ignore").replace("\\", "/") for p in r.stdout.split(b"\x00") if p}
    except Exception:
        pass
    return set()


def audit_source_and_staged_hygiene(project_path: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Scan source/stageable files for secrets, forbidden files, home paths & blocked PII terms."""
    proj = Path(project_path).resolve()
    home_markers = _personal_home_markers()
    terms = _blocked_terms(cfg)
    tracked = _git_tracked_set(proj)
    blockers: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    scanned_files = 0
    candidate_sensitive: list[str] = []
    files_to_scan: list[tuple[Path, str]] = []

    for root, dirs, files in os.walk(proj):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fn in sorted(files):
            if _RE_BAK.search(fn):
                continue
            p = Path(root) / fn
            try:
                rel = p.relative_to(proj).as_posix()
            except ValueError:
                continue
            bad_name, reason = _is_forbidden_name(rel, for_artifact=False)
            if bad_name:
                if rel in tracked:
                    blockers.append({"file": rel, "kind": "forbidden_file", "detail": f"tracked {reason}"})
                else:
                    candidate_sensitive.append(rel)
                continue
            if p.suffix.lower() in _BINARY_EXTS:
                continue
            files_to_scan.append((p, rel))

    if candidate_sensitive:
        ignored = _git_ignored_set(proj, candidate_sensitive)
        for rel in candidate_sensitive:
            if rel not in ignored:
                full = proj / rel
                detail = f"unignored sensitive file: {rel}"
                if rel.lower().endswith("google-services.json"):
                    try:
                        txt = full.read_text(encoding="utf-8", errors="ignore")
                        if not _RE_PRIVATE_KEY_JSON.search(txt):
                            warnings.append({"file": rel, "kind": "sensitive_config", "detail": detail})
                            continue
                    except OSError:
                        pass
                blockers.append({"file": rel, "kind": "forbidden_file", "detail": detail})

    for p, rel in files_to_scan:
        try:
            if p.stat().st_size > _MAX_SOURCE_SCAN_BYTES:
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned_files += 1
        hits = _scan_text_content(txt, home_markers, terms, rel)
        target = warnings if _is_test_fixture(rel) else blockers
        for kind, detail in hits:
            target.append({"file": rel, "kind": kind, "detail": detail})
            if len(blockers) >= 100:
                break
        if len(blockers) >= 100:
            break

    return {
        "ok": len(blockers) == 0,
        "scanned_files": scanned_files,
        "blockers": blockers,
        "warnings": warnings,
    }


def _should_scan_archive_entry(entry_name: str) -> bool:
    low = entry_name.lower().replace("\\", "/")
    if any(low.startswith(pref) for pref in _ARTIFACT_TEXT_PREFIXES):
        return not any(low.endswith(ext) for ext in _BINARY_EXTS)
    return any(low.endswith(ext) for ext in _ARTIFACT_TEXT_EXTS)


def _audit_zip_like(
    art_path: Path,
    home_markers: list[str],
    terms: list[str],
    blockers: list[dict[str, str]],
) -> None:
    with zipfile.ZipFile(art_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            bad_name, reason = _is_forbidden_name(name, for_artifact=True)
            if bad_name:
                blockers.append({"artifact": art_path.name, "entry": name, "kind": "forbidden_file", "detail": reason})
                continue
            if info.file_size > _MAX_ARTIFACT_ENTRY_BYTES or not _should_scan_archive_entry(name):
                continue
            try:
                raw = zf.read(info)
                txt = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
            for kind, detail in _scan_text_content(txt, home_markers, terms, name):
                blockers.append({"artifact": art_path.name, "entry": name, "kind": kind, "detail": detail})


def _audit_tar_gz(
    art_path: Path,
    home_markers: list[str],
    terms: list[str],
    blockers: list[dict[str, str]],
) -> None:
    with tarfile.open(art_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            name = member.name
            bad_name, reason = _is_forbidden_name(name, for_artifact=True)
            if bad_name:
                blockers.append({"artifact": art_path.name, "entry": name, "kind": "forbidden_file", "detail": reason})
                continue
            if member.size > _MAX_ARTIFACT_ENTRY_BYTES or not _should_scan_archive_entry(name):
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            try:
                txt = fobj.read(_MAX_ARTIFACT_ENTRY_BYTES).decode("utf-8", errors="ignore")
            except Exception:
                continue
            for kind, detail in _scan_text_content(txt, home_markers, terms, name):
                blockers.append({"artifact": art_path.name, "entry": name, "kind": kind, "detail": detail})


def _audit_deb(art_path: Path, blockers: list[dict[str, str]], warnings: list[dict[str, str]]) -> None:
    try:
        r = subprocess.run(
            ["dpkg-deb", "--contents", str(art_path)],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
    except FileNotFoundError:
        warnings.append({"artifact": art_path.name, "entry": "", "kind": "tool_missing", "detail": "dpkg-deb unavailable"})
        return
    except Exception as exc:
        warnings.append({"artifact": art_path.name, "entry": "", "kind": "scan_error", "detail": str(exc)[:120]})
        return
    if r.returncode != 0:
        warnings.append({"artifact": art_path.name, "entry": "", "kind": "scan_error", "detail": "dpkg-deb --contents failed"})
        return
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        entry = parts[-1].lstrip("./")
        if not entry or entry.endswith("/"):
            continue
        bad_name, reason = _is_forbidden_name(entry, for_artifact=True)
        if bad_name:
            blockers.append({"artifact": art_path.name, "entry": entry, "kind": "forbidden_file", "detail": reason})


def audit_built_artifacts_hygiene(
    project_path: Path,
    artifact_paths: list[Path],
    cfg: dict[str, Any],
) -> dict[str, Any]:
    """Inspect .apk, .zip, .pyz, .deb and .tar.gz artifacts for leaks and forbidden files."""
    _ = project_path
    home_markers = _personal_home_markers()
    terms = _blocked_terms(cfg)
    blockers: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    scanned_artifacts: list[str] = []

    for raw_p in artifact_paths or []:
        art_p = Path(raw_p)
        if not art_p.is_file():
            warnings.append({"artifact": art_p.name, "entry": "", "kind": "missing", "detail": "artifact not found"})
            continue
        scanned_artifacts.append(art_p.name)
        name_l = art_p.name.lower()
        try:
            if name_l.endswith((".apk", ".zip", ".pyz")):
                _audit_zip_like(art_p, home_markers, terms, blockers)
            elif name_l.endswith((".tar.gz", ".tgz")):
                _audit_tar_gz(art_p, home_markers, terms, blockers)
            elif name_l.endswith(".deb"):
                _audit_deb(art_p, blockers, warnings)
        except Exception as exc:
            warnings.append({"artifact": art_p.name, "entry": "", "kind": "scan_error", "detail": str(exc)[:120]})

    return {
        "ok": len(blockers) == 0,
        "scanned_artifacts": scanned_artifacts,
        "blockers": blockers,
        "warnings": warnings,
    }


__all__ = [
    "audit_source_and_staged_hygiene",
    "audit_built_artifacts_hygiene",
]
