"""agy_sync.security — 0-token DLP scanner, MCP config audit, storage breakdown & backup plan."""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import stat
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .config import (
    BINARY_EXTS,
    EXCLUDED_DIRS,
    HOME,
    RE_JSONC_BLOCK,
    RE_JSONC_LINE,
    RE_JSONC_TRAILING_COMMA,
    atomic_write,
    run_cmd,
)

from .platform_compat import IS_WINDOWS, fast_dir_size_mb, safe_fchmod

REDACTED_MASK = "***REDACTED***"
MAX_SCAN_FILE_BYTES = 1024 * 1024
MAX_FINDINGS_PER_PROJECT = 100
_WIN_EXEC_EXTS = (".exe", ".cmd", ".bat")

SAFE_ENV_SUFFIXES = frozenset({".example", ".sample", ".template", ".dist", ".schema", ".defaults"})
SENSITIVE_KEY_EXTS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})
SENSITIVE_EXACT_NAMES = frozenset(
    {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".master.key", "credentials.json", ".npmrc", ".netrc"}
)
RUNTIME_COMMANDS = frozenset({"node", "python", "python3", "bash", "sh", "uv", "uvx", "npx"})
_SCRIPT_INTERPRETER_COMMANDS = frozenset({"node", "nodejs", "python", "python3", "bash", "sh"})
_RUNNER_COMMANDS = frozenset({"uv", "uvx", "npx"})
_INLINE_EVAL_FLAGS = frozenset({"-e", "--eval", "-c", "-m", "--print", "-p"})
_VALUE_FLAGS = frozenset(
    {
        "-r", "--require", "--import", "--loader", "--experimental-loader",
        "--env-file", "--max-old-space-size", "--conditions", "-C", "--cwd", "--directory",
    }
)
_OPTIONAL_SDK_COMMANDS = frozenset(
    {
        "dart", "flutter", "adb", "android", "java", "javac", "gradle", "mvn",
        "dotnet", "go", "docker", "kubectl", "gcloud", "firebase", "supabase",
        "gh", "obsidian",
    }
)
_ANTIGRAVITY_L2_SAFE_SUBDIRS = frozenset(
    {"cache", "caches", "logs", "log", "tmp", "temp", "crashpad", "code cache", "gpucache", "cacheddata"}
)

# High-confidence secret patterns with bounded quantifiers (zero nested quantifiers, ReDoS-safe)
SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("github_pat_classic", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,128}\b")),
    ("github_pat_fine", "critical", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,128}\b")),
    ("gitlab_pat", "critical", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,128}\b")),
    ("aws_access_key", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic_api_key", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b")),
    ("openai_api_key", "high", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}\b")),
    ("slack_token", "critical", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,128}\b")),
    ("stripe_key", "critical", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,128}\b")),
    ("hf_token", "high", re.compile(r"\bhf_[A-Za-z0-9]{20,128}\b")),
    ("npm_token", "high", re.compile(r"\bnpm_[A-Za-z0-9]{30,128}\b")),
    ("pypi_token", "high", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,256}\b")),
    ("jwt_token", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,512}\b")),
    (
        "uri_credentials",
        "high",
        re.compile(
            r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s:@/\"'<>(){}\[\],;`]{1,64}:[^\s@/\"'<>(){}\[\],;`]{1,128}@[^\s/\"'<>(){}\[\],;`]{1,128}"
        ),
    ),
    (
        "pem_private_key",
        "critical",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,16384}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    ("pem_private_key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
)

_LINE_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    entry for entry in SECRET_PATTERNS if not (entry[0] == "pem_private_key" and "END" in entry[2].pattern)
)
_TOKEN_PREFILTER_RE = re.compile(
    r"gh[pousr]_|github_pat_|glpat-|(?:AKIA|ASIA)[0-9A-Z]|AIza|sk-ant-|sk-(?:proj-|svcacct-|admin-)?|xox[baprs]-|(?:sk|rk)_live_|hf_|npm_|pypi-|eyJ[A-Za-z0-9_-]{10,}\.eyJ|PRIVATE KEY-----"
)
_MAX_URI_LINE_LEN = 4096

_TEST_DIR_NAMES = frozenset({"tests", "test", "androidtest", "fixtures"})
_PLACEHOLDER_MARKERS = (
    "EXAMPLE",
    "DUMMY",
    "FAKE",
    "PLACEHOLDER",
    "YOUR_",
    "REDACTED",
    "12345",
    "0000",
    "XXXX",
    "REPLACE_ME",
)
_DOC_URI_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "[::1]",
        "host",
        "hostname",
        "db",
        "postgres",
        "mysql",
        "redis",
        "mongo",
        "mongodb",
        "example.com",
        "example.org",
        "example.net",
        "test.local",
    }
)
_DOC_URI_SUFFIXES = (".example.com", ".example.org", ".example.net", ".local", ".test", ".invalid", ".localhost")
_DOC_URI_PASSWORDS = frozenset(
    {"pass", "password", "passwd", "pwd", "secret", "token", "changeme", "admin", "root", "test", "bar", "demo"}
)
_TOKEN_PREFIXES = (
    "github_pat_",
    "glpat-",
    "sk-ant-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-admin-",
    "sk_live_",
    "rk_live_",
    "pypi-",
)

_CLEANABLE_CACHE_SPECS: dict[str, tuple[tuple[str, str], ...]] = {
    "gemini": (
        ("cache", "Cache CLI/outils"),
        ("tmp", "Fichiers temporaires"),
        ("antigravity/cache", "Cache Antigravity"),
        ("config/cache", "Cache config"),
        ("antigravity/logs", "Journaux anciens"),
    ),
    "cargo": (
        ("registry/cache", "Archives crates (.crate)"),
        ("registry/src", "Sources extraites crates"),
        ("git/checkouts", "Checkouts git Cargo"),
        ("git/db", "Bases git Cargo"),
        ("tmp", "Temporaires Cargo"),
    ),
}


def _is_test_or_fixture_path(rel_path: str) -> bool:
    """True for test/fixture files and agy_sync/security.py itself (never penalized as critical)."""
    rel_norm = rel_path.replace("\\", "/").lstrip("./")
    if not rel_norm:
        return False
    low_norm = rel_norm.lower()
    if low_norm == "agy_sync/security.py" or low_norm.endswith("/agy_sync/security.py"):
        return True
    parts_low = [p for p in low_norm.split("/") if p]
    if not parts_low:
        return False
    if any(p in _TEST_DIR_NAMES for p in parts_low[:-1]):
        return True
    fname = parts_low[-1]
    return (fname.startswith("test_") and fname.endswith(".py")) or "_test." in fname or ".spec." in fname


def _is_placeholder_match(token: str, rule_name: str = "") -> bool:
    """In-memory check to drop dummy, low-entropy, or doc/localhost URI matches without storing them."""
    upper = token.upper()
    if any(marker in upper for marker in _PLACEHOLDER_MARKERS):
        return True
    if rule_name == "pem_private_key":
        return False
    if rule_name == "uri_credentials" or "://" in token:
        host = ""
        userinfo = ""
        try:
            parts = urlsplit(token)
            host = (parts.hostname or "").lower()
            if parts.username is not None or parts.password is not None:
                userinfo = f"{parts.username or ''}:{parts.password or ''}"
        except ValueError:
            after_scheme = token.split("://", 1)[1] if "://" in token else token
            if "@" in after_scheme:
                userinfo, rest = after_scheme.rsplit("@", 1)
                host = rest.split("/", 1)[0].split(":", 1)[0].lower()
        if host in _DOC_URI_HOSTS or any(host.endswith(suf) for suf in _DOC_URI_SUFFIXES):
            return True
        if any(ch in userinfo for ch in "<>{}$%"):
            return True
        pwd = userinfo.split(":", 1)[1] if ":" in userinfo else ""
        if pwd.lower() in _DOC_URI_PASSWORDS or len(pwd) <= 3 or len(set(pwd)) <= 2:
            return True
        return False

    payload = token
    for pref in _TOKEN_PREFIXES:
        if payload.startswith(pref):
            payload = payload[len(pref):]
            break
    else:
        if "_" in payload:
            payload = payload.split("_", 1)[1]
        elif "-" in payload:
            payload = payload.split("-", 1)[1]
    if rule_name in ("openai_api_key", "slack_token") and payload.islower() and not any(ch.isdigit() for ch in payload):
        return True
    if len(payload) >= 8 and len(set(payload)) <= 3:
        return True
    if len(payload) >= 12:
        n = len(payload)
        entropy = -sum((cnt / n) * math.log2(cnt / n) for cnt in Counter(payload).values())
        if entropy < 2.5:
            return True
    return False


def check_sensitive_file_perms(rel_path: str, name: str, st: os.stat_result) -> dict[str, Any] | None:
    """Return a weak_permissions finding if a sensitive file is readable beyond 0o600."""
    is_sens, _ = _is_sensitive_filename(name)
    if not is_sens:
        return None
    if IS_WINDOWS:
        return None
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) == 0 and mode <= 0o600:
        return None
    return {
        "kind": "weak_permissions",
        "severity": "test_fixture" if _is_test_or_fixture_path(rel_path) else "high",
        "rule": "weak_file_perms",
        "file": rel_path,
        "line": 0,
        "location": rel_path,
        "mode": oct(mode),
        "expected": "0o600",
        "match_preview": REDACTED_MASK,
    }


def scan_text_for_secrets(
    rel_path: str,
    text: str,
    max_findings: int = MAX_FINDINGS_PER_PROJECT,
) -> list[dict[str, Any]]:
    """Single-pass, prefiltered, ReDoS-safe in-memory DLP scan of decoded file text."""
    if not text or max_findings <= 0:
        return []
    has_uri = "://" in text and "@" in text
    has_tok = bool(_TOKEN_PREFILTER_RE.search(text))
    if not (has_uri or has_tok):
        return []
    is_fixture = _is_test_or_fixture_path(rel_path)
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "dlp:ignore" in line or "NOQA_DLP" in line:
            continue
        line_uri = has_uri and len(line) <= _MAX_URI_LINE_LEN and "://" in line and "@" in line
        line_tok = has_tok and bool(_TOKEN_PREFILTER_RE.search(line))
        if not (line_uri or line_tok):
            continue
        for rule_name, base_sev, rx in _LINE_SECRET_PATTERNS:
            if rule_name == "uri_credentials":
                if not line_uri:
                    continue
            elif not line_tok:
                continue
            m = rx.search(line)
            if not m:
                continue
            if _is_placeholder_match(m.group(0), rule_name=rule_name):
                continue
            findings.append(
                {
                    "kind": "hardcoded_secret",
                    "severity": "test_fixture" if is_fixture else base_sev,
                    "rule": rule_name,
                    "file": rel_path,
                    "line": lineno,
                    "location": f"{rel_path}:{lineno}",
                    "match_preview": REDACTED_MASK,
                }
            )
            if len(findings) >= max_findings:
                return findings
    return findings


def _is_backup_or_lock_name(name: str) -> bool:
    low = name.lower()
    return ".bak" in low or ".pre." in low or low.endswith((".lock", ".orig"))


def _is_sensitive_filename(name: str) -> tuple[bool, str | None]:
    """Identify .env files and private key material (excluding public/example files)."""
    low = name.lower()
    if low.endswith(".pub"):
        return False, None
    if low == ".env" or low.startswith(".env."):
        if any(low.endswith(suf) for suf in SAFE_ENV_SUFFIXES):
            return False, None
        return True, "git_tracked_env"
    if low in SENSITIVE_EXACT_NAMES:
        return True, "git_tracked_private_key"
    if low.startswith("service-account") and low.endswith(".json"):
        return True, "git_tracked_private_key"
    ext = Path(low).suffix
    if ext in SENSITIVE_KEY_EXTS:
        return True, "git_tracked_private_key"
    return False, None


def redact_secrets(text: str) -> str:
    """Replace all high-confidence secret pattern matches with REDACTED_MASK."""
    out = text
    for _, _, rx in SECRET_PATTERNS:
        out = rx.sub(REDACTED_MASK, out)
    return out


def _redact_url(raw_url: str) -> str:
    """Strip userinfo and mask query parameter values in URLs."""
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return redact_secrets(raw_url)
    if not parts.scheme or not parts.netloc:
        return redact_secrets(raw_url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = f"{REDACTED_MASK}@{netloc.rsplit('@', 1)[1]}"
    query = ""
    if parts.query:
        pairs = []
        for seg in parts.query.split("&"):
            if "=" in seg:
                k, _ = seg.split("=", 1)
                pairs.append(f"{k}={REDACTED_MASK}")
            elif seg:
                pairs.append(REDACTED_MASK)
        query = "&".join(pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _safe_dir_size_mb(target: Path, timeout_s: float = 6.0) -> float:
    """Measure directory size in MiB resolving symlinks; delegates to platform_compat."""
    return fast_dir_size_mb(target, timeout_s=timeout_s)


def _canonical_finding_path(proj_path: Path | str, raw_file: str) -> str:
    """Resolve a finding's file path to its canonical form for deduplication."""
    if not raw_file:
        return ""
    candidate = Path(proj_path) / raw_file if str(proj_path) else Path(raw_file)
    try:
        resolved = str(candidate.resolve(strict=False))
    except (OSError, ValueError, RuntimeError):
        resolved = os.path.abspath(str(candidate))
    return resolved.lower() if IS_WINDOWS else resolved


def _canonical_finding_key(proj_path: Path | str, finding: dict[str, Any]) -> tuple[str, str, int, str]:
    canon = _canonical_finding_path(proj_path, str(finding.get("file") or ""))
    return (
        canon,
        str(finding.get("kind") or ""),
        int(finding.get("line", 0) or 0),
        str(finding.get("rule") or ""),
    )


def _dedupe_findings_list(proj_path: Path | str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, int, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        key = _canonical_finding_key(proj_path, item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def deduplicate_workspace_dlp_findings(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate and deduplicate DLP findings across projects by resolved canonical file path.

    Deepest project paths are processed first so nested subprojects claim shared files
    (e.g. `Vinted/vinted-listing-studio/.env`) ahead of parent wrappers (`vinted-listing-studio/.env`).
    """
    ordered = sorted(
        (r for r in results if isinstance(r, dict)),
        key=lambda r: len(_canonical_finding_path(r.get("path") or "", ".")),
        reverse=True,
    )
    seen: set[tuple[str, str, int, str]] = set()
    weak_out: list[dict[str, Any]] = []
    hc_out: list[dict[str, Any]] = []
    gt_out: list[dict[str, Any]] = []
    fix_out: list[dict[str, Any]] = []
    duplicates_removed = 0

    def _collect(bucket: list[dict[str, Any]], proj_name: str, proj_path: str, raw_items: Any) -> None:
        nonlocal duplicates_removed
        if not isinstance(raw_items, list):
            return
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            key = _canonical_finding_key(proj_path, item)
            if key in seen:
                duplicates_removed += 1
                continue
            seen.add(key)
            copy = dict(item)
            copy.setdefault("project", proj_name)
            copy["canonical_path"] = key[0]
            bucket.append(copy)

    for proj in ordered:
        sec = proj.get("security") or {}
        if not isinstance(sec, dict):
            continue
        pname = str(proj.get("name") or "")
        ppath = str(proj.get("path") or "")
        _collect(gt_out, pname, ppath, sec.get("git_tracked_secrets"))
        _collect(hc_out, pname, ppath, sec.get("hardcoded_secrets"))
        _collect(weak_out, pname, ppath, sec.get("weak_permissions"))
        _collect(fix_out, pname, ppath, sec.get("test_fixture_findings"))

    actionable = [*gt_out, *hc_out, *weak_out]
    return {
        "findings": [*actionable, *fix_out],
        "weak_permissions": weak_out,
        "hardcoded_secrets": hc_out,
        "git_tracked_secrets": gt_out,
        "test_fixture_findings": fix_out,
        "dlp_findings_total": len(actionable),
        "dlp_critical_total": sum(1 for f in actionable if f.get("severity") == "critical"),
        "dlp_high_total": sum(1 for f in actionable if f.get("severity") == "high"),
        "duplicates_removed": duplicates_removed,
    }


def scan_project_security(
    proj: Path,
    *,
    precollected_hardcoded: list[dict[str, Any]] | None = None,
    precollected_weak_perms: list[dict[str, Any]] | None = None,
    precollected_files_scanned: int | None = None,
) -> dict[str, Any]:
    """0-token DLP & hygiene scan of a project repository (strictly redacted)."""
    git_tracked: list[dict[str, Any]] = []
    hardcoded: list[dict[str, Any]] = list(precollected_hardcoded or [])
    weak_perms: list[dict[str, Any]] = list(precollected_weak_perms or [])
    files_scanned = int(precollected_files_scanned or 0) if precollected_hardcoded is not None else 0

    # 1. Git-tracked sensitive files
    if (proj / ".git").exists() and shutil.which("git"):
        rc, out, _ = run_cmd(["git", "ls-files", "-z"], cwd=proj, timeout_s=6.0)
        if rc == 0 and out:
            for rel in out.split("\0"):
                if not rel:
                    continue
                is_sens, rule = _is_sensitive_filename(Path(rel).name)
                if is_sens and rule:
                    git_tracked.append(
                        {
                            "kind": "git_tracked_secret_file",
                            "severity": "test_fixture" if _is_test_or_fixture_path(rel) else "critical",
                            "rule": rule,
                            "file": rel,
                            "line": 0,
                            "location": rel,
                            "match_preview": REDACTED_MASK,
                        }
                    )

    # 2. Filesystem walk fallback when content findings were not precollected in scan_source_tree()
    if precollected_hardcoded is None:
        actionable_hc = 0
        fixture_hc = 0

        def _walk(cur_dir: Path, rel_prefix: str) -> None:
            nonlocal files_scanned, actionable_hc, fixture_hc
            try:
                with os.scandir(cur_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                return

            for entry in entries:
                name = entry.name
                if _is_backup_or_lock_name(name):
                    continue
                rel = f"{rel_prefix}/{name}" if rel_prefix else name
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if name in EXCLUDED_DIRS:
                            continue
                        _walk(Path(entry.path), rel)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

                wp = check_sensitive_file_perms(rel, name, st)
                if wp is not None:
                    weak_perms.append(wp)

                ext = Path(name).suffix.lower()
                if ext in BINARY_EXTS or st.st_size == 0 or st.st_size > MAX_SCAN_FILE_BYTES:
                    continue

                fpath = Path(entry.path)
                try:
                    raw = fpath.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:4096]:
                    continue

                files_scanned += 1
                text = raw.decode("utf-8", errors="replace")
                for hit in scan_text_for_secrets(rel, text, max_findings=MAX_FINDINGS_PER_PROJECT):
                    if hit.get("severity") == "test_fixture":
                        if fixture_hc < MAX_FINDINGS_PER_PROJECT:
                            hardcoded.append(hit)
                            fixture_hc += 1
                    else:
                        if actionable_hc < MAX_FINDINGS_PER_PROJECT:
                            hardcoded.append(hit)
                        actionable_hc += 1
                if actionable_hc >= MAX_FINDINGS_PER_PROJECT:
                    return

        _walk(proj, "")

    git_tracked = _dedupe_findings_list(proj, git_tracked)
    hardcoded = _dedupe_findings_list(proj, hardcoded)
    weak_perms = _dedupe_findings_list(proj, weak_perms)
    all_findings = [*git_tracked, *hardcoded, *weak_perms]
    actionable = [f for f in all_findings if f.get("severity") != "test_fixture"]
    test_fixtures = [f for f in all_findings if f.get("severity") == "test_fixture"]
    total_findings = len(actionable)
    critical_count = sum(1 for f in actionable if f.get("severity") == "critical")
    high_count = sum(1 for f in actionable if f.get("severity") == "high")

    return {
        "scanned": True,
        "files_scanned": files_scanned,
        "findings_count": total_findings,
        "critical_count": critical_count,
        "high_count": high_count,
        "test_fixture_count": len(test_fixtures),
        "git_tracked_secrets": [f for f in git_tracked if f.get("severity") != "test_fixture"][:MAX_FINDINGS_PER_PROJECT],
        "hardcoded_secrets": [f for f in hardcoded if f.get("severity") != "test_fixture"][:MAX_FINDINGS_PER_PROJECT],
        "weak_permissions": [f for f in weak_perms if f.get("severity") != "test_fixture"][:MAX_FINDINGS_PER_PROJECT],
        "test_fixture_findings": test_fixtures[:MAX_FINDINGS_PER_PROJECT],
        "findings": [*actionable, *test_fixtures][:MAX_FINDINGS_PER_PROJECT],
        "truncated": total_findings > MAX_FINDINGS_PER_PROJECT,
    }


scan_project_dlp = scan_project_security


def _collect_mcp_candidates(config_roots: list[Path] | None = None) -> list[Path]:
    """Discover primary mcp_config.json and any mcp*.json files cleanly."""
    candidates: list[Path] = []
    primary = HOME / ".gemini" / "config" / "mcp_config.json"
    if config_roots is None:
        candidates.append(primary)
        roots = [
            HOME / ".gemini" / "config",
            HOME / ".gemini" / "antigravity",
        ]
        if IS_WINDOWS:
            appdata = os.environ.get("APPDATA")
            localappdata = os.environ.get("LOCALAPPDATA")
            if appdata:
                roots.extend(
                    [
                        Path(appdata) / "Antigravity",
                        Path(appdata) / "Antigravity" / "User",
                        Path(appdata) / "Antigravity" / "config",
                    ]
                )
            if localappdata:
                roots.append(Path(localappdata) / "Antigravity")
        plugins_dir = HOME / ".gemini" / "config" / "plugins"
        if plugins_dir.is_dir():
            try:
                for child in sorted(plugins_dir.iterdir(), key=lambda x: x.name.lower()):
                    if child.is_dir():
                        roots.append(child)
            except OSError:
                pass
    else:
        roots = list(config_roots)

    for root in roots:
        if not root.is_dir():
            continue
        try:
            for pattern in ("mcp*.json", ".mcp.json"):
                for item in sorted(root.glob(pattern), key=lambda x: x.name.lower()):
                    candidates.append(item)
        except OSError:
            continue

    deduped: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        try:
            key = str(p.resolve()) if p.exists() else str(p)
        except OSError:
            key = str(p)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(p)
    return deduped


def _expand_home_vars(raw: str) -> str:
    out = raw.replace("${HOME}", str(HOME)).replace("$HOME", str(HOME))
    if IS_WINDOWS:
        out = out.replace("%USERPROFILE%", str(HOME))
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            val = os.environ.get(env_key)
            if val:
                out = out.replace(f"%{env_key}%", val)
    return os.path.expanduser(out)


def _normalize_cmd_name(raw: str) -> str:
    name = Path(raw).name.lower()
    if IS_WINDOWS:
        for ext in _WIN_EXEC_EXTS:
            if name.endswith(ext):
                return name[: -len(ext)]
    return name


def _check_command_exists(cmd: str) -> tuple[bool, str | None]:
    if not cmd or not isinstance(cmd, str):
        return False, None
    expanded = _expand_home_vars(cmd)
    has_path = "/" in expanded or cmd.startswith("~") or (
        IS_WINDOWS and ("\\" in expanded or (len(expanded) >= 2 and expanded[1] == ":"))
    )
    if has_path:
        p = Path(expanded).resolve(strict=False)
        if p.is_file() and (os.access(p, os.X_OK) or (IS_WINDOWS and p.suffix.lower() in _WIN_EXEC_EXTS)):
            return True, str(p)
        if IS_WINDOWS and not p.suffix:
            for ext in _WIN_EXEC_EXTS:
                cand = p.with_suffix(ext)
                if cand.is_file():
                    return True, str(cand)
        return False, str(p)
    found = shutil.which(expanded)
    if found:
        return True, str(Path(found).resolve(strict=False))
    if IS_WINDOWS and not Path(expanded).suffix:
        for ext in _WIN_EXEC_EXTS:
            found = shutil.which(expanded + ext)
            if found:
                return True, str(Path(found).resolve(strict=False))
    return False, None


def _is_script_interpreter(cmd: str, resolved: str | None) -> bool:
    for candidate in (cmd, resolved or ""):
        if not candidate:
            continue
        name = _normalize_cmd_name(candidate)
        if name in _SCRIPT_INTERPRETER_COMMANDS or name.startswith(("python3.", "python2.", "node")):
            return True
    return False


def _looks_like_script_arg(arg: str) -> bool:
    if not arg or arg.startswith("-"):
        return False
    expanded = _expand_home_vars(arg)
    if expanded.startswith(("/", "./", "../")) or arg.startswith("~"):
        return True
    if IS_WINDOWS and (
        expanded.startswith((".\\", "..\\")) or (len(expanded) >= 2 and expanded[1] == ":")
    ):
        return True
    return expanded.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash"))


def _extract_script_arg(args_list: list[str], is_runner: bool = False) -> str | None:
    idx = 0
    n = len(args_list)
    while idx < n:
        arg = args_list[idx].strip()
        if not arg or arg == "--":
            idx += 1
            continue
        if arg in _INLINE_EVAL_FLAGS:
            return None
        if arg.startswith("-"):
            idx += 2 if (arg in _VALUE_FLAGS and "=" not in arg) else 1
            continue
        if is_runner:
            if arg.lower().endswith((".js", ".mjs", ".cjs", ".py", ".sh")):
                return arg
            idx += 1
            continue
        return arg if _looks_like_script_arg(arg) else None
    return None


def _resolve_script_path(arg: str, cfg_path: Path) -> tuple[str, bool]:
    expanded = _expand_home_vars(arg)
    plugin_root = str(cfg_path.parent)
    for var_tok in ("${PLUGIN_ROOT}", "${CLAUDE_PLUGIN_ROOT}", "${EXTENSION_ROOT}"):
        if var_tok in expanded:
            expanded = expanded.replace(var_tok, plugin_root)
    sp = Path(expanded)
    if not sp.is_absolute():
        cand = cfg_path.parent / sp
        if not cand.exists() and cfg_path.is_symlink():
            cand = cfg_path.resolve(strict=False).parent / sp
        sp = cand
    resolved = sp.resolve(strict=False)
    if not resolved.is_file() and cfg_path.is_symlink():
        alt = Path(
            expanded.replace(plugin_root, str(cfg_path.resolve(strict=False).parent))
        ).resolve(strict=False)
        if alt.is_file():
            return str(alt), True
    return str(resolved), resolved.is_file()


def audit_mcp_configs(config_roots: list[Path] | None = None) -> dict[str, Any]:
    """Audit mcp_config.json & mcp*.json files, declared commands, and agy-fast MCP health."""
    candidates = _collect_mcp_candidates(config_roots)
    configs: list[dict[str, Any]] = []
    servers: list[dict[str, Any]] = []
    missing_commands: list[dict[str, Any]] = []
    invalid_configs: list[str] = []
    empty_configs: list[str] = []
    warnings: list[str] = []

    agy_fast_declared = False
    agy_fast_config: str | None = None
    agy_fast_script: str | None = None
    default_agy_fast_script = (
        HOME / ".gemini" / "config" / "plugins" / "agy-fast" / "dist" / "mcp-server.mjs"
    )

    for cfg_path in candidates:
        entry: dict[str, Any] = {
            "path": str(cfg_path),
            "exists": cfg_path.is_file(),
            "status": "ok",
            "size_bytes": 0,
            "server_count": 0,
            "error": None,
            "repair_hint": None,
        }
        if not cfg_path.is_file():
            entry["status"] = "missing"
            entry["error"] = "file not found"
            configs.append(entry)
            continue

        try:
            st = cfg_path.stat()
            entry["size_bytes"] = st.st_size
            mode = stat.S_IMODE(st.st_mode)
        except OSError as exc:
            entry["status"] = "invalid_json"
            entry["error"] = f"stat error: {type(exc).__name__}"
            entry["repair_hint"] = f"Verifier les permissions de {cfg_path.name} (chmod 0600)"
            invalid_configs.append(str(cfg_path))
            warnings.append(f"MCP config illisible: {cfg_path.name} ({entry['repair_hint']})")
            configs.append(entry)
            continue

        if st.st_size == 0:
            entry["status"] = "empty_0byte"
            entry["error"] = "0-byte JSON file"
            entry["repair_hint"] = 'Backup & reset to {"mcpServers": {}} (via agy-sync --menu -> [8])'
            empty_configs.append(str(cfg_path))
            warnings.append(f"MCP config vide (0 octet): {cfg_path} — {entry['repair_hint']}")
            configs.append(entry)
            continue

        try:
            raw = cfg_path.read_text(encoding="utf-8")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                stripped = RE_JSONC_BLOCK.sub("", raw)
                stripped = RE_JSONC_LINE.sub("", stripped)
                stripped = RE_JSONC_TRAILING_COMMA.sub(r"\1", stripped)
                parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            entry["status"] = "invalid_json"
            entry["error"] = f"L{exc.lineno}:C{exc.colno} {exc.msg}"
            entry["repair_hint"] = "Corriger la syntaxe JSON ou backup & reset via agy-sync --menu -> [8]"
            invalid_configs.append(str(cfg_path))
            warnings.append(f"MCP JSON invalide ({cfg_path.name}): L{exc.lineno}:C{exc.colno} — {entry['repair_hint']}")
            configs.append(entry)
            continue
        except OSError as exc:
            entry["status"] = "invalid_json"
            entry["error"] = f"read error: {type(exc).__name__}"
            entry["repair_hint"] = f"Verifier les permissions de {cfg_path.name}"
            invalid_configs.append(str(cfg_path))
            warnings.append(f"MCP config illisible: {cfg_path.name}")
            configs.append(entry)
            continue

        if not isinstance(parsed, dict):
            entry["status"] = "invalid_json"
            entry["error"] = "root JSON must be an object"
            entry["repair_hint"] = 'Remplacer la racine par {"mcpServers": {}} (via agy-sync --menu -> [8])'
            invalid_configs.append(str(cfg_path))
            warnings.append(f"MCP JSON invalide ({cfg_path.name}): racine non-objet — {entry['repair_hint']}")
            configs.append(entry)
            continue

        mcp_map = parsed.get("mcpServers")
        if not isinstance(mcp_map, dict):
            configs.append(entry)
            continue

        entry["server_count"] = len(mcp_map)
        for srv_name, spec in sorted(mcp_map.items(), key=lambda kv: str(kv[0]).lower()):
            if not isinstance(spec, dict):
                continue
            has_env = bool(spec.get("env"))
            if not IS_WINDOWS and has_env and (mode & 0o077) != 0:
                warnings.append(f"MCP config lisible groupe/autres avec env ({cfg_path.name}:{srv_name})")

            is_disabled = bool(spec.get("disabled")) or (spec.get("enabled") is False)
            raw_url = str(
                spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or spec.get("sseUrl") or ""
            ).strip()
            safe_url = _redact_url(raw_url) if raw_url else ""
            cmd = str(spec.get("command") or "").strip()
            args_raw = spec.get("args")
            args_list = [str(a) for a in args_raw] if isinstance(args_raw, list) else []

            if raw_url and not cmd:
                t_hint = str(spec.get("type") or spec.get("transport") or "").lower()
                transport = "sse" if ("sse" in t_hint or "/sse" in raw_url.lower()) else "http"
            else:
                transport = "stdio"

            if is_disabled:
                servers.append(
                    {
                        "config": str(cfg_path),
                        "name": str(srv_name),
                        "transport": transport,
                        "url": safe_url or None,
                        "command": cmd,
                        "disabled": True,
                        "status": "DISABLED",
                        "severity": "info",
                        "has_env": has_env,
                        "ok": True,
                    }
                )
                continue

            if transport in {"http", "sse"}:
                parsed_url = urlsplit(raw_url)
                url_ok = parsed_url.scheme.lower() in {"http", "https"} and bool(parsed_url.netloc)
                servers.append(
                    {
                        "config": str(cfg_path),
                        "name": str(srv_name),
                        "transport": transport,
                        "url": safe_url,
                        "url_ok": url_ok,
                        "command": cmd,
                        "disabled": False,
                        "status": "OK" if url_ok else "WARN",
                        "severity": "info" if url_ok else "warn",
                        "has_env": has_env,
                        "ok": url_ok,
                    }
                )
                if not url_ok:
                    warnings.append(f"MCP {srv_name}: invalid_url ({safe_url})")
                continue

            cmd_ok, cmd_resolved = _check_command_exists(cmd)
            script_ok: bool | None = None
            script_path: str | None = None
            base_cmd = _normalize_cmd_name(cmd) if cmd else ""
            if cmd_ok:
                script_arg: str | None = None
                if _is_script_interpreter(cmd, cmd_resolved):
                    script_arg = _extract_script_arg(args_list, is_runner=False)
                elif base_cmd in _RUNNER_COMMANDS:
                    script_arg = _extract_script_arg(args_list, is_runner=True)
                if script_arg:
                    script_path, script_ok = _resolve_script_path(script_arg, cfg_path)

            name_low = str(srv_name).lower()
            cfg_low = str(cfg_path).lower()
            is_agy_fast = (
                "agy-fast" in name_low
                or "agy_fast" in name_low
                or "agy-fast" in cfg_low
                or "agy_fast" in cfg_low
                or any("agy-fast" in a.lower() or "agy_fast" in a.lower() for a in args_list)
            )
            optional_sdk = (base_cmd in _OPTIONAL_SDK_COMMANDS) or (
                "plugins" in cfg_path.parts and not is_agy_fast
            )
            srv_ok = cmd_ok and (script_ok is not False)
            if srv_ok:
                srv_status, srv_sev = "OK", "info"
            else:
                srv_sev = "warn" if optional_sdk else "error"
                srv_status = "WARN" if optional_sdk else "ERROR"

            srv_info = {
                "config": str(cfg_path),
                "name": str(srv_name),
                "transport": transport,
                "command": cmd,
                "command_ok": cmd_ok,
                "command_resolved": cmd_resolved,
                "script_path": script_path,
                "script_ok": script_ok,
                "disabled": False,
                "optional_sdk": optional_sdk,
                "status": srv_status,
                "severity": srv_sev,
                "has_env": has_env,
                "ok": srv_ok,
            }
            servers.append(srv_info)
            if not srv_ok:
                reason = "missing_command" if not cmd_ok else "missing_script"
                missing_commands.append(
                    {
                        "config": str(cfg_path),
                        "server": str(srv_name),
                        "command": cmd,
                        "script_path": script_path,
                        "reason": reason,
                        "severity": srv_sev,
                        "optional_sdk": optional_sdk,
                        "transport": transport,
                        "status": srv_status,
                    }
                )
                target_disp = script_path if (reason == "missing_script" and script_path) else cmd
                opt_tag = " [SDK optionnel]" if optional_sdk else ""
                warnings.append(f"MCP {srv_name}: {reason} ({target_disp}){opt_tag}")

            if is_agy_fast:
                agy_fast_declared = True
                agy_fast_config = str(cfg_path)
                if script_path:
                    agy_fast_script = script_path

        configs.append(entry)

    node_bin = shutil.which("node")
    resolved_script = agy_fast_script or str(default_agy_fast_script)
    script_exists = Path(resolved_script).is_file()
    agy_fast_healthy = bool(node_bin and script_exists)

    if invalid_configs or empty_configs:
        status = "ERROR"
    elif missing_commands or warnings or not agy_fast_healthy:
        status = "WARN"
    else:
        status = "OK"

    return {
        "status": status,
        "configs": configs,
        "servers": servers,
        "missing_commands": missing_commands,
        "invalid_configs": invalid_configs,
        "empty_configs": empty_configs,
        "agy_fast_health": {
            "declared": agy_fast_declared,
            "config_path": agy_fast_config,
            "node_ok": node_bin is not None,
            "script_path": resolved_script,
            "script_exists": script_exists,
            "healthy": agy_fast_healthy,
        },
        "warnings": warnings,
    }


def _top_immediate_subdirs(resolved_root: Path, top_n: int = 5) -> list[dict[str, Any]]:
    """Return top_n heaviest immediate subdirectories of resolved_root."""
    subdirs: list[dict[str, Any]] = []
    du_bin = shutil.which("du")
    parsed_from_depth = False

    if du_bin:
        rc, out, _ = run_cmd([du_bin, "-sk", "--max-depth=1", str(resolved_root)], timeout_s=8.0)
        if rc == 0 and out.strip():
            root_str = str(resolved_root)
            for line in out.splitlines():
                parts = line.split("\t", 1)
                if len(parts) != 2:
                    continue
                kb_str, p_str = parts[0].strip(), parts[1].strip()
                if p_str == root_str:
                    continue
                try:
                    mb = round(int(kb_str) / 1024.0, 1)
                except ValueError:
                    continue
                subdirs.append({"name": Path(p_str).name, "path": p_str, "size_mb": mb})
            parsed_from_depth = True

    if not parsed_from_depth:
        try:
            children = [c for c in resolved_root.iterdir() if c.is_dir() and not c.is_symlink()]
        except OSError:
            children = []
        for child in children[:40]:
            mb = _safe_dir_size_mb(child, timeout_s=4.0)
            subdirs.append({"name": child.name, "path": str(child), "size_mb": mb})

    subdirs.sort(key=lambda d: (-d["size_mb"], d["name"].lower()))
    return subdirs[:top_n]


def audit_storage_breakdown(
    targets: list[tuple[str, Path]] | None = None,
    top_n: int = 5,
) -> dict[str, Any]:
    """Audit ~/.gemini & ~/.cargo disk usage: top subdirs + safe cleanable caches."""
    scan_targets = targets if targets is not None else [("gemini", HOME / ".gemini"), ("cargo", HOME / ".cargo")]
    report: dict[str, Any] = {}

    for key, raw_path in scan_targets:
        try:
            resolved = raw_path.resolve()
        except OSError:
            resolved = raw_path
        if not resolved.is_dir():
            report[key] = {
                "path": str(raw_path),
                "resolved": str(resolved),
                "exists": False,
                "total_mb": 0.0,
                "top_subdirs": [],
                "cleanable_caches": [],
                "cleanable_total_mb": 0.0,
            }
            continue

        total_mb = _safe_dir_size_mb(resolved, timeout_s=8.0)
        top_subdirs = _top_immediate_subdirs(resolved, top_n=top_n)
        cleanable: list[dict[str, Any]] = []
        for rel_sub, label in _CLEANABLE_CACHE_SPECS.get(key, ()):
            c_path = resolved / rel_sub
            if c_path.is_dir():
                c_mb = _safe_dir_size_mb(c_path, timeout_s=4.0)
                cleanable.append(
                    {
                        "name": rel_sub,
                        "label": label,
                        "path": str(c_path),
                        "size_mb": c_mb,
                    }
                )
        cleanable.sort(key=lambda d: (-d["size_mb"], d["name"]))
        cleanable_total = round(sum(float(c["size_mb"]) for c in cleanable), 1)
        report[key] = {
            "path": str(raw_path),
            "resolved": str(resolved),
            "exists": True,
            "total_mb": total_mb,
            "top_subdirs": top_subdirs,
            "cleanable_caches": cleanable,
            "cleanable_total_mb": cleanable_total,
        }
        if key == "gemini":
            ag_dir = resolved / "antigravity"
            if ag_dir.is_dir():
                try:
                    ag_resolved = ag_dir.resolve()
                except OSError:
                    ag_resolved = ag_dir
                ag_total_mb = _safe_dir_size_mb(ag_resolved, timeout_s=6.0)
                ag_l2_raw = _top_immediate_subdirs(ag_resolved, top_n=8)
                tagged_l2 = [
                    {
                        **sub,
                        "tag": "safe" if str(sub.get("name", "")).lower() in _ANTIGRAVITY_L2_SAFE_SUBDIRS else "protected",
                    }
                    for sub in ag_l2_raw
                ]
                report[key]["antigravity_l2"] = {
                    "path": str(raw_path / "antigravity"),
                    "resolved": str(ag_resolved),
                    "total_mb": ag_total_mb,
                    "top_subdirs": tagged_l2,
                }
            else:
                report[key]["antigravity_l2"] = None

    return report


def atomic_backup_file(path: Path, dry_run: bool = False) -> Path | None:
    """Create an atomic 0600 backup `<path>.bak.<YYYYMMDDTHHMMSSZ>` before repair actions."""
    if not path.is_file():
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = path.with_name(f"{path.name}.bak.{ts}")
    if dry_run:
        return backup_path

    data = path.read_bytes()
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{backup_path.name}.", dir=str(backup_path.parent))
    try:
        safe_fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, backup_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return backup_path


def build_repair_plan(results: list[dict[str, Any]], toolchain: dict[str, Any]) -> list[dict[str, Any]]:
    """Build a read-only dry-run repair plan (never modifies disk, never uses sudo)."""
    plan: list[dict[str, Any]] = []
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    def _bak_preview(raw_p: str) -> str:
        p = Path(raw_p)
        return str(p.with_name(f"{p.name}.bak.{ts}"))

    mcp = toolchain.get("mcp_audit") or {}
    for bad_cfg in list(mcp.get("empty_configs") or []) + list(mcp.get("invalid_configs") or []):
        plan.append(
            {
                "category": "mcp_config",
                "severity": "critical",
                "target": bad_cfg,
                "action": "backup and reset malformed/empty MCP JSON to {\"mcpServers\": {}}",
                "backup_path": _bak_preview(bad_cfg),
                "command_preview": f"cp {bad_cfg} {_bak_preview(bad_cfg)} && write {{\"mcpServers\": {{}}}}",
                "requires_sudo": False,
            }
        )

    for d in toolchain.get("important_dirs") or []:
        for bl in d.get("broken_links") or []:
            bp = str(bl.get("path") or "")
            if bp:
                plan.append(
                    {
                        "category": "broken_symlink",
                        "severity": "medium",
                        "target": bp,
                        "action": f"remove broken symlink (-> {bl.get('target', '?')})",
                        "backup_path": None,
                        "command_preview": f"rm -- {bp}",
                        "requires_sudo": False,
                    }
                )

    sa = toolchain.get("skills_audit") or {}
    for bl_path in sa.get("broken_symlinks") or []:
        plan.append(
            {
                "category": "broken_skill_symlink",
                "severity": "medium",
                "target": str(bl_path),
                "action": "remove broken skill symlink",
                "backup_path": None,
                "command_preview": f"rm -- {bl_path}",
                "requires_sudo": False,
            }
        )
    for fm_issue in sa.get("invalid_frontmatter") or []:
        plan.append(
            {
                "category": "skill_frontmatter",
                "severity": "low",
                "target": str(fm_issue).split(":", 1)[0].strip(),
                "action": f"fix SKILL.md YAML frontmatter ({fm_issue})",
                "backup_path": None,
                "command_preview": "edit SKILL.md frontmatter (name + description)",
                "requires_sudo": False,
            }
        )

    seen_weak_targets: set[str] = set()
    seen_git_targets: set[str] = set()
    for proj in sorted(
        results,
        key=lambda r: len(_canonical_finding_path(r.get("path") or "", ".")),
        reverse=True,
    ):
        sec = proj.get("security") or {}
        proj_path = str(proj.get("path") or "")
        for wp in sec.get("weak_permissions") or []:
            rel = str(wp.get("file") or "")
            full_target = str(Path(proj_path) / rel) if proj_path and rel else rel
            canon_target = _canonical_finding_path(proj_path, rel)
            if canon_target in seen_weak_targets:
                continue
            seen_weak_targets.add(canon_target)
            plan.append(
                {
                    "category": "weak_permissions",
                    "severity": "high",
                    "target": full_target,
                    "action": f"tighten sensitive file permissions {wp.get('mode', '?')} -> 0o600",
                    "backup_path": _bak_preview(full_target),
                    "command_preview": f"chmod 0600 {full_target}",
                    "requires_sudo": False,
                }
            )
        for gt in sec.get("git_tracked_secrets") or []:
            rel = str(gt.get("file") or "")
            full_target = str(Path(proj_path) / rel) if proj_path and rel else rel
            canon_target = _canonical_finding_path(proj_path, rel)
            if canon_target in seen_git_targets:
                continue
            seen_git_targets.add(canon_target)
            gitignore = str(Path(proj_path) / ".gitignore") if proj_path else ".gitignore"
            plan.append(
                {
                    "category": "git_tracked_secret",
                    "severity": "critical",
                    "target": full_target,
                    "action": "untrack sensitive file from git and add to .gitignore (rotate secret!)",
                    "backup_path": _bak_preview(gitignore),
                    "command_preview": f"git -C {proj_path} rm --cached -- {rel}",
                    "requires_sudo": False,
                }
            )

    storage = toolchain.get("storage_breakdown") or {}
    for skey, sinfo in storage.items():
        if not isinstance(sinfo, dict):
            continue
        for cache_item in sinfo.get("cleanable_caches") or []:
            if float(cache_item.get("size_mb", 0.0)) >= 1.0:
                c_path = str(cache_item.get("path") or "")
                plan.append(
                    {
                        "category": f"cache_{skey}",
                        "severity": "low",
                        "target": c_path,
                        "action": f"optional cache cleanup ({cache_item.get('size_mb', 0.0)} MiB — {cache_item.get('label', '')})",
                        "backup_path": None,
                        "command_preview": f"rm -rf -- {c_path}",
                        "requires_sudo": False,
                    }
                )

    return plan


__all__ = [
    "MAX_FINDINGS_PER_PROJECT",
    "MAX_SCAN_FILE_BYTES",
    "REDACTED_MASK",
    "SECRET_PATTERNS",
    "atomic_backup_file",
    "audit_mcp_configs",
    "audit_storage_breakdown",
    "build_repair_plan",
    "check_sensitive_file_perms",
    "deduplicate_workspace_dlp_findings",
    "redact_secrets",
    "scan_project_dlp",
    "scan_project_security",
    "scan_text_for_secrets",
]
