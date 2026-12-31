"""agy_sync.scanner — Project discovery, .graphifyignore, incremental/deep SHA-256 scan & Graphify."""
from __future__ import annotations

import concurrent.futures
import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import threading
from pathlib import Path
from typing import Any

from .config import (
    BINARY_EXTS,
    CLEANABLE_CACHE_DIRS,
    CODE_EXTS,
    CUSTOM_END,
    CUSTOM_START,
    DEFAULT_WORKFLOW_MD,
    ENTRYPOINT_PATH,
    EXCLUDED_DIRS,
    LINE_COUNT_EXTS,
    PROJECT_MARKERS,
    RE_DESKTOP_EXEC,
    RE_DOC_PATH,
    RE_NON_ALNUM,
    RE_SIBLING_REF,
    SENSITIVE_BASENAMES,
    SQLITE_EXTS,
    atomic_write,
    run_cmd,
)
from .forensics import analyze_file_forensics, compute_ui_score
from .platform_compat import IS_WINDOWS
from .security import (
    MAX_FINDINGS_PER_PROJECT,
    MAX_SCAN_FILE_BYTES,
    check_sensitive_file_perms,
    scan_project_security,
    scan_text_for_secrets,
)

_EXTRA_DLP_TEXT_EXTS = frozenset({".env", ".properties", ".ini", ".cfg", ".conf", ".txt", ".md"})


def is_backup_artifact(name: str) -> bool:
    """True for backup/pre/lock artifacts that must never pollute scans or self-audits."""
    low = name.lower()
    return ".bak" in low or ".pre." in low or low.endswith((".lock", ".orig"))


def is_self_project(proj: Path) -> bool:
    """True when proj resolves to agy-workspace-sync's own canonical dev root."""
    try:
        return proj.resolve() == ENTRYPOINT_PATH.parent.resolve()
    except OSError:
        return False


def slug_tokens(name: str) -> set[str]:
    low = name.lower()
    base = RE_NON_ALNUM.sub(" ", low).strip()
    parts = [p for p in base.split() if len(p) >= 3]
    tokens = {
        low,
        RE_NON_ALNUM.sub("-", low).strip("-"),
        RE_NON_ALNUM.sub("_", low).strip("_"),
        RE_NON_ALNUM.sub("", low),
    }
    if len(parts) == 1 and len(parts[0]) >= 5:
        tokens.add(parts[0])
    if "vinted" in tokens and "studio" not in tokens and "processor" not in tokens:
        tokens.add("vintedhub")
    return {t for t in tokens if len(t) >= 4}


_INSTANT_MARKERS = (".git", ".agent", "AGENTS.md", "CLAUDE.md", "README.md")
_NEW_PROJECT_RECENT_S = 86400.0
_DOC_EXTS = frozenset({".md", ".txt", ".rst", ".adoc"})


def is_project_dir(path: Path) -> bool:
    if not path.is_dir() or path.name.startswith("."):
        return False
    for marker in _INSTANT_MARKERS:
        if (path / marker).exists():
            return True
    for marker in PROJECT_MARKERS:
        if (path / marker).exists():
            return True
    try:
        import time
        now = time.time()
        if (now - path.stat().st_mtime) <= _NEW_PROJECT_RECENT_S:
            return True
        with os.scandir(path) as it:
            for entry in it:
                if entry.name.startswith(".") or entry.name in EXCLUDED_DIRS:
                    continue
                if entry.is_file(follow_symlinks=False):
                    ext = Path(entry.name).suffix.lower()
                    if ext in CODE_EXTS or ext in _DOC_EXTS:
                        return True
    except OSError:
        return False
    return False


def detect_unindexed_projects(cfg: dict[str, Any], known_paths: set[str]) -> list[dict[str, Any]]:
    """Ultra-fast shallow scandir pass returning newly created projects not yet in last_report.json."""
    from datetime import datetime, timezone

    known_norm: set[str] = set()
    for kp in known_paths:
        try:
            known_norm.add(os.path.normcase(str(Path(kp).expanduser().resolve(strict=False))))
        except OSError:
            known_norm.add(os.path.normcase(str(kp)))

    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_root in cfg.get("project_roots", []):
        root = Path(raw_root).expanduser()
        if not root.is_dir():
            continue
        try:
            with os.scandir(root) as it:
                for entry in it:
                    if entry.name.startswith(".") or entry.name in EXCLUDED_DIRS:
                        continue
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    cand = Path(entry.path)
                    try:
                        real = os.path.normcase(str(cand.resolve(strict=True)))
                    except OSError:
                        continue
                    if real in known_norm or real in seen:
                        continue
                    if not is_project_dir(cand):
                        continue
                    seen.add(real)
                    try:
                        mtime_iso = datetime.fromtimestamp(entry.stat(follow_symlinks=False).st_mtime, tz=timezone.utc).isoformat()
                    except OSError:
                        mtime_iso = ""
                    found.append({"name": entry.name, "path": str(cand), "mtime_iso": mtime_iso})
        except OSError:
            continue
    return sorted(found, key=lambda x: x["name"].lower())


def discover_projects(cfg: dict[str, Any], filter_name: str | None = None) -> list[Path]:
    seen_real: set[str] = set()
    projects: list[Path] = []

    def add_candidate(p: Path) -> None:
        try:
            real = str(p.resolve(strict=True))
        except OSError:
            return
        if real in seen_real:
            return
        if filter_name and p.name.lower() != filter_name.lower():
            return
        seen_real.add(real)
        projects.append(p)

    for raw_root in cfg.get("project_roots", []):
        root = Path(raw_root).expanduser()
        if not root.is_dir():
            continue
        try:
            children = sorted(root.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for child in children:
            if child.name in EXCLUDED_DIRS or child.name.startswith("."):
                continue
            if is_project_dir(child):
                add_candidate(child)

    for raw_extra in cfg.get("extra_projects", []):
        extra = Path(raw_extra).expanduser()
        if is_project_dir(extra):
            add_candidate(extra)

    return projects


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    if "/" not in pattern:
        out.append("(?:.+/)?")
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def load_graphifyignore(proj: Path) -> list[tuple[bool, bool, re.Pattern[str]]]:
    ignore_file = proj / ".graphifyignore"
    if not ignore_file.is_file():
        return []
    rules: list[tuple[bool, bool, re.Pattern[str]]] = []
    try:
        raw_lines = ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for raw in raw_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        pat = line.rstrip("/")
        if pat.startswith("/"):
            pat = pat.lstrip("/")
            if "/" not in pat:
                pat = f"./{pat}"
        if not pat:
            continue
        if pat.startswith("./"):
            rx = re.compile("^" + _glob_to_regex(pat[2:]).pattern.removeprefix("^(?:.+/)?"))
        else:
            rx = _glob_to_regex(pat)
        rules.append((negated, dir_only, rx))
    return rules


def is_graphify_ignored(rel_posix: str, is_dir: bool, rules: list[tuple[bool, bool, re.Pattern[str]]]) -> bool:
    ignored = False
    for negated, dir_only, rx in rules:
        if dir_only and not is_dir:
            continue
        if rx.match(rel_posix):
            ignored = not negated
    return ignored


def scan_source_tree(
    proj: Path,
    cfg: dict[str, Any],
    prev_files_cache: dict[str, dict[str, Any]],
    forensic: bool = True,
    deep_hash: bool = False,
    security_audit: bool = False,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    files_meta: dict[str, dict[str, Any]] = {}
    monoliths_split: list[tuple[str, int]] = []
    monoliths_warn: list[tuple[str, int]] = []
    oversized_text: list[tuple[str, float]] = []
    top_dirs: dict[str, int] = {}
    lang_counts: dict[str, int] = {}
    sqlite_files: list[Path] = []
    cache_dirs: list[Path] = []
    stealth_modified: list[str] = []

    imports_by_file: dict[str, list[str]] = {}
    code_stats = {"classes": 0, "functions": 0, "todos": 0, "routes": 0, "ponytail_debt": 0}
    routes_sample: list[tuple[str, str]] = []
    ponytail_debt_sample: list[tuple[str, str]] = []
    smells_freq: dict[str, int] = {}
    ui_frameworks: set[str] = set()
    ui_totals = {
        "files": 0,
        "inline_styles": 0,
        "important_css": 0,
        "aria_attrs": 0,
        "role_attrs": 0,
        "media_queries": 0,
        "css_vars": 0,
        "hardcoded_colors": 0,
        "missing_alt": 0,
        "inline_handlers": 0,
        "theme_support": 0,
        "composables": 0,
        "xml_layouts": 0,
    }
    cache_hits = 0
    cache_misses = 0
    dlp_hardcoded: list[dict[str, Any]] = []
    dlp_weak_perms: list[dict[str, Any]] = []
    dlp_files_scanned = 0
    dlp_actionable_cnt = 0
    dlp_fixture_cnt = 0

    def _record_dlp(hits: list[dict[str, Any]]) -> None:
        nonlocal dlp_actionable_cnt, dlp_fixture_cnt
        for hit in hits:
            if hit.get("severity") == "test_fixture":
                if dlp_fixture_cnt < MAX_FINDINGS_PER_PROJECT:
                    dlp_hardcoded.append(hit)
                    dlp_fixture_cnt += 1
            else:
                if dlp_actionable_cnt < MAX_FINDINGS_PER_PROJECT:
                    dlp_hardcoded.append(hit)
                    dlp_actionable_cnt += 1

    warn_lines = int(cfg.get("monolith_warn_lines", 800))
    split_lines = int(cfg.get("monolith_split_lines", 2000))
    large_kb = int(cfg.get("large_text_kb_threshold", 150))
    ignore_rules = load_graphifyignore(proj)

    def _walk(cur_dir: Path, rel_prefix: str) -> None:
        nonlocal cache_hits, cache_misses, dlp_files_scanned
        if cancel_event is not None and cancel_event.is_set():
            return
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return

        for entry in entries:
            if cancel_event is not None and cancel_event.is_set():
                return
            name = entry.name
            if is_backup_artifact(name):
                continue
            rel_str = f"{rel_prefix}/{name}" if rel_prefix else name

            if entry.is_dir(follow_symlinks=False):
                if name in CLEANABLE_CACHE_DIRS:
                    cache_dirs.append(Path(entry.path))
                    continue
                if name in EXCLUDED_DIRS:
                    if name == "data" and not rel_prefix:
                        try:
                            with os.scandir(entry.path) as dit:
                                for cand in dit:
                                    if cand.is_file(follow_symlinks=False):
                                        if Path(cand.name).suffix.lower() in SQLITE_EXTS and cand.name.lower() not in SENSITIVE_BASENAMES:
                                            sqlite_files.append(Path(cand.path))
                        except OSError:
                            pass
                    continue
                if ignore_rules and is_graphify_ignored(rel_str, True, ignore_rules):
                    continue
                _walk(Path(entry.path), rel_str)
                continue

            if not entry.is_file(follow_symlinks=False):
                continue
            if ignore_rules and is_graphify_ignored(rel_str, False, ignore_rules):
                continue

            ext = Path(name).suffix.lower()
            low_name = name.lower()
            st_cached: os.stat_result | None = None
            if security_audit:
                try:
                    st_cached = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                wp = check_sensitive_file_perms(rel_str, name, st_cached)
                if wp is not None:
                    dlp_weak_perms.append(wp)

            if ext in SQLITE_EXTS and low_name not in SENSITIVE_BASENAMES:
                sqlite_files.append(Path(entry.path))
                continue
            if ext in BINARY_EXTS or low_name in SENSITIVE_BASENAMES:
                continue
            if ext not in CODE_EXTS:
                if (
                    security_audit
                    and st_cached is not None
                    and (ext in _EXTRA_DLP_TEXT_EXTS or low_name == ".env" or low_name.startswith(".env."))
                    and 0 < st_cached.st_size <= MAX_SCAN_FILE_BYTES
                ):
                    try:
                        raw_extra = Path(entry.path).read_bytes()
                    except OSError:
                        continue
                    if b"\x00" not in raw_extra[:4096]:
                        dlp_files_scanned += 1
                        _record_dlp(scan_text_for_secrets(rel_str, raw_extra.decode("utf-8", errors="replace")))
                continue

            if st_cached is not None:
                st = st_cached
            else:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue

            size = st.st_size
            mtime_ns = st.st_mtime_ns
            ino = st.st_ino

            lang_counts[ext] = lang_counts.get(ext, 0) + 1
            top = rel_prefix.split("/", 1)[0] if rel_prefix else "."
            top_dirs[top] = top_dirs.get(top, 0) + 1

            if size > large_kb * 1024 and ext != ".lock" and not low_name.endswith(".min.js"):
                oversized_text.append((rel_str, round(size / 1024.0, 1)))

            prev = prev_files_cache.get(rel_str)
            can_reuse = (
                isinstance(prev, dict)
                and not deep_hash
                and prev.get("s") == size
                and prev.get("m") == mtime_ns
                and prev.get("i") == ino
                and bool(prev.get("h"))
                and (not forensic or "f" in prev)
                and (not security_audit or "dlp" in prev)
            )

            if can_reuse:
                cache_hits += 1
                meta = prev
            else:
                fpath = Path(entry.path)
                sha_hex = ""
                line_count = 0
                f_data: dict[str, Any] = {}
                file_dlp: list[dict[str, Any]] = []
                reused_by_hash = False
                try:
                    if size <= 4 * 1024 * 1024:
                        raw = fpath.read_bytes()
                        sha_hex = hashlib.sha256(raw).hexdigest()
                        hash_match = (
                            isinstance(prev, dict)
                            and bool(prev.get("h"))
                            and prev.get("h") == sha_hex
                            and (not forensic or "f" in prev)
                            and (not security_audit or "dlp" in prev)
                        )
                        if hash_match:
                            reused_by_hash = True
                            line_count = int(prev.get("l", 0))
                            f_data = prev.get("f") or {}
                            file_dlp = prev.get("dlp") or []
                        else:
                            if ext in LINE_COUNT_EXTS:
                                line_count = raw.count(b"\n") + (1 if raw else 0)
                            text: str | None = None
                            if forensic and size <= 2 * 1024 * 1024:
                                text = raw.decode("utf-8", errors="replace")
                                f_data = analyze_file_forensics(rel_str, ext, text)
                            if security_audit and 0 < size <= MAX_SCAN_FILE_BYTES and b"\x00" not in raw[:4096]:
                                if text is None:
                                    text = raw.decode("utf-8", errors="replace")
                                file_dlp = scan_text_for_secrets(rel_str, text)
                    else:
                        h = hashlib.sha256()
                        with fpath.open("rb") as fh:
                            while chunk := fh.read(1 << 20):
                                h.update(chunk)
                        sha_hex = h.hexdigest()
                        if (
                            isinstance(prev, dict)
                            and bool(prev.get("h"))
                            and prev.get("h") == sha_hex
                            and (not forensic or "f" in prev)
                            and (not security_audit or "dlp" in prev)
                        ):
                            reused_by_hash = True
                            line_count = int(prev.get("l", 0))
                            f_data = prev.get("f") or {}
                            file_dlp = prev.get("dlp") or []
                except OSError:
                    sha_hex = "ERROR"

                if reused_by_hash:
                    cache_hits += 1
                else:
                    cache_misses += 1

                if (
                    deep_hash
                    and isinstance(prev, dict)
                    and prev.get("s") == size
                    and prev.get("m") == mtime_ns
                    and prev.get("h")
                    and sha_hex != "ERROR"
                    and prev.get("h") != sha_hex
                ):
                    stealth_modified.append(rel_str)

                meta = {"s": size, "m": mtime_ns, "i": ino, "h": sha_hex, "l": line_count}
                if forensic:
                    meta["f"] = f_data
                if security_audit:
                    meta["dlp"] = file_dlp

            if security_audit and 0 < size <= MAX_SCAN_FILE_BYTES:
                dlp_files_scanned += 1
                _record_dlp(meta.get("dlp") or [])

            files_meta[rel_str] = meta

            lcnt = int(meta.get("l", 0))
            if ext in LINE_COUNT_EXTS and lcnt > 0:
                if lcnt >= split_lines:
                    monoliths_split.append((rel_str, lcnt))
                elif lcnt >= warn_lines:
                    monoliths_warn.append((rel_str, lcnt))

            if forensic:
                fd_info = meta.get("f") or {}
                if fd_info:
                    code_stats["classes"] += int(fd_info.get("classes", 0))
                    code_stats["functions"] += int(fd_info.get("funcs", 0))
                    code_stats["todos"] += int(fd_info.get("todos", 0))
                    for pd_item in fd_info.get("ponytail_debt") or []:
                        code_stats["ponytail_debt"] += 1
                        if len(ponytail_debt_sample) < 15:
                            ponytail_debt_sample.append((rel_str, pd_item))
                    imps = fd_info.get("imports") or []
                    if imps:
                        imports_by_file[rel_str] = imps
                    for rt in fd_info.get("routes") or []:
                        code_stats["routes"] += 1
                        if len(routes_sample) < 25:
                            routes_sample.append((rel_str, rt))
                    for sm in fd_info.get("smells") or []:
                        smells_freq[sm] = smells_freq.get(sm, 0) + 1
                    for fw in fd_info.get("ui_fw") or []:
                        ui_frameworks.add(fw)
                    ui_sub = fd_info.get("ui") or {}
                    if ui_sub:
                        if ui_sub.get("web_ui_file"):
                            ui_totals["files"] += 1
                        for k in (
                            "inline_styles", "important_css", "aria_attrs", "role_attrs",
                            "media_queries", "css_vars", "hardcoded_colors", "missing_alt",
                            "inline_handlers", "theme_support", "composables", "xml_layouts",
                        ):
                            ui_totals[k] += int(ui_sub.get(k, 0))

    _walk(proj, "")

    digest = hashlib.sha256()
    for rel_k in sorted(files_meta):
        digest.update(f"{rel_k}:{files_meta[rel_k]['h']}\n".encode("utf-8"))

    module_stems = {Path(p).stem: p for p in files_meta if len(Path(p).stem) >= 3 and Path(p).stem != "__init__"}
    internal_fan_in: dict[str, int] = {}
    external_deps: dict[str, int] = {}
    internal_edges_count = 0
    for src_file, imps in imports_by_file.items():
        src_stem = Path(src_file).stem
        for imp in imps:
            clean = imp.lstrip("./").split("/")[0].split(".")[0]
            if clean in module_stems and clean != src_stem:
                target = module_stems[clean]
                internal_fan_in[target] = internal_fan_in.get(target, 0) + 1
                internal_edges_count += 1
            elif clean and not imp.startswith("."):
                external_deps[imp] = external_deps.get(imp, 0) + 1

    return {
        "fingerprint": digest.hexdigest()[:24],
        "forensic_mode": forensic,
        "deep_hash": deep_hash,
        "files_meta": files_meta,
        "code_file_count": len(files_meta),
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "stealth_modified": sorted(stealth_modified),
        "lang_counts": dict(sorted(lang_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]),
        "top_dirs": dict(sorted(top_dirs.items(), key=lambda kv: (-kv[1], kv[0]))[:12]),
        "monoliths_split": sorted(monoliths_split, key=lambda x: -x[1]),
        "monoliths_warn": sorted(monoliths_warn, key=lambda x: -x[1]),
        "oversized_text": sorted(oversized_text, key=lambda x: -x[1]),
        "sqlite_files": sorted(set(sqlite_files)),
        "cache_dirs": cache_dirs,
        "code_stats": code_stats,
        "routes_sample": routes_sample,
        "ponytail_debt_sample": ponytail_debt_sample,
        "smells_freq": dict(sorted(smells_freq.items(), key=lambda kv: (-kv[1], kv[0]))[:12]),
        "internal_edges_count": internal_edges_count,
        "top_internal_hubs": sorted(internal_fan_in.items(), key=lambda kv: (-kv[1], kv[0]))[:10],
        "top_deps": sorted(external_deps.items(), key=lambda kv: (-kv[1], kv[0]))[:15],
        "ui_frameworks": sorted(ui_frameworks),
        "ui_totals": ui_totals,
        "ui_score": compute_ui_score(ui_totals),
        "security": (
            scan_project_security(
                proj,
                precollected_hardcoded=dlp_hardcoded,
                precollected_weak_perms=dlp_weak_perms,
                precollected_files_scanned=dlp_files_scanned,
            )
            if security_audit
            else None
        ),
    }


def _safe_rel_posix(path: Path, base: Path) -> str:
    """Return POSIX-normalized relative path, falling back to full POSIX path across drives."""
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def discover_linked_home_paths(proj: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    tokens = slug_tokens(proj.name)
    linked_dirs: list[dict[str, Any]] = []
    desktop_entries: list[dict[str, Any]] = []
    sibling_refs: list[str] = []
    extra_sqlites: list[Path] = []
    seen_paths: set[str] = set()

    explicit = cfg.get("linked_paths_by_project", {}).get(proj.name, [])
    agent_links_file = proj / ".agent" / "links.json"
    if agent_links_file.is_file():
        try:
            data = json.loads(agent_links_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                explicit = [*explicit, *data]
            elif isinstance(data, dict):
                explicit = [*explicit, *data.get("linked_paths", [])]
        except Exception:
            pass

    for raw in explicit:
        p = Path(str(raw)).expanduser()
        if p.exists() and str(p) not in seen_paths:
            seen_paths.add(str(p))
            linked_dirs.append({"path": str(p), "kind": "explicit", "exists": True})

    scan_bases = list(cfg.get("home_link_scan_dirs", []))
    if IS_WINDOWS:
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            env_val = os.environ.get(env_key)
            if env_val and env_val not in scan_bases:
                scan_bases.append(env_val)

    self_proj = is_self_project(proj)
    for raw_base in scan_bases:
        base = Path(raw_base).expanduser()
        if not base.is_dir():
            continue
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            if self_proj and entry.name.endswith(".lock"):
                continue
            low = entry.name.lower()
            norm = RE_NON_ALNUM.sub("", low)
            if any(t == low or t == norm or (len(t) >= 6 and t in low) for t in tokens):
                if str(entry) in seen_paths:
                    continue
                seen_paths.add(str(entry))
                linked_dirs.append({"path": str(entry), "kind": base.name, "exists": True})
                if self_proj:
                    continue
                try:
                    for pat in ("*.db", "*.sqlite*"):
                        for sub in entry.glob(pat):
                            if sub.is_file() and sub.name.lower() not in SENSITIVE_BASENAMES:
                                extra_sqlites.append(sub)
                except OSError:
                    pass

    proj_str = str(proj.resolve())
    desk_dirs = list(cfg.get("desktop_dirs", []))
    if IS_WINDOWS:
        for env_key in ("APPDATA", "PROGRAMDATA"):
            env_val = os.environ.get(env_key)
            if env_val:
                sm_dir = str(Path(env_val) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
                if sm_dir not in desk_dirs:
                    desk_dirs.append(sm_dir)

    seen_desk: set[str] = set()
    for raw_desk in desk_dirs:
        ddir = Path(raw_desk).expanduser()
        if not ddir.is_dir():
            continue
        for dfile in sorted(ddir.glob("*.desktop")):
            if str(dfile) in seen_desk:
                continue
            try:
                txt = dfile.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if proj_str in txt or any(t in dfile.name.lower() for t in tokens):
                exec_match = RE_DESKTOP_EXEC.search(txt)
                exec_val = exec_match.group(1).strip() if exec_match else ""
                is_exec = True if IS_WINDOWS else bool(dfile.stat().st_mode & stat.S_IXUSR)
                seen_desk.add(str(dfile))
                desktop_entries.append({"path": str(dfile), "exec": exec_val[:120], "executable": is_exec})
        if IS_WINDOWS:
            for pattern in ("*.lnk", "*.url", "*.cmd"):
                for sfile in sorted(ddir.glob(pattern)):
                    if str(sfile) in seen_desk:
                        continue
                    name_low = sfile.name.lower()
                    matched = any(t in name_low for t in tokens)
                    exec_val = ""
                    if sfile.suffix.lower() in {".url", ".cmd"}:
                        try:
                            txt = sfile.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            continue
                        if proj_str.lower() in txt.lower():
                            matched = True
                        for line in txt.splitlines():
                            ls = line.strip()
                            if ls.lower().startswith("url="):
                                exec_val = ls[4:].strip()
                                break
                            if ls and not ls.startswith(("@", "rem ", "::")):
                                exec_val = ls
                                break
                    if matched:
                        seen_desk.add(str(sfile))
                        desktop_entries.append({"path": str(sfile), "exec": exec_val[:120], "executable": True})

    agent_dir = proj / ".agent"
    if agent_dir.is_dir():
        for md in sorted(agent_dir.glob("*.md")):
            try:
                txt = md.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in RE_SIBLING_REF.findall(txt):
                cand = (proj.parent / m).resolve()
                if cand.is_dir() and str(cand) not in sibling_refs:
                    sibling_refs.append(str(cand))

    return {
        "linked_dirs": linked_dirs,
        "desktop_entries": desktop_entries,
        "sibling_refs": sibling_refs,
        "extra_sqlites": sorted(set(extra_sqlites)),
    }


def _extract_file_hash_map(raw_map: Any) -> dict[str, str]:
    """Normalize file hashes while excluding legacy .agent/ keys."""
    out: dict[str, str] = {}
    if not isinstance(raw_map, dict):
        return out
    for k, v in raw_map.items():
        k_norm = str(k).replace("\\", "/")
        if k_norm.startswith(".agent/"):
            continue
        if isinstance(v, dict) and v.get("h"):
            out[k_norm] = str(v["h"])
        elif isinstance(v, list):
            if len(v) >= 3 and v[2]:
                out[k_norm] = str(v[2])
            elif len(v) >= 2:
                out[k_norm] = f"meta:{v[0]}:{v[1]}"
        elif isinstance(v, str):
            out[k_norm] = v
    return out


def compute_delta(prev_hashes: dict[str, str], cur_hashes: dict[str, str]) -> dict[str, list[str]]:
    prev_keys = set(prev_hashes)
    cur_keys = set(cur_hashes)
    return {
        "added": sorted(cur_keys - prev_keys),
        "removed": sorted(prev_keys - cur_keys),
        "modified": sorted(k for k in (cur_keys & prev_keys) if prev_hashes[k] != cur_hashes[k]),
    }


def run_graphify_step(
    proj: Path,
    tree: dict[str, Any],
    prev_state: dict[str, Any],
    force: bool,
    sync_global: bool,
    dry_run: bool,
    major_min: int,
) -> dict[str, Any]:
    graph_json = proj / "graphify-out" / "graph.json"
    prev_graph_hashes = _extract_file_hash_map(
        prev_state.get("graph_baseline_hashes") or prev_state.get("files_meta") or {}
    )
    cur_hashes = {k: str(v["h"]) for k, v in tree["files_meta"].items()}
    delta = compute_delta(prev_graph_hashes, cur_hashes)

    added = len(delta["added"])
    removed = len(delta["removed"])
    modified = len(delta["modified"])
    stealth = len(tree.get("stealth_modified") or [])
    total_changed = added + removed + modified

    result: dict[str, Any] = {
        "action": "skip",
        "reason": "up_to_date",
        "added": added,
        "removed": removed,
        "modified": modified,
        "delta_files": {
            "added": delta["added"][:20],
            "removed": delta["removed"][:20],
            "modified": delta["modified"][:20],
        },
        "nodes": 0,
        "edges": 0,
        "communities": 0,
        "cycles": [],
        "god_nodes": [],
        "reflected": False,
        "global_synced": False,
        "graph_cached": False,
        "graph_sig": None,
        "baseline_updated": False,
        "warning": None,
    }

    graphify_bin = shutil.which("graphify")
    if graphify_bin is None:
        result["action"] = "missing_cli"
        result["warning"] = "graphify CLI introuvable dans PATH"
        return result

    if tree["code_file_count"] == 0:
        result["reason"] = "no_code_files"
        return result

    needs_init = not graph_json.is_file()
    major_change = (
        (added + removed >= 2)
        or (total_changed >= major_min)
        or (stealth > 0)
        or (not prev_graph_hashes and needs_init)
    )

    if needs_init:
        result["action"] = "init"
        result["reason"] = "graph_missing"
        if not dry_run:
            rc, out, err = run_cmd([graphify_bin, "extract", ".", "--code-only"], cwd=proj, timeout_s=180)
            if rc != 0:
                rc2, out2, err2 = run_cmd([graphify_bin, "update", "."], cwd=proj, timeout_s=180)
                if rc2 != 0:
                    msg = (err2 or err or out2 or out).strip().splitlines()
                    result["warning"] = msg[-1][:180] if msg else f"exit={rc2}"
                else:
                    result["baseline_updated"] = True
            else:
                result["baseline_updated"] = True
    elif force or major_change:
        result["action"] = "update"
        if force:
            result["reason"] = "forced"
        elif stealth > 0:
            result["reason"] = f"stealth_mutation({stealth})"
        else:
            result["reason"] = f"major_change(+{added}/-{removed}/~{modified})"
        if not dry_run:
            cmd = [graphify_bin, "update", "."]
            if force or removed > 0 or stealth > 0:
                cmd.append("--force")
            rc, out, err = run_cmd(cmd, cwd=proj, timeout_s=180)
            if rc != 0 and "--force" not in cmd:
                rc, out, err = run_cmd([graphify_bin, "update", ".", "--force"], cwd=proj, timeout_s=180)
            if rc != 0:
                msg = (err or out).strip().splitlines()
                result["warning"] = msg[-1][:180] if msg else f"exit={rc}"
            else:
                result["baseline_updated"] = True
    else:
        result["action"] = "skip"
        if total_changed == 0:
            result["reason"] = "up_to_date"
            if not prev_state.get("graph_baseline_hashes") and graph_json.is_file():
                result["baseline_updated"] = True
        else:
            result["reason"] = f"minor_delta(+{added}/-{removed}/~{modified} < gate {major_min})"

    mem_dir = proj / "graphify-out" / "memory"
    if mem_dir.is_dir() and any(mem_dir.iterdir()) and not dry_run:
        rc_ref, _, _ = run_cmd([graphify_bin, "reflect", "--graph", str(graph_json)], cwd=proj, timeout_s=30)
        result["reflected"] = rc_ref == 0

    if graph_json.is_file():
        try:
            gst = graph_json.stat()
            cur_sig = [gst.st_size, gst.st_mtime_ns]
            result["graph_sig"] = cur_sig
        except OSError:
            cur_sig = None

        cached_metrics = prev_state.get("graph_metrics_cache") if isinstance(prev_state, dict) else None
        if (
            cur_sig
            and isinstance(cached_metrics, dict)
            and cached_metrics.get("sig") == cur_sig
            and result["action"] == "skip"
        ):
            result["nodes"] = int(cached_metrics.get("nodes", 0))
            result["edges"] = int(cached_metrics.get("edges", 0))
            result["communities"] = int(cached_metrics.get("communities", 0))
            result["god_nodes"] = [tuple(x) for x in cached_metrics.get("god_nodes", [])]
            result["cycles"] = list(cached_metrics.get("cycles", []))
            result["graph_cached"] = True
        else:
            try:
                gdata = json.loads(graph_json.read_text(encoding="utf-8"))
                nodes = gdata.get("nodes") or []
                links = gdata.get("links") or gdata.get("edges") or []
                result["nodes"] = len(nodes)
                result["edges"] = len(links)
                comms = {n.get("community") for n in nodes if isinstance(n, dict) and n.get("community") is not None}
                result["communities"] = len(comms)
            except Exception as exc:
                result["warning"] = f"graph.json parse error: {exc}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as gpool:
                fut_gn = gpool.submit(
                    run_cmd,
                    [graphify_bin, "god-nodes", "--top", "10", "--json", "--graph", str(graph_json)],
                    proj,
                    20.0,
                )
                fut_cy = gpool.submit(
                    run_cmd,
                    [graphify_bin, "cycles", "--json", "--graph", str(graph_json)],
                    proj,
                    20.0,
                )
                rc_gn, out_gn, _ = fut_gn.result()
                rc_cy, out_cy, _ = fut_cy.result()

            if rc_gn == 0 and out_gn.strip():
                try:
                    parsed_gn = json.loads(out_gn)
                    if isinstance(parsed_gn, list):
                        for item in parsed_gn[:10]:
                            if isinstance(item, dict):
                                lbl = item.get("label") or item.get("name") or item.get("id")
                                deg = item.get("degree") or item.get("edges") or item.get("connections") or 0
                                if lbl:
                                    result["god_nodes"].append((str(lbl), int(deg)))
                except Exception:
                    pass

            if rc_cy == 0 and out_cy.strip():
                try:
                    parsed_cy = json.loads(out_cy)
                    if isinstance(parsed_cy, list):
                        result["cycles"] = parsed_cy[:10]
                    elif isinstance(parsed_cy, dict) and isinstance(parsed_cy.get("cycles"), list):
                        result["cycles"] = parsed_cy["cycles"][:10]
                except Exception:
                    pass

        if sync_global and not dry_run:
            rc_gl, _, _ = run_cmd(
                [graphify_bin, "global", "add", str(graph_json), "--as", proj.name],
                cwd=proj,
                timeout_s=30,
            )
            result["global_synced"] = rc_gl == 0

    return result


def audit_agent_docs_and_hygiene(
    proj: Path,
    sync_workflows: bool,
    dry_run: bool,
    files_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    agent_dir = proj / ".agent"
    handoff = agent_dir / "HANDOFF.md"
    gotchas = agent_dir / "gotchas-and-fixes.md"
    workflow = agent_dir / "agy-fast-workflow.md"

    warnings: list[str] = []
    doc_drift_missing: list[str] = []
    doc_drift_suggestions: list[dict[str, str]] = []
    workflow_synced = False
    excludes_updated: list[str] = []
    handoff_lines = 0

    by_name: dict[str, list[str]] = {}
    by_stem: dict[str, list[str]] = {}
    if isinstance(files_meta, dict) and files_meta:
        for rel_path in sorted(files_meta):
            rp = Path(rel_path)
            by_name.setdefault(rp.name.lower(), []).append(rel_path)
            stem_low = rp.stem.lower()
            if len(stem_low) >= 3 and stem_low != "__init__":
                by_stem.setdefault(stem_low, []).append(rel_path)
    all_names = list(by_name)

    def _suggest_target(rel_ref: str) -> str | None:
        if not by_name:
            return None
        rp = Path(rel_ref)
        name_low = rp.name.lower()
        cands = by_name.get(name_low)
        if not cands:
            stem_low = rp.stem.lower()
            if len(stem_low) >= 3:
                cands = by_stem.get(stem_low)
        if not cands and len(name_low) >= 5 and all_names:
            close = difflib.get_close_matches(name_low, all_names, n=1, cutoff=0.78)
            if close:
                cands = by_name.get(close[0])
        if not cands:
            return None
        return min(cands, key=lambda p: (len(p), p))

    if handoff.is_file():
        handoff_lines = len(handoff.read_text(encoding="utf-8", errors="replace").splitlines())
        if handoff_lines > 80:
            warnings.append(f"HANDOFF.md depasse 80 lignes ({handoff_lines}L -> compaction /handoff recommandee)")

    if sync_workflows and not workflow.is_file():
        atomic_write(workflow, DEFAULT_WORKFLOW_MD, dry_run=dry_run)
        workflow_synced = True

    if agent_dir.is_dir():
        for md in sorted(agent_dir.glob("*.md")):
            if is_backup_artifact(md.name):
                continue
            if md.name in {"REPO_MAP.md", "DB_SCHEMA_MAP.md", "HANDOFF.md", "FORENSIC_REPORT.md"}:
                continue
            try:
                txt = md.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for rel_ref in sorted(set(RE_DOC_PATH.findall(txt))):
                if "*" in rel_ref or "{" in rel_ref:
                    continue
                if not (proj / rel_ref).exists():
                    suggestion = _suggest_target(rel_ref)
                    if suggestion and suggestion != rel_ref:
                        doc_drift_missing.append(f"{md.name} -> {rel_ref} (maybe: {suggestion})")
                        doc_drift_suggestions.append(
                            {"doc": md.name, "missing": rel_ref, "suggestion": suggestion}
                        )
                    else:
                        doc_drift_missing.append(f"{md.name} -> {rel_ref}")

    required_excludes = ["graphify-out/", ".agent/HANDOFF.md", ".agent/.agy_sync_state.json"]
    if is_self_project(proj):
        required_excludes.append("*.bak*")
    git_dir = proj / ".git"
    target_exclude = (git_dir / "info" / "exclude") if git_dir.is_dir() else (proj / ".gitignore")
    existing_lines: list[str] = []
    if target_exclude.is_file():
        try:
            existing_lines = target_exclude.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            existing_lines = []

    missing_excludes = [item for item in required_excludes if item not in existing_lines]
    if missing_excludes:
        new_content = (
            ("\n".join(existing_lines).rstrip("\n") + "\n" if existing_lines else "")
            + "\n".join(missing_excludes)
            + "\n"
        )
        atomic_write(target_exclude, new_content, dry_run=dry_run)
        excludes_updated = missing_excludes

    return {
        "has_handoff": handoff.is_file(),
        "handoff_lines": handoff_lines,
        "has_gotchas": gotchas.is_file(),
        "has_workflow": workflow.is_file() or workflow_synced,
        "workflow_synced": workflow_synced,
        "warnings": warnings,
        "doc_drift_missing": sorted(set(doc_drift_missing))[:12],
        "doc_drift_suggestions": doc_drift_suggestions[:12],
        "excludes_updated": excludes_updated,
        "exclude_target": _safe_rel_posix(target_exclude, proj),
    }


def extract_custom_notes(repo_map_path: Path) -> str:
    if not repo_map_path.is_file():
        return ""
    txt = repo_map_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(rf"{re.escape(CUSTOM_START)}(.*?){re.escape(CUSTOM_END)}", txt, re.DOTALL)
    return m.group(0) if m else ""
