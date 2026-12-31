"""agy_sync.toolchain — Important dirs, skills frontmatter audit, GitHub checker & reconciliation."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agent_discovery import (
    audit_install_parity,
    discover_coding_agents,
    discover_dynamic_project_roots,
    discover_installed_plugins_and_skills,
)
from .config import (
    APP_ROOT,
    CACHE_DIR,
    DEFAULT_IMPORTANT_DIRS,
    DEFAULT_SKILL_PACKS,
    GITHUB_CACHE_PATH,
    HOME,
    RE_GITHUB_URL,
    RE_JSONC_BLOCK,
    RE_JSONC_LINE,
    RE_JSONC_TRAILING_COMMA,
    RE_YAML_KEY,
    RE_YAML_VERSION,
    UPDATER_STATUS_PATH,
    WorkspaceLock,
    _github_headers,
    atomic_write,
    is_newer_version,
    is_version_at_least,
    parse_semver,
    run_cmd,
)
from .cleaner import is_sanctuary_path
from .forensics import find_unslop_detector
from .platform_compat import (
    IS_WINDOWS,
    fast_dir_size_mb,
    is_owned_by_current_user,
    is_windows_store_stub,
)
from .security import audit_mcp_configs, audit_storage_breakdown
from .telemetry_agy import collect_antigravity_telemetry
from .updater import load_skill_packs_state, spawn_background_updater

RE_GITHUB_SLUG_INLINE = re.compile(
    r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?=[/\s\)\"'>,\]]|$)"
)
IGNORED_GITHUB_OWNERS = frozenset(
    {
        "settings",
        "topics",
        "features",
        "orgs",
        "marketplace",
        "explore",
        "login",
        "signup",
        "about",
        "pricing",
        "sponsors",
        "security",
        "blog",
    }
)
KNOWN_SKILL_GITHUB_SLUGS: dict[str, str] = {"wrappli": "arikw/wrappli"}

if isinstance(DEFAULT_SKILL_PACKS.get("wrappli"), dict) and DEFAULT_SKILL_PACKS["wrappli"].get("mode") == "reference_only":
    DEFAULT_SKILL_PACKS["wrappli"]["mode"] = "tarball_skills"


def _normalize_skill_packs_cfg(skill_packs_cfg: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Promote wrappli from legacy reference_only mode to tarball_skills for auto-sync."""
    packs = skill_packs_cfg if skill_packs_cfg is not None else DEFAULT_SKILL_PACKS
    w_cfg = packs.get("wrappli")
    if isinstance(w_cfg, dict) and w_cfg.get("mode") == "reference_only":
        w_cfg["mode"] = "tarball_skills"
    return packs


def compute_health_breakdown(
    toolchain: dict[str, Any],
    results: list[dict[str, Any]] | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Compute /100 health score and itemized deductions ({source, delta, reason})."""
    score = 100
    breakdown: list[dict[str, Any]] = []
    if not toolchain.get("graphify_ok"):
        score -= 15
        breakdown.append({"source": "graphify", "delta": -15, "reason": "graphify CLI missing or unhealthy"})
    for d in toolchain.get("important_dirs") or []:
        st = d.get("status")
        label = str(d.get("label") or d.get("path") or "dir")
        warns = "; ".join(str(w) for w in (d.get("warnings") or []))
        if st == "MISSING":
            score -= 4
            breakdown.append({"source": f"dir:{label}", "delta": -4, "reason": warns or "missing directory"})
        elif st == "WARN":
            score -= 3
            breakdown.append({"source": f"dir:{label}", "delta": -3, "reason": warns or "directory warning"})
    for r in results or []:
        pname = str(r.get("name") or "project")
        w_list = r.get("warnings") or []
        if w_list:
            w_pen = min(6, len(w_list) * 2)
            score -= w_pen
            breakdown.append({"source": f"project:{pname}", "delta": -w_pen, "reason": f"{len(w_list)} warning(s)"})
        stealth = int(r.get("stealth_modified_count", 0) or 0)
        if stealth > 0:
            score -= 10
            breakdown.append({"source": f"project:{pname}", "delta": -10, "reason": f"{stealth} stealth SHA-256 modification(s)"})
        drift = int(r.get("doc_drift_count", 0) or 0)
        if drift > 0:
            score -= 2
            breakdown.append({"source": f"project:{pname}", "delta": -2, "reason": f"{drift} doc-drift reference(s)"})
    return max(0, min(100, score)), breakdown


def _validate_json_file(fpath: Path) -> tuple[str, str]:
    """Return ('ok'|'jsonc'|'invalid', detail). Distinguishes JSONC vs broken JSON."""
    try:
        raw = fpath.read_text(encoding="utf-8")
    except OSError as exc:
        return "invalid", f"read error: {exc}"
    try:
        json.loads(raw)
        return "ok", ""
    except json.JSONDecodeError as exc:
        stripped = RE_JSONC_BLOCK.sub("", raw)
        stripped = RE_JSONC_LINE.sub("", stripped)
        stripped = RE_JSONC_TRAILING_COMMA.sub(r"\1", stripped)
        try:
            json.loads(stripped)
            return "jsonc", f"JSONC valide avec commentaires (L{exc.lineno})"
        except json.JSONDecodeError:
            return "invalid", f"L{exc.lineno}:C{exc.colno} {exc.msg}"


def _fast_dir_size_mb(root: Path, du_bin: str | None = None) -> float | None:
    _ = du_bin
    if not root.is_dir():
        return None
    return fast_dir_size_mb(root, timeout_s=4.0)


def _quick_dir_metrics(
    root: Path,
    max_depth: int = 4,
    max_entries: int = 5000,
    check_json: bool = False,
    du_bin: str | None = None,
) -> dict[str, Any]:
    try:
        scan_root = root.resolve()
    except OSError:
        scan_root = root
    entries_count = 0
    total_bytes = 0
    broken_links: list[dict[str, str]] = []
    invalid_json: list[dict[str, str]] = []
    jsonc_files: list[str] = []
    visited = 0

    def _scan(cur: Path, depth: int) -> None:
        nonlocal entries_count, total_bytes, visited
        if depth > max_depth or visited >= max_entries:
            return
        try:
            with os.scandir(cur) as it:
                for e in it:
                    visited += 1
                    if visited > max_entries:
                        return
                    if ".bak" in e.name.lower():
                        continue
                    entries_count += 1
                    try:
                        if e.is_symlink():
                            if not Path(e.path).exists():
                                try:
                                    target = os.readlink(e.path)
                                except OSError:
                                    target = "?"
                                broken_links.append({"path": e.path, "target": target})
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if e.name not in {".git", "node_modules", "target", "__pycache__", "site-packages", "graphify-out"}:
                                _scan(Path(e.path), depth + 1)
                        elif e.is_file(follow_symlinks=False):
                            st = e.stat(follow_symlinks=False)
                            total_bytes += st.st_size
                            if check_json and e.name.endswith(".json") and st.st_size <= 512 * 1024:
                                kind, detail = _validate_json_file(Path(e.path))
                                if kind == "invalid":
                                    invalid_json.append({"path": e.path, "error": detail})
                                elif kind == "jsonc":
                                    jsonc_files.append(e.path)
                    except OSError:
                        continue
        except OSError:
            return

    _scan(scan_root, 0)
    real_mb = _fast_dir_size_mb(scan_root, du_bin=du_bin)
    return {
        "entries": entries_count,
        "size_mb": real_mb if real_mb is not None else round(total_bytes / (1024 * 1024), 1),
        "broken_links": broken_links[:15],
        "invalid_json": invalid_json[:15],
        "jsonc_files": jsonc_files[:15],
        "truncated": visited >= max_entries,
    }


def audit_important_directories(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    def _norm_path_key(raw: str) -> str:
        try:
            p_res = str(Path(raw).expanduser().resolve())
        except OSError:
            p_res = str(Path(raw).expanduser())
        return os.path.normcase(p_res)

    path_env = {_norm_path_key(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p}
    cargo_warn_mb = int(cfg.get("cargo_cache_warn_mb", 2048))
    du_bin = shutil.which("du")
    raw_items = list(cfg.get("important_dirs") or DEFAULT_IMPORTANT_DIRS)

    def _audit_one(item: Any) -> dict[str, Any]:
        raw_path = str(item.get("path", "") if isinstance(item, dict) else item)
        label = str(item.get("label", raw_path) if isinstance(item, dict) else raw_path)
        expect_in_path = bool(item.get("expect_in_path", False)) if isinstance(item, dict) else False
        check_json = bool(item.get("check_json", False)) if isinstance(item, dict) else False

        p = Path(raw_path).expanduser()
        is_symlink = p.is_symlink()
        raw_target: str | None = None
        if is_symlink:
            try:
                raw_target = os.readlink(p)
            except OSError:
                raw_target = "?"
        entry: dict[str, Any] = {
            "label": label,
            "path": str(p),
            "exists": p.is_dir(),
            "is_symlink": is_symlink,
            "symlink_target": None,
            "in_path": None,
            "entries": 0,
            "size_mb": 0.0,
            "broken_links": [],
            "invalid_json": [],
            "jsonc_files": [],
            "warnings": [],
            "status": "OK",
        }
        if is_symlink and not p.exists():
            entry["status"] = "MISSING"
            entry["symlink_target"] = raw_target
            entry["warnings"].append(f"symlink casse -> {raw_target}")
            return entry
        if not p.is_dir():
            entry["status"] = "MISSING"
            entry["warnings"].append("dossier absent")
            return entry

        try:
            resolved_p = str(p.resolve())
        except OSError:
            resolved_p = str(p)
        if is_symlink:
            entry["symlink_target"] = resolved_p

        if expect_in_path:
            in_p = _norm_path_key(resolved_p) in path_env or _norm_path_key(str(p)) in path_env
            entry["in_path"] = in_p
            if not in_p:
                entry["warnings"].append("absent de $PATH")

        scan_target = Path(resolved_p) if is_symlink else p
        metrics = _quick_dir_metrics(
            scan_target,
            max_depth=4 if check_json else 3,
            max_entries=5000,
            check_json=check_json,
            du_bin=du_bin,
        )
        entry["entries"] = metrics["entries"]
        entry["size_mb"] = metrics["size_mb"]
        entry["broken_links"] = metrics["broken_links"]
        entry["invalid_json"] = metrics["invalid_json"]
        entry["jsonc_files"] = metrics["jsonc_files"]

        if metrics["broken_links"]:
            entry["warnings"].append(f"{len(metrics['broken_links'])} symlink(s) casse(s)")
        if metrics["invalid_json"]:
            entry["warnings"].append(f"{len(metrics['invalid_json'])} JSON invalide(s)")
        if p.name == ".cargo" and metrics["size_mb"] >= cargo_warn_mb:
            entry["warnings"].append(f"cache Cargo volumineux ({metrics['size_mb']} MiB)")

        if entry["warnings"]:
            entry["status"] = "WARN"
        return entry

    if not raw_items:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(raw_items))) as dpool:
        return list(dpool.map(_audit_one, raw_items))


def classify_binary_origin(resolved_path: str) -> str:
    norm = resolved_path.replace("\\", "/").lower()
    home_local = str(HOME / ".local").replace("\\", "/").lower()
    if "/pipx/" in norm:
        return "pipx"
    if "/.cargo/" in norm or "/rustup" in norm:
        return "cargo"
    if "/nvm4w/" in norm:
        return "nvm4w"
    if "/.nvm/" in norm or "/node_modules/" in norm or "/npm" in norm or "/nodejs/" in norm:
        return "node/npm"
    if "/scoop/" in norm:
        return "scoop"
    if "/chocolatey/" in norm or "/choco/" in norm:
        return "choco"
    if "/microsoft/winget/" in norm or "/winget/" in norm:
        return "winget"
    if norm.startswith(home_local):
        return "user-local"
    if (
        norm.startswith(("/usr/", "/bin/", "/sbin/"))
        or "/windows/system32/" in norm
        or "/windows/syswow64/" in norm
        or "/program files/" in norm
        or "/program files (x86)/" in norm
    ):
        return "system"
    if "/snap/" in norm or "/flatpak/" in norm:
        return "sandbox"
    return "custom"


def _extract_skill_version(skill_dir: Path) -> str | None:
    for jname in ("package.json", "manifest.json", "plugin.json", "metadata.json"):
        jf = skill_dir / jname
        if jf.is_file():
            try:
                ver = json.loads(jf.read_text(encoding="utf-8")).get("version")
                if ver:
                    return str(ver)
            except Exception:
                pass
    ver_file = skill_dir / "VERSION"
    if ver_file.is_file():
        try:
            v = ver_file.read_text(encoding="utf-8", errors="replace").strip().splitlines()[0]
            if v:
                return v[:24]
        except Exception:
            pass
    skill_md = skill_dir / "SKILL.md"
    if skill_md.is_file():
        try:
            head = skill_md.read_text(encoding="utf-8", errors="replace")[:1024]
            m = RE_YAML_VERSION.search(head)
            if m:
                return m.group(1)
        except OSError:
            pass
    return None


def _validate_skill_frontmatter(skill_md: Path) -> tuple[bool, str | None, dict[str, str]]:
    """Validate SKILL.md YAML frontmatter (opening/closing ---, non-empty name & description)."""
    try:
        raw = skill_md.read_bytes()[:8192].decode("utf-8", errors="replace")
    except OSError as exc:
        return False, f"read error: {exc}", {}

    if raw.startswith("\ufeff"):
        raw = raw[1:]
    lines = raw.splitlines()
    if not lines or lines[0].strip() != "---":
        return False, "missing opening YAML frontmatter (---)", {}

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return False, "unclosed YAML frontmatter (missing closing ---)", {}

    meta: dict[str, str] = {}
    i = 1
    while i < end_idx:
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if line[0].isspace():
            i += 1
            continue
        m = RE_YAML_KEY.match(stripped)
        if not m:
            i += 1
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if val in {">", "|", ">-", "|-", ">+", "|+"}:
            cont: list[str] = []
            j = i + 1
            while j < end_idx and (not lines[j].strip() or lines[j][0].isspace()):
                if lines[j].strip():
                    cont.append(lines[j].strip())
                j += 1
            meta[key] = " ".join(cont)
            i = j
            continue
        meta[key] = val.strip("'\"")
        i += 1

    if not meta.get("name", "").strip():
        return False, "missing frontmatter 'name'", meta
    if not meta.get("description", "").strip():
        return False, "missing frontmatter 'description'", meta
    return True, None, meta


def _infer_skill_github_slug(skill_dir: Path, skill_name: str) -> tuple[str | None, str | None]:
    """Infer upstream GitHub owner/repo slug for untracked or non-git skills."""
    git_cfg = skill_dir / ".git" / "config"
    if git_cfg.is_file():
        try:
            gtxt = git_cfg.read_text(encoding="utf-8", errors="replace")
            m = RE_GITHUB_URL.search(gtxt)
            if m:
                slug = m.group(1)
                if slug.split("/", 1)[0].lower() not in IGNORED_GITHUB_OWNERS:
                    return slug, "git_config"
        except OSError:
            pass

    for jname in ("package.json", "manifest.json", "plugin.json", "metadata.json"):
        jf = skill_dir / jname
        if not jf.is_file():
            continue
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for k in ("repository", "homepage", "url"):
            val = data.get(k)
            if isinstance(val, dict):
                val = val.get("url")
            if isinstance(val, str):
                m = RE_GITHUB_SLUG_INLINE.search(val)
                if m:
                    slug = m.group(1)
                    if slug.split("/", 1)[0].lower() not in IGNORED_GITHUB_OWNERS:
                        return slug, "metadata"

    for fname, cap, src in (("SKILL.md", 8192, "skill_md"), ("README.md", 4096, "readme_md")):
        fp = skill_dir / fname
        if not fp.is_file():
            continue
        try:
            txt = fp.read_bytes()[:cap].decode("utf-8", errors="replace")
        except OSError:
            continue
        for m in RE_GITHUB_SLUG_INLINE.finditer(txt):
            slug = m.group(1)
            owner = slug.split("/", 1)[0].lower()
            if owner not in IGNORED_GITHUB_OWNERS:
                return slug, src

    known = KNOWN_SKILL_GITHUB_SLUGS.get(skill_name.lower())
    if known:
        return known, "known_map"
    return None, None


def audit_skills_and_plugins(skill_packs_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    scan_dirs = [
        ("antigravity", HOME / ".gemini" / "antigravity" / "skills"),
        ("config", HOME / ".gemini" / "config" / "skills"),
        ("plugins", HOME / ".gemini" / "config" / "plugins"),
    ]
    skills: dict[str, dict[str, Any]] = {}
    plugins: dict[str, dict[str, Any]] = {}
    broken_symlinks: list[str] = []
    symlink_aliases: list[str] = []
    mirrored_copies: list[str] = []
    divergent_duplicates: list[str] = []
    invalid_frontmatter: list[str] = []
    frontmatter_issues: list[dict[str, str]] = []
    discovered_git_repos: dict[str, dict[str, str]] = {}
    inferred_skill_repos: dict[str, dict[str, str]] = {}
    scanned_dirs: list[str] = []

    git_probe_tasks: list[tuple[dict[str, str], str, Path]] = []
    for kind, base in scan_dirs:
        if not base.is_dir():
            continue
        scanned_dirs.append(str(base))
        try:
            entries = sorted(base.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for child in entries:
            if child.name.startswith("."):
                continue
            if child.is_symlink() and not child.exists():
                broken_symlinks.append(str(child))
                continue
            if not child.is_dir():
                continue

            try:
                resolved = str(child.resolve())
            except OSError:
                resolved = str(child)
            git_info: dict[str, str] = {}
            git_cfg = child / ".git" / "config"
            if git_cfg.is_file():
                try:
                    gtxt = git_cfg.read_text(encoding="utf-8", errors="replace")
                    m = RE_GITHUB_URL.search(gtxt)
                    if m:
                        git_info["repo"] = m.group(1)
                        discovered_git_repos[child.name] = {
                            "slug": m.group(1),
                            "path": str(child),
                            "head": "",
                        }
                        git_probe_tasks.append((git_info, child.name, child))
                except OSError:
                    pass

            local_ver = _extract_skill_version(child)

            if kind == "plugins":
                plugins[child.name] = {
                    "path": str(child),
                    "resolved": resolved,
                    "version": local_ver,
                    **git_info,
                }
            else:
                skill_md = child / "SKILL.md"
                has_skill_md = skill_md.is_file()
                md_hash = hashlib.sha256(skill_md.read_bytes()).hexdigest()[:16] if has_skill_md else ""
                if has_skill_md:
                    fm_ok, fm_err, _ = _validate_skill_frontmatter(skill_md)
                else:
                    fm_ok, fm_err = False, "missing SKILL.md"

                if child.name in skills:
                    prev_s = skills[child.name]
                    if os.path.normcase(prev_s["resolved"]) == os.path.normcase(resolved):
                        symlink_aliases.append(child.name)
                    elif prev_s.get("md_hash") and prev_s.get("md_hash") == md_hash:
                        mirrored_copies.append(child.name)
                    else:
                        divergent_duplicates.append(f"{child.name} ({prev_s['path']} != {child})")
                    continue

                if not fm_ok and fm_err:
                    invalid_frontmatter.append(f"{child.name}: {fm_err}")
                    frontmatter_issues.append({"skill": child.name, "path": str(skill_md), "error": fm_err})

                inferred_repo: str | None = None
                inferred_source: str | None = None
                if "repo" not in git_info:
                    inferred_repo, inferred_source = _infer_skill_github_slug(child, child.name)
                    if inferred_repo and inferred_source:
                        inferred_skill_repos[child.name] = {
                            "slug": inferred_repo,
                            "source": inferred_source,
                            "path": str(child),
                        }

                skills[child.name] = {
                    "path": str(child),
                    "resolved": resolved,
                    "origin": kind,
                    "has_skill_md": has_skill_md,
                    "frontmatter_ok": fm_ok,
                    "frontmatter_error": fm_err,
                    "md_hash": md_hash,
                    "version": local_ver,
                    "inferred_repo": inferred_repo,
                    "inferred_repo_source": inferred_source,
                    **git_info,
                }

    if git_probe_tasks:
        def _probe_head(task: tuple[dict[str, str], str, Path]) -> tuple[str, str]:
            _, name, cpath = task
            rc_h, head_out, _ = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=cpath, timeout_s=4)
            return name, head_out.strip() if rc_h == 0 else ""

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(git_probe_tasks))) as gpool:
            for name, head in gpool.map(_probe_head, git_probe_tasks):
                if not head:
                    continue
                if name in discovered_git_repos:
                    discovered_git_repos[name]["head"] = head
                if name in plugins:
                    plugins[name]["head"] = head
                if name in skills:
                    skills[name]["head"] = head

    packs_cfg = _normalize_skill_packs_cfg(skill_packs_cfg)
    known_pack_skills: set[str] = set()
    for pcfg in packs_cfg.values():
        if isinstance(pcfg, dict):
            known_pack_skills.update(str(s) for s in (pcfg.get("skills") or []))
    untracked_skills = sorted(set(skills) - known_pack_skills)

    return {
        "scanned_dirs": scanned_dirs,
        "skills_count": len(skills),
        "skills": skills,
        "plugins": plugins,
        "broken_symlinks": broken_symlinks,
        "symlink_aliases_count": len(symlink_aliases),
        "mirrored_copies_count": len(mirrored_copies),
        "duplicates": divergent_duplicates,
        "invalid_frontmatter": invalid_frontmatter,
        "frontmatter_issues": frontmatter_issues,
        "untracked_skills": untracked_skills,
        "discovered_git_repos": discovered_git_repos,
        "inferred_skill_repos": inferred_skill_repos,
    }


def _parse_int_header(headers: Any, key: str) -> int | None:
    try:
        raw = headers.get(key)
        return int(raw) if raw is not None else None
    except (ValueError, TypeError):
        return None


def _fetch_github_latest_single(
    repo_slug: str,
    timeout_s: float = 4.0,
    rate_limit_abort: threading.Event | None = None,
) -> dict[str, Any]:
    if not repo_slug or "/" not in repo_slug:
        return {"status": "invalid_slug", "latest": None}
    if rate_limit_abort is not None and rate_limit_abort.is_set():
        return {"status": "rate_limited", "latest": None, "error": "skipped (quota guard)"}

    headers = _github_headers()
    endpoints = (
        ("release", f"https://api.github.com/repos/{repo_slug}/releases/latest"),
        ("tag", f"https://api.github.com/repos/{repo_slug}/tags?per_page=1"),
        ("commit", f"https://api.github.com/repos/{repo_slug}/commits?per_page=1"),
    )
    last_err = "unknown"
    rl_remaining: int | None = None
    rl_reset: int | None = None

    for kind, url in endpoints:
        if rate_limit_abort is not None and rate_limit_abort.is_set():
            return {
                "status": "rate_limited",
                "latest": None,
                "error": "skipped (quota guard)",
                "rate_limit_remaining": rl_remaining,
                "rate_limit_reset": rl_reset,
            }
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                rl_remaining = _parse_int_header(resp.headers, "X-RateLimit-Remaining")
                rl_reset = _parse_int_header(resp.headers, "X-RateLimit-Reset")
                if rate_limit_abort is not None and rl_remaining is not None and rl_remaining <= 2:
                    rate_limit_abort.set()
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    out: dict[str, Any] | None = None
                    if kind == "release" and isinstance(data, dict):
                        tag = data.get("tag_name") or data.get("name")
                        if tag:
                            out = {"status": "ok", "kind": "release", "latest": str(tag), "url": data.get("html_url")}
                    elif kind == "tag" and isinstance(data, list) and data:
                        tag = data[0].get("name")
                        if tag:
                            out = {"status": "ok", "kind": "tag", "latest": str(tag)}
                    elif kind == "commit" and isinstance(data, list) and data:
                        sha = str(data[0].get("sha", ""))[:7]
                        if sha:
                            out = {"status": "ok", "kind": "commit", "latest": sha}
                    if out is not None:
                        if rl_remaining is not None:
                            out["rate_limit_remaining"] = rl_remaining
                        if rl_reset is not None:
                            out["rate_limit_reset"] = rl_reset
                        return out
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            rl_remaining = _parse_int_header(exc.headers, "X-RateLimit-Remaining")
            rl_reset = _parse_int_header(exc.headers, "X-RateLimit-Reset")
            if exc.code == 429 or (exc.code == 403 and (rl_remaining == 0 or rl_remaining is None)):
                if rate_limit_abort is not None:
                    rate_limit_abort.set()
                return {
                    "status": "rate_limited",
                    "latest": None,
                    "error": last_err,
                    "rate_limit_remaining": 0,
                    "rate_limit_reset": rl_reset,
                }
            if exc.code == 404 and kind == "release":
                continue
        except Exception as exc:
            last_err = type(exc).__name__
            break

    res_err: dict[str, Any] = {"status": "error", "latest": None, "error": last_err}
    if rl_remaining is not None:
        res_err["rate_limit_remaining"] = rl_remaining
    if rl_reset is not None:
        res_err["rate_limit_reset"] = rl_reset
    return res_err


def check_github_updates_parallel(
    repos_to_check: dict[str, str],
    local_versions: dict[str, str | None],
    ttl_seconds: int,
    force_refresh: bool,
    dry_run: bool,
) -> dict[str, dict[str, Any]]:
    cached: dict[str, Any] = {}
    now_ts = time.time()
    if GITHUB_CACHE_PATH.is_file():
        try:
            loaded = json.loads(GITHUB_CACHE_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cached = loaded
        except Exception:
            cached = {}

    meta = cached.get("_meta") if isinstance(cached.get("_meta"), dict) else {}
    meta_rem = meta.get("rate_limit_remaining")
    meta_reset = meta.get("rate_limit_reset")
    in_rl_backoff = (
        not force_refresh
        and meta_rem == 0
        and isinstance(meta_reset, (int, float))
        and now_ts < float(meta_reset)
    )

    results: dict[str, dict[str, Any]] = {}
    to_fetch: dict[str, str] = {}

    for tool, slug in repos_to_check.items():
        if not slug:
            continue
        entry = cached.get(slug)
        if (
            not force_refresh
            and isinstance(entry, dict)
            and (now_ts - float(entry.get("checked_at", 0))) < ttl_seconds
            and entry.get("status") == "ok"
        ):
            results[tool] = {**entry, "slug": slug, "cached": True}
        elif in_rl_backoff:
            stale_latest = entry.get("latest") if isinstance(entry, dict) and entry.get("status") == "ok" else None
            results[tool] = {
                "status": "rate_limited",
                "latest": stale_latest,
                "error": "rate_limit_backoff",
                "slug": slug,
                "cached": True,
                "stale_fallback": stale_latest is not None,
                "rate_limit_remaining": 0,
                "rate_limit_reset": int(meta_reset),
            }
        else:
            to_fetch[tool] = slug

    if to_fetch:
        abort_ev = threading.Event()
        best_rem: int | None = None
        best_reset: int | None = None
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(to_fetch))) as pool:
            futs = {
                pool.submit(_fetch_github_latest_single, slug, 4.0, abort_ev): (tool, slug)
                for tool, slug in to_fetch.items()
            }
            for fut in concurrent.futures.as_completed(futs):
                tool, slug = futs[fut]
                res = fut.result()
                res["checked_at"] = now_ts
                if res.get("status") in {"rate_limited", "error"}:
                    stale_entry = cached.get(slug)
                    if isinstance(stale_entry, dict) and stale_entry.get("status") == "ok" and stale_entry.get("latest"):
                        res["latest"] = stale_entry.get("latest")
                        res["stale_fallback"] = True
                        res["cached"] = True
                results[tool] = {**res, "slug": slug, "cached": bool(res.get("cached", False))}
                rem = res.get("rate_limit_remaining")
                rst = res.get("rate_limit_reset")
                if isinstance(rem, int) and (best_rem is None or rem < best_rem):
                    best_rem = rem
                if isinstance(rst, int) and (best_reset is None or rst > best_reset):
                    best_reset = rst
                if res.get("status") == "ok":
                    cached[slug] = res
        if best_rem is not None or best_reset is not None:
            cached["_meta"] = {
                "rate_limit_remaining": best_rem,
                "rate_limit_reset": best_reset,
                "updated_at": now_ts,
            }
        if not dry_run:
            try:
                atomic_write(GITHUB_CACHE_PATH, json.dumps(cached, indent=2) + "\n", private=True)
            except OSError:
                pass

    for tool, info in results.items():
        loc = local_versions.get(tool)
        rem_ver = info.get("latest")
        info["local"] = loc
        newer = is_newer_version(loc, rem_ver)
        if info.get("status") != "ok":
            info["update_state"] = info.get("status", "error")
        elif loc is None:
            info["update_state"] = "unversioned_or_missing"
        elif newer is True:
            info["update_state"] = "update_available"
        elif newer is False:
            info["update_state"] = "up_to_date"
        else:
            info["update_state"] = "unknown_local"

    return results


def _probe_cli_version(bin_path: str | None) -> str | None:
    if not bin_path:
        return None
    rc, out, err = run_cmd([bin_path, "--version"], timeout_s=6)
    if rc == 0:
        sv = parse_semver(f"{out}\n{err}")
        if sv:
            return f"{sv[0]}.{sv[1]}.{sv[2]}"
    return None


def _get_security_held_versions(last_bg: dict[str, Any] | None) -> dict[str, str]:
    held: dict[str, str] = {}
    if not isinstance(last_bg, dict):
        return held
    for o in last_bg.get("outcomes") or []:
        if o.get("status") == "security_hold" and o.get("tool"):
            held[str(o["tool"])] = str(o.get("target_version") or "")
        elif o.get("status") == "failed" and "security check failed" in str(o.get("detail", "")).lower():
            held[str(o["tool"])] = str(o.get("target_version") or "")
    return held


def build_telemetry_summary(
    health: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compact zero-slowdown telemetry summary for --audit-tools and toolchain reports."""
    tel = telemetry if isinstance(telemetry, dict) else collect_antigravity_telemetry(
        [], health.get("agents_discovery"), health.get("mcp_audit"), cfg
    )
    cw, cm, st, q = tel.get("context_window") or {}, tel.get("context_mode") or {}, tel.get("static_load") or {}, tel.get("quotas") or {}
    q_vals = [float(v["remaining_pct"]) for v in q.values() if isinstance(v, dict) and isinstance(v.get("remaining_pct"), (int, float))]
    return {
        "enabled": bool(tel.get("enabled", False)),
        "model": str(tel.get("model") or ""),
        "context_pct": float(cw.get("pct") or 0.0),
        "context_total": int(cw.get("total") or 0),
        "context_limit": int(cw.get("limit") or 200000),
        "tokens_saved_cm": int(cm.get("saved_tokens") or 0),
        "cm_saved_pct": float(cm.get("saved_pct") or 0.0),
        "mcp_tokens": int(st.get("mcp_tokens") or 0),
        "anomalies_count": len(tel.get("anomalies") or []),
        "quotas_min_pct": min(q_vals) if q_vals else None,
    }


def reconcile_updater_status(
    last_bg: dict[str, Any] | None,
    local_versions: dict[str, str | None],
    dry_run: bool = False,
    remote_versions: dict[str, str | None] | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Auto-clear stale security_hold/failed entries once local installed version >= target_version."""
    if not isinstance(last_bg, dict):
        return last_bg, []
    outcomes = last_bg.get("outcomes")
    if not isinstance(outcomes, list) or not outcomes:
        return last_bg, []

    kept: list[dict[str, Any]] = []
    cleared: list[str] = []
    for o in outcomes:
        if not isinstance(o, dict):
            continue
        st = str(o.get("status") or "")
        tool = str(o.get("tool") or "")
        target_ver = str(o.get("target_version") or "")
        if st in {"security_hold", "failed"} and tool:
            base_tool = tool.split(" ", 1)[0]
            loc_ver = local_versions.get(tool) or local_versions.get(base_tool)
            is_resolved = False
            if loc_ver:
                if target_ver and target_ver != "latest" and is_version_at_least(loc_ver, target_ver):
                    is_resolved = True
                elif target_ver == "latest" and remote_versions:
                    rem_v = remote_versions.get(tool) or remote_versions.get(base_tool)
                    if rem_v and is_version_at_least(loc_ver, rem_v):
                        is_resolved = True
            if is_resolved:
                cleared.append(f"{tool} ({loc_ver} >= {target_ver})")
                continue
        kept.append(o)

    if not cleared:
        return last_bg, []

    updated = {
        **last_bg,
        "outcomes": kept,
        "reconciled_at": datetime.now(timezone.utc).isoformat(),
    }
    if not dry_run:
        with WorkspaceLock("updater", lock_dir=CACHE_DIR) as lock:
            if lock.acquired:
                try:
                    atomic_write(UPDATER_STATUS_PATH, json.dumps(updated, indent=2) + "\n", private=True)
                except OSError:
                    pass
    return updated, cleared


def check_global_toolchain(
    cfg: dict[str, Any],
    clean_caches: bool,
    check_updates: bool,
    force_update_refresh: bool,
    auto_update: bool,
    auto_install_missing: bool,
    dry_run: bool,
) -> dict[str, Any]:
    bins_to_check = [
        "python3", "pipx", "uv", "node", "npm", "npx", "git",
        "graphify", "agy", "agy-sync", "cargo", "rustc", "rustup",
        "rg", "fd", "sqlite3", "fuser", "lsof", "notify-send", "adb",
    ]
    if IS_WINDOWS:
        bins_to_check.extend(["winget", "pwsh"])

    def _resolve_bin(name: str) -> str | None:
        found = shutil.which(name)
        if found and IS_WINDOWS and is_windows_store_stub(found):
            found = None
        if not found and name == "python3":
            py_alt = shutil.which("python")
            if py_alt and not (IS_WINDOWS and is_windows_store_stub(py_alt)):
                found = py_alt
        if not found and name == "fd":
            found = shutil.which("fdfind")
        return found

    binaries_detail: dict[str, dict[str, Any]] = {}
    for b in bins_to_check:
        found = _resolve_bin(b)
        if found:
            try:
                res = str(Path(found).resolve())
            except OSError:
                res = found
            binaries_detail[b] = {"path": found, "resolved": res, "origin": classify_binary_origin(res)}
        else:
            binaries_detail[b] = {"path": None, "resolved": None, "origin": "missing"}

    health: dict[str, Any] = {
        "graphify_ok": False,
        "graphify_bin": binaries_detail["graphify"]["path"],
        "graphify_version": None,
        "graphify_warning": None,
        "agy_fast_ok": None,
        "agy_fast_path": None,
        "agy_fast_version": None,
        "rustup_update_available": False,
        "skills_count": 0,
        "skills_dirs": [],
        "skills_audit": {},
        "skill_packs": {},
        "untracked_skills": [],
        "unslop_detector_ok": find_unslop_detector() is not None,
        "important_dirs": [],
        "binaries": binaries_detail,
        "github_updates": {},
        "bg_update_launched": [],
        "security_holds": [],
        "reconciled_tools": [],
        "last_bg_update": None,
        "tmp_caches_cleaned": 0,
        "mcp_audit": {},
        "storage_breakdown": {},
        "github_rate_limit": {},
        "health_breakdown": [],
        "toolchain_health_score": 100,
        "agents_discovery": {},
        "install_parity": {},
    }

    if UPDATER_STATUS_PATH.is_file():
        try:
            health["last_bg_update"] = json.loads(UPDATER_STATUS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass

    skill_packs_cfg = _normalize_skill_packs_cfg(cfg.get("skill_packs"))

    def _probe_graphify() -> tuple[bool, str | None, str | None]:
        gbin = binaries_detail["graphify"]["path"]
        if not gbin:
            return False, None, None
        rc_v, out_v, err_v = run_cmd([gbin, "--version"], timeout_s=8)
        ver = None
        warn = None
        combined = f"{out_v}\n{err_v}"
        if rc_v == 0:
            sv = parse_semver(combined)
            if sv:
                ver = f"{sv[0]}.{sv[1]}.{sv[2]}"
        else:
            rc_h, out_h, err_h = run_cmd([gbin, "--help"], timeout_s=8)
            rc_v = rc_h
            combined = f"{out_h}\n{err_h}"
        for line in combined.splitlines():
            if "warning:" in line.lower():
                warn = line.strip()[:160]
                break
        return rc_v == 0, ver, warn

    def _probe_agy_fast() -> tuple[bool | None, str | None, str | None]:
        agy_installer = HOME / ".gemini" / "config" / "plugins" / "agy-fast" / "scripts" / "install.mjs"
        if not (agy_installer.is_file() and binaries_detail["node"]["path"]):
            return None, None, None
        rc, out, _ = run_cmd(["node", str(agy_installer), "doctor", "--json"], timeout_s=15)
        ver = None
        if out.strip():
            try:
                doc = json.loads(out)
                ver = doc.get("version") or doc.get("pluginVersion")
            except Exception:
                pass
        return rc == 0, str(agy_installer), str(ver) if ver else None

    def _probe_rustup() -> bool:
        rbin = binaries_detail["rustup"]["path"]
        if not (rbin and check_updates):
            return False
        rc, out, _ = run_cmd([rbin, "check"], timeout_s=10)
        return rc == 0 and "update available" in out.lower()

    def _probe_node_runtime() -> dict[str, Any]:
        nbin = binaries_detail["node"]["path"]
        npm_bin = binaries_detail["npm"]["path"]
        info: dict[str, Any] = {
            "version": None,
            "sqlite_ok": False,
            "npm_version": None,
            "npm_latest": None,
            "npm_update_available": False,
        }
        if nbin:
            ver = _probe_cli_version(nbin)
            info["version"] = ver
            sv = parse_semver(ver)
            if sv is not None:
                info["sqlite_ok"] = (sv[0], sv[1]) >= (22, 5)
        if npm_bin:
            nver = _probe_cli_version(npm_bin)
            info["npm_version"] = nver
            if check_updates and nver:
                rc_v, out_v, _ = run_cmd([npm_bin, "view", "npm", "version"], timeout_s=8)
                if rc_v == 0 and out_v.strip():
                    rem = out_v.strip().splitlines()[-1].strip()
                    info["npm_latest"] = rem
                    info["npm_update_available"] = bool(is_newer_version(nver, rem))
        return info

    def _probe_adb() -> dict[str, Any]:
        abin = binaries_detail["adb"]["path"]
        if not abin:
            return {"installed": False, "path": None, "version": None}
        rc_a, out_a, err_a = run_cmd([abin, "version"], timeout_s=5)
        ver = None
        if rc_a == 0:
            sv = parse_semver(f"{out_a}\n{err_a}")
            ver = f"{sv[0]}.{sv[1]}.{sv[2]}" if sv else (out_a.splitlines()[0][:60] if out_a.splitlines() else None)
        return {"installed": True, "path": abin, "version": ver}

    def _probe_context_mode() -> dict[str, Any]:
        plugin_json = HOME / ".gemini" / "config" / "plugins" / "context-mode" / "plugin.json"
        db_path = HOME / ".context-mode" / "context.db"
        cm: dict[str, Any] = {
            "plugin_installed": plugin_json.is_file(),
            "plugin_version": None,
            "plugin_path": str(plugin_json),
            "db_path": str(db_path),
            "db_exists": db_path.is_file(),
            "db_size_mb": 0.0,
            "wal_size_mb": 0.0,
            "quick_check": "missing",
        }
        if plugin_json.is_file():
            try:
                pdoc = json.loads(plugin_json.read_text(encoding="utf-8"))
                if isinstance(pdoc, dict) and pdoc.get("version"):
                    cm["plugin_version"] = str(pdoc["version"])
            except Exception:
                pass
        if db_path.is_file():
            try:
                cm["db_size_mb"] = round(db_path.stat().st_size / (1024 * 1024), 2)
                wal_p = Path(f"{db_path}-wal")
                if wal_p.is_file():
                    cm["wal_size_mb"] = round(wal_p.stat().st_size / (1024 * 1024), 2)
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
                try:
                    qc = conn.execute("PRAGMA quick_check(1);").fetchone()
                    cm["quick_check"] = str(qc[0]) if qc else "unknown"
                finally:
                    conn.close()
            except Exception as exc:
                cm["quick_check"] = f"error: {type(exc).__name__}"
        return cm

    def _probe_agents_discovery() -> dict[str, Any]:
        if not bool(cfg.get("dynamic_agent_discovery", True)):
            return {"enabled": False, "agents": {}, "detected_agents": [], "detected_count": 0, "plugins": [], "skills": [], "dynamic_roots": []}
        ai = discover_coding_agents()
        inv = discover_installed_plugins_and_skills(ai)
        return {"enabled": True, **ai, **inv, "dynamic_roots": discover_dynamic_project_roots(cfg)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as tpool:
        fut_g = tpool.submit(_probe_graphify)
        fut_a = tpool.submit(_probe_agy_fast)
        fut_s = tpool.submit(audit_skills_and_plugins, skill_packs_cfg)
        fut_d = tpool.submit(audit_important_directories, cfg)
        fut_r = tpool.submit(_probe_rustup)
        fut_mcp = tpool.submit(audit_mcp_configs)
        fut_st = tpool.submit(audit_storage_breakdown)
        fut_node = tpool.submit(_probe_node_runtime)
        fut_adb = tpool.submit(_probe_adb)
        fut_cm = tpool.submit(_probe_context_mode)
        fut_agents = tpool.submit(_probe_agents_discovery)
        fut_parity = tpool.submit(audit_install_parity, APP_ROOT)
        fut_vers = {
            t: tpool.submit(_probe_cli_version, binaries_detail[t]["path"])
            for t in ("uv", "fd", "rg")
            if binaries_detail[t]["path"]
        }

        g_ok, g_ver, g_warn = fut_g.result()
        a_ok, a_path, a_ver = fut_a.result()
        skills_audit = fut_s.result()
        important_dirs = fut_d.result()
        rustup_upd = fut_r.result()
        mcp_audit = fut_mcp.result()
        storage_breakdown = fut_st.result()
        node_info = fut_node.result()
        adb_info = fut_adb.result()
        cm_info = fut_cm.result()
        health["agents_discovery"] = fut_agents.result()
        health["install_parity"] = fut_parity.result()
        cli_vers = {t: f.result() for t, f in fut_vers.items()}

    health["node_info"] = node_info
    health["adb_info"] = adb_info
    health["context_mode"] = cm_info

    agy_health = mcp_audit.setdefault("agy_fast_health", {})
    agy_health["doctor_ok"] = a_ok
    agy_health["version"] = a_ver
    agy_health["installer_path"] = a_path

    health["graphify_ok"] = g_ok
    health["graphify_version"] = g_ver
    health["graphify_warning"] = g_warn
    health["agy_fast_ok"] = a_ok
    health["agy_fast_path"] = a_path
    health["agy_fast_version"] = a_ver
    health["rustup_update_available"] = rustup_upd
    health["skills_audit"] = skills_audit
    health["skills_count"] = skills_audit["skills_count"]
    health["skills_dirs"] = skills_audit["scanned_dirs"]
    health["important_dirs"] = important_dirs
    health["mcp_audit"] = mcp_audit
    health["storage_breakdown"] = storage_breakdown

    bg_targets: list[dict[str, Any]] = []

    packs_state = load_skill_packs_state()
    installed_skills_map = skills_audit.get("skills") or {}
    mapped_skill_names: set[str] = set()
    packs_summary: dict[str, dict[str, Any]] = {}

    for pname, pcfg in skill_packs_cfg.items():
        expected = list(pcfg.get("skills") or [])
        present = [s for s in expected if s in installed_skills_map]
        missing_sk = [s for s in expected if s not in installed_skills_map]
        mapped_skill_names.update(present)

        p_st = packs_state.get(pname) if isinstance(packs_state, dict) else None
        loc_ver = str(p_st.get("installed_version")) if isinstance(p_st, dict) and p_st.get("installed_version") else None
        if not loc_ver and pname == "graphify":
            loc_ver = g_ver
        if not loc_ver:
            for s_cand in present:
                sv = installed_skills_map[s_cand].get("version") or installed_skills_map[s_cand].get("head")
                if sv:
                    loc_ver = str(sv)
                    break

        mode = str(pcfg.get("mode", "tarball_skills"))
        if mode == "local":
            default_state = "local"
        else:
            default_state = ("tracked" if mode == "reference_only" else "installed") if present else "not_installed"
        packs_summary[pname] = {
            "repo": str(pcfg.get("repo", "")),
            "subdir": str(pcfg.get("subdir", "skills")),
            "mode": mode,
            "description": str(pcfg.get("description", "")),
            "expected_count": len(expected),
            "installed_count": len(present),
            "missing_skills": missing_sk,
            "local_version": loc_ver,
            "remote_version": None,
            "update_state": default_state,
        }

    health["skill_packs"] = packs_summary
    health["untracked_skills"] = sorted(set(installed_skills_map) - mapped_skill_names)

    all_local_versions: dict[str, str | None] = {
        "graphify": g_ver,
        "agy-fast": a_ver,
        "uv": cli_vers.get("uv"),
        "fd": cli_vers.get("fd"),
        "rg": cli_vers.get("rg"),
    }
    for pname, pinfo in packs_summary.items():
        if pinfo["local_version"]:
            all_local_versions[pname] = pinfo["local_version"]
    for name, ginfo in skills_audit.get("discovered_git_repos", {}).items():
        all_local_versions.setdefault(name, ginfo.get("head") or None)

    reconciled_bg, cleared_tools = reconcile_updater_status(
        health["last_bg_update"], all_local_versions, dry_run=dry_run
    )
    health["last_bg_update"] = reconciled_bg
    health["reconciled_tools"] = cleared_tools
    held_map = _get_security_held_versions(reconciled_bg)

    if check_updates:
        repos_map = dict(cfg.get("github_repos") or {})
        local_vers = dict(all_local_versions)
        for pname, pinfo in packs_summary.items():
            if pinfo["repo"] and pinfo["mode"] != "local":
                repos_map[pname] = pinfo["repo"]
            elif pinfo["mode"] == "local":
                repos_map.pop(pname, None)
        for name, ginfo in skills_audit.get("discovered_git_repos", {}).items():
            repos_map.setdefault(name, ginfo["slug"])
        for name, iinfo in skills_audit.get("inferred_skill_repos", {}).items():
            repos_map.setdefault(name, iinfo["slug"])

        ttl = int(cfg.get("github_check_ttl_seconds", 21600))
        gh_res = check_github_updates_parallel(
            repos_to_check=repos_map,
            local_versions=local_vers,
            ttl_seconds=ttl,
            force_refresh=force_update_refresh,
            dry_run=dry_run,
        )

        rl_rem: int | None = None
        rl_reset: int | None = None
        rl_throttled = False
        for uinfo in gh_res.values():
            if uinfo.get("status") == "rate_limited":
                rl_throttled = True
            rem_v = uinfo.get("rate_limit_remaining")
            rst_v = uinfo.get("rate_limit_reset")
            if isinstance(rem_v, int) and (rl_rem is None or rem_v < rl_rem):
                rl_rem = rem_v
            if isinstance(rst_v, int) and (rl_reset is None or rst_v > rl_reset):
                rl_reset = rst_v
        if rl_rem is None and GITHUB_CACHE_PATH.is_file():
            try:
                _meta = json.loads(GITHUB_CACHE_PATH.read_text(encoding="utf-8")).get("_meta") or {}
                if isinstance(_meta.get("rate_limit_remaining"), int):
                    rl_rem = _meta["rate_limit_remaining"]
                if isinstance(_meta.get("rate_limit_reset"), (int, float)):
                    rl_reset = int(_meta["rate_limit_reset"])
            except Exception:
                pass
        health["github_rate_limit"] = {
            "remaining": rl_rem,
            "reset": rl_reset,
            "reset_iso": datetime.fromtimestamp(rl_reset, tz=timezone.utc).isoformat() if rl_reset else None,
            "throttled": rl_throttled,
        }

        for pname, pinfo in packs_summary.items():
            if pinfo["mode"] == "local":
                pinfo["update_state"] = "local"
                continue
            u = gh_res.get(pname)
            if not u:
                continue
            pinfo["remote_version"] = u.get("latest")
            if pinfo["mode"] == "reference_only" and pinfo["installed_count"] > 0 and pinfo["local_version"] is None and u.get("status") == "ok":
                u["update_state"] = "tracked"
            elif pinfo["installed_count"] > 0 and pinfo["local_version"] is None and u.get("status") == "ok":
                u["update_state"] = "needs_baseline_sync"
            elif pinfo["missing_skills"] and pinfo["installed_count"] > 0 and u.get("status") == "ok":
                u["update_state"] = "update_available"
            pinfo["update_state"] = u.get("update_state", "unknown")

        health["github_updates"] = gh_res

        if auto_update and not dry_run:
            for tool, uinfo in gh_res.items():
                ustate = uinfo.get("update_state")
                if ustate not in {"update_available", "needs_baseline_sync"}:
                    continue
                rem_ver = str(uinfo.get("latest") or "")
                if tool in held_map and (not held_map[tool] or held_map[tool] == rem_ver) and not force_update_refresh:
                    health["security_holds"].append(f"{tool} ({rem_ver})")
                    continue
                if tool == "graphify":
                    orig = binaries_detail["graphify"]["origin"]
                    if orig == "pipx":
                        bg_targets.append({"tool": "graphify", "method": "pipx_graphify", "path": "", "target_version": rem_ver})
                    elif shutil.which("uv"):
                        bg_targets.append({"tool": "graphify", "method": "uv_tool_graphify", "path": "", "target_version": rem_ver})
                elif tool == "agy-fast":
                    bg_targets.append({"tool": "agy-fast", "method": "agy_fast_update", "path": "", "target_version": rem_ver})
                elif tool in packs_summary and packs_summary[tool]["mode"] == "local":
                    continue
                elif tool in packs_summary and packs_summary[tool]["mode"] == "tarball_skills":
                    if packs_summary[tool]["installed_count"] > 0:
                        bg_targets.append(
                            {
                                "tool": tool,
                                "method": "skill_pack_tarball",
                                "repo": packs_summary[tool]["repo"],
                                "subdir": packs_summary[tool]["subdir"],
                                "skills": list(skill_packs_cfg[tool].get("skills") or []),
                                "path": "",
                                "target_version": rem_ver,
                            }
                        )
                elif tool == "uv" and binaries_detail["uv"]["origin"] == "user-local":
                    bg_targets.append({"tool": "uv", "method": "install_uv", "path": "", "target_version": rem_ver})
                elif tool == "fd" and binaries_detail["fd"]["origin"] == "user-local":
                    bg_targets.append({"tool": "fd", "method": "install_fd", "path": "", "target_version": rem_ver})
                elif tool in skills_audit.get("discovered_git_repos", {}):
                    bg_targets.append(
                        {"tool": tool, "method": "git_pull", "path": skills_audit["discovered_git_repos"][tool]["path"], "target_version": rem_ver}
                    )
            if rustup_upd:
                bg_targets.append({"tool": "rustup", "method": "rustup_update", "path": "", "target_version": "latest"})

    if auto_install_missing and not dry_run:
        queued_tools = {t["tool"] for t in bg_targets}
        if binaries_detail["uv"]["path"] is None and "uv" not in queued_tools:
            bg_targets.append({"tool": "uv (install)", "method": "install_uv", "path": "", "target_version": "latest"})
        if (binaries_detail["fd"]["path"] is None or (shutil.which("fd") is None and shutil.which("fdfind") is not None)) and "fd" not in queued_tools:
            bg_targets.append({"tool": "fd (install)", "method": "install_fd", "path": "", "target_version": "latest"})

    if bg_targets and spawn_background_updater(bg_targets, dry_run=dry_run):
        health["bg_update_launched"] = [t["tool"] for t in bg_targets]

    if clean_caches and not dry_run:
        tmp_root = Path(tempfile.gettempdir())
        for p in tmp_root.glob("*_pytest_cache"):
            if p.is_symlink() or not p.is_dir() or is_sanctuary_path(p):
                continue
            try:
                if not is_owned_by_current_user(p):
                    continue
                shutil.rmtree(p)
                health["tmp_caches_cleaned"] += 1
            except OSError:
                pass

    tc_score, tc_breakdown = compute_health_breakdown(health, results=None)
    health["toolchain_health_score"] = tc_score
    health["health_breakdown"] = tc_breakdown
    try:
        health["telemetry_summary"] = build_telemetry_summary(health, cfg)
    except Exception:
        health["telemetry_summary"] = {"enabled": False, "anomalies_count": 0, "tokens_saved_cm": 0}
    return health
