"""agy_sync.radar — 0-token Contextual GitHub Discovery Engine (read-only, inspect-first)."""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .agent_discovery import (
    canonicalize_tool_name,
    discover_coding_agents,
    discover_installed_plugins_and_skills,
)
from .config import (
    DEFAULT_GITHUB_REPOS,
    DEFAULT_SKILL_PACKS,
    RADAR_CACHE_PATH,
    RADAR_I18N_CACHE_PATH,
    _github_headers,
    atomic_write,
)
from .credentials_bridge import resolve_github_token_in_memory
from .platform_compat import IS_LINUX, IS_MACOS, IS_WINDOWS
from .radar_i18n import (
    RADAR_I18N_TIMEOUT_S,
    RADAR_I18N_TTL_S,
    RADAR_I18N_URL,
    _build_mini_desc,
    _clean_desc_prose,
    _fetch_fr_translation,
    _is_non_latin_letter,
    _load_radar_i18n_cache,
    _local_fr_fallback,
    _prefer_latin_segment,
    _sanitize_text,
    _trim_word_boundary,
    translate_radar_descriptions_fr,
)
from .updater import _NoAuthCrossHostRedirectHandler, _is_allowed_github_url

RADAR_SEARCH_URL = "https://api.github.com/search/repositories"
RADAR_CACHE_SCHEMA = "9.0"
RADAR_PER_PAGE = 10
RADAR_TIMEOUT_S = 6.0
MAX_SEEN_REPOS = 500
MAX_RADAR_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_CACHED_RECOMMENDATIONS = 50
RADAR_CATEGORIES = frozenset({"Antigravity Plugin", "Antigravity Skill", "Agent Skill", "MCP Server", "Dev CLI"})

_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_WORD_SPLIT_RE = re.compile(r"[^a-z0-9+#-]+")

_ALLOWED_STACK_TOKENS = frozenset({
    "antigravity", "claude-code", "codex", "gemini-cli", "cursor", "windsurf",
    "opencode", "mcp", "python", "fastapi", "flask", "django", "rust",
    "typescript", "javascript", "nodejs", "kotlin", "java", "android", "adb",
    "go", "cpp", "sqlite", "linux", "windows", "bash", "powershell", "docker",
    "react", "vue", "svelte", "tailwind", "web-ui",
})

_BLOCKED_DOMAIN_TOKENS = frozenset({
    "travel", "flight", "flights", "hotel", "hotels", "cad", "cae",
    "salesforce", "sfdx", "proxy-list", "claymation", "drawing", "crypto",
    "trading", "tiktok", "instagram", "creatorhub", "facebook", "snapchat",
    "twitter", "douyin", "xiaohongshu", "onlyfans", "linkedin-scraper",
    "x-scraper",
})

_NON_LINUX_MARKERS = (
    "windows studio", "windows-only", "windows only", "-windows", "_windows",
    "auto-resume-windows", "win32-only", "for windows", "windows app",
    "windows desktop", "powershell only", "swift-only", "xcode",
    "macos-only", "macos only", "ios-only", "ios only",
)
_NON_WINDOWS_MARKERS = (
    "linux-only", "linux only", "macos-only", "macos only",
    "ios-only", "ios only", "apt-get only", "systemd-only",
    "wayland-only", "x11-only",
)
_NON_MACOS_MARKERS = (
    "windows-only", "windows only", "linux-only", "linux only",
    "apt-get only", "systemd-only",
)

_NOISE_NAME_PREFIXES = ("awesome-", "awesome_", "demo-", "example-", "sample-", "template-")
_NOISE_NAME_SUFFIXES = ("-demo", "_demo", "-example", "-examples", "-sample", "-template", "-awesome", "-list", "-lists", "-collection", "-bookmarks")
_NOISE_TOPICS = frozenset({"awesome", "awesome-list", "curated-list", "cheatsheet", "demo", "playground", "tutorial", "boilerplate"})
_NOISE_DESC_MARKERS = ("curated list", "awesome list", "list of ", "collection of awesome", "demo repository", "demo repo", "example repo")


def _is_noise_or_curated_repo(name_low: str, desc_low: str, topics_set: set[str]) -> bool:
    if name_low.startswith(_NOISE_NAME_PREFIXES) or name_low.endswith(_NOISE_NAME_SUFFIXES):
        return True
    if topics_set & _NOISE_TOPICS:
        return True
    return any(m in desc_low for m in _NOISE_DESC_MARKERS)


_EXPLICIT_AG_TOPICS = frozenset({"antigravity-plugin", "antigravity-skill", "gemini-cli", "agent-skills", "claude-code", "codex"})

_DEV_WORKFLOW_SIGNALS = _ALLOWED_STACK_TOKENS | frozenset({
    "cli", "devtools", "developer-tools", "workflow", "linter", "formatter",
    "debugger", "profiler", "testing", "test", "ci", "cd", "git", "github",
    "ide", "editor", "lsp", "ast", "compiler", "build", "terminal", "shell",
    "sdk", "api", "agent", "coding-agent", "skill", "agent-skill", "agent-skills",
    "plugin", "extension", "mcp-server", "model-context-protocol", "gemini-cli",
    "code-review", "static-analysis", "security", "devops", "automation",
    "database", "sql", "benchmark",
})

_SIGNAL_ALIASES: dict[str, str] = {
    "mcp-server": "mcp",
    "model-context-protocol": "mcp",
    "shell": "bash",
    "c++": "cpp",
    "developer-tools": "devtools",
}

_LANG_QUERY_MAP: dict[str, str] = {
    "python": "python", "rust": "rust", "typescript": "typescript",
    "javascript": "javascript", "kotlin": "kotlin", "java": "java",
    "go": "go", "bash": "shell", "cpp": "c++",
}

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python", ".rs": "rust", ".ts": "typescript", ".tsx": "typescript",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".kt": "kotlin", ".kts": "kotlin", ".java": "java", ".go": "go",
    ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".h": "cpp", ".hpp": "cpp",
    ".sql": "sqlite",
}

_DEP_TO_STACK: dict[str, str] = {
    "fastapi": "fastapi", "uvicorn": "fastapi", "starlette": "fastapi",
    "flask": "flask", "django": "django",
    "sqlite3": "sqlite", "aiosqlite": "sqlite", "sqlalchemy": "sqlite",
    "rusqlite": "sqlite", "better-sqlite3": "sqlite",
    "react": "react", "next": "react", "vue": "vue", "nuxt": "vue",
    "svelte": "svelte", "tailwindcss": "tailwind", "mcp": "mcp", "fastmcp": "mcp",
}

_OSI_LICENSES = frozenset({
    "mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "mpl-2.0",
    "gpl-2.0", "gpl-3.0", "lgpl-2.1", "lgpl-3.0", "agpl-3.0", "unlicense",
    "0bsd", "cc0-1.0", "artistic-2.0", "epl-2.0", "bsl-1.0",
})

_MCP_CANDIDATE_TOKENS = (
    "sqlite", "android", "adb", "linux", "python", "rust",
    "fastapi", "docker", "nodejs", "typescript", "web-ui", "bash",
)

_MARKER_TO_STACK: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("pyproject.toml", ("python",)),
    ("requirements.txt", ("python",)),
    ("Cargo.toml", ("rust",)),
    ("tsconfig.json", ("typescript",)),
    ("package.json", ("javascript",)),
    ("go.mod", ("go",)),
    ("build.gradle", ("android", "kotlin")),
    ("build.gradle.kts", ("android", "kotlin")),
    ("AndroidManifest.xml", ("android", "kotlin")),
    ("Dockerfile", ("docker",)),
)


def _parse_int_header(headers: Any, key: str) -> int | None:
    if headers is None:
        return None
    try:
        raw = headers.get(key)
        return int(raw) if raw is not None else None
    except (ValueError, TypeError):
        return None


def _add_slug(target: set[str], raw: Any) -> None:
    if not isinstance(raw, str):
        return
    slug = raw.strip().lower()
    if slug.endswith(".git"):
        slug = slug[:-4]
    if _SAFE_SLUG_RE.match(slug):
        target.add(slug)


def _collect_installed_sets(
    toolchain: dict[str, Any] | None,
    cfg: dict[str, Any] | None,
) -> tuple[set[str], set[str]]:
    installed_repos: set[str] = set()
    installed_names: set[str] = set()

    def _add_name(raw: Any) -> None:
        if isinstance(raw, str) and raw.strip():
            installed_names.add(raw.strip().lower())

    def _collect_mapping(mapping: Any, slug_key: str | None = None) -> None:
        if not isinstance(mapping, dict):
            return
        for k, v in mapping.items():
            _add_name(k)
            if slug_key and isinstance(v, dict):
                _add_slug(installed_repos, v.get(slug_key))

    for key, slug in DEFAULT_GITHUB_REPOS.items():
        _add_slug(installed_repos, slug)
        _add_name(key)
    _collect_mapping(DEFAULT_SKILL_PACKS, "repo")

    if isinstance(cfg, dict):
        cfg_repos = cfg.get("github_repos")
        if isinstance(cfg_repos, dict):
            for k, v in cfg_repos.items():
                _add_slug(installed_repos, v)
                _add_name(k)
        _collect_mapping(cfg.get("skill_packs"), "repo")

    if isinstance(toolchain, dict):
        _collect_mapping(toolchain.get("github_updates"), "slug")
        _collect_mapping(toolchain.get("skill_packs"), "repo")
        sa = toolchain.get("skills_audit")
        if isinstance(sa, dict):
            _collect_mapping(sa.get("discovered_git_repos"), "slug")
            _collect_mapping(sa.get("inferred_skill_repos"), "slug")
            if isinstance(sa.get("skills"), dict):
                for sk in sa["skills"]:
                    _add_name(sk)
            plugins = sa.get("plugins")
            if isinstance(plugins, dict):
                for pk, pv in plugins.items():
                    _add_name(pk)
                    if isinstance(pv, dict):
                        _add_name(pv.get("name"))
            elif isinstance(plugins, list):
                for pv in plugins:
                    _add_name(pv.get("name") if isinstance(pv, dict) else pv)
        bins = toolchain.get("binaries")
        if isinstance(bins, dict):
            for bname, binfo in bins.items():
                if isinstance(binfo, dict) and binfo.get("path"):
                    installed_names.add(str(bname).strip().lower())
        cm = toolchain.get("context_mode")
        if isinstance(cm, dict) and cm.get("plugin_installed"):
            installed_names.update(("context-mode", "antigravity-plugin-context-mode"))
        ad = toolchain.get("agents_discovery")
    elif not isinstance(cfg, dict) or cfg.get("dynamic_agent_discovery", True):
        try:
            ad = discover_installed_plugins_and_skills(discover_coding_agents())
        except Exception:
            ad = None
    else:
        ad = None

    if isinstance(ad, dict):
        for slug in ad.get("installed_slugs") or []:
            _add_slug(installed_repos, slug)
        for nm in ad.get("installed_names") or []:
            _add_name(nm)
        for key in ("plugins", "skills"):
            for entry in ad.get(key) or []:
                if isinstance(entry, dict):
                    _add_name(entry.get("name"))

    for slug in installed_repos:
        _, repo_part = slug.split("/", 1)
        if repo_part:
            installed_names.add(repo_part)

    for nm in list(installed_names):
        canon = canonicalize_tool_name(nm)
        if len(canon) >= 4:
            installed_names.add(canon)

    return installed_repos, installed_names


def extract_workspace_profile(
    results: list[dict[str, Any]],
    toolchain: dict[str, Any],
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract an anonymized, allowlist-filtered tech-stack profile + local dedup sets."""
    stack_scores: dict[str, int] = {"antigravity": 10, "mcp": 8}
    lang_scores: dict[str, int] = {}

    if IS_WINDOWS:
        stack_scores["windows"] = 4
        stack_scores["powershell"] = 2
    elif IS_LINUX:
        stack_scores["linux"] = 4
        stack_scores["bash"] = 2

    def _bump(tok: str, weight: int) -> None:
        if tok in _ALLOWED_STACK_TOKENS and weight > 0:
            stack_scores[tok] = stack_scores.get(tok, 0) + weight

    for proj in results:
        if not isinstance(proj, dict):
            continue

        lang_counts = proj.get("lang_counts")
        if isinstance(lang_counts, dict) and lang_counts:
            for ext, raw_cnt in lang_counts.items():
                if not isinstance(ext, str):
                    continue
                mapped = _EXT_TO_LANG.get(ext.lower())
                if not mapped:
                    continue
                try:
                    cnt = max(1, int(raw_cnt))
                except (TypeError, ValueError):
                    cnt = 1
                weight = 1 + int(math.log2(cnt + 1))
                if mapped in _LANG_QUERY_MAP:
                    lang_scores[mapped] = lang_scores.get(mapped, 0) + weight
                _bump(mapped, weight)
        else:
            raw_path = proj.get("path")
            if isinstance(raw_path, str) and raw_path:
                pdir = Path(raw_path)
                if pdir.is_dir():
                    for marker_name, tokens in _MARKER_TO_STACK:
                        if (pdir / marker_name).exists():
                            for tok in tokens:
                                if tok in _LANG_QUERY_MAP:
                                    lang_scores[tok] = lang_scores.get(tok, 0) + 2
                                _bump(tok, 2)

        top_deps = proj.get("top_deps")
        if isinstance(top_deps, (list, tuple)):
            for dep in top_deps:
                dep_name = dep[0] if isinstance(dep, (list, tuple)) and dep else dep
                if not isinstance(dep_name, str):
                    continue
                norm = dep_name.strip().lower().lstrip("@")
                root_tok = re.split(r"[./]", norm, maxsplit=1)[0]
                mapped_dep = _DEP_TO_STACK.get(norm) or _DEP_TO_STACK.get(root_tok)
                if mapped_dep:
                    _bump(mapped_dep, 3)

        ui_matched_web = False
        ui_fws = proj.get("ui_frameworks")
        if isinstance(ui_fws, (list, tuple)):
            for fw in ui_fws:
                if not isinstance(fw, str):
                    continue
                fl = fw.lower()
                if "react" in fl or "next" in fl:
                    _bump("react", 3)
                    ui_matched_web = True
                if "vue" in fl or "nuxt" in fl:
                    _bump("vue", 3)
                    ui_matched_web = True
                if "svelte" in fl:
                    _bump("svelte", 3)
                    ui_matched_web = True
                if "tailwind" in fl:
                    _bump("tailwind", 3)
                    ui_matched_web = True
                if "compose" in fl or "android" in fl:
                    _bump("android", 3)
                if "kotlin" in fl:
                    _bump("kotlin", 3)
        try:
            ui_files_cnt = int(proj.get("ui_files") or 0)
        except (TypeError, ValueError):
            ui_files_cnt = 0
        if ui_files_cnt > 0 or ui_matched_web:
            _bump("web-ui", 3)

        try:
            dbs_cnt = int(proj.get("dbs_count") or 0)
        except (TypeError, ValueError):
            dbs_cnt = 0
        if dbs_cnt > 0:
            _bump("sqlite", 3)

        rec_skills = proj.get("recommended_skills")
        if isinstance(rec_skills, (list, tuple)):
            sk_low = {str(s).strip().lower() for s in rec_skills if s}
            if "wrappli" in sk_low or "android-cli" in sk_low:
                _bump("android", 3)
            if "frontend-ui-engineering" in sk_low:
                _bump("web-ui", 2)

    if isinstance(toolchain, dict):
        adb_info = toolchain.get("adb_info")
        if isinstance(adb_info, dict) and (adb_info.get("installed") or adb_info.get("path") or adb_info.get("version")):
            _bump("android", 5)
            _bump("adb", 4)

        node_info = toolchain.get("node_info")
        if isinstance(node_info, dict):
            if node_info.get("version"):
                _bump("nodejs", 3)
            if node_info.get("sqlite_ok"):
                _bump("sqlite", 2)

        cm_info = toolchain.get("context_mode")
        if isinstance(cm_info, dict) and (cm_info.get("plugin_installed") or cm_info.get("db_exists")):
            _bump("sqlite", 3)
            _bump("mcp", 4)

        mcp_audit = toolchain.get("mcp_audit")
        if isinstance(mcp_audit, dict):
            mcp_status = str(mcp_audit.get("status") or "").upper()
            if mcp_status not in {"", "MISSING", "UNKNOWN"}:
                _bump("mcp", 4)

        bins = toolchain.get("binaries")
        if isinstance(bins, dict):
            if (bins.get("cargo") or {}).get("path") or (bins.get("rustc") or {}).get("path"):
                _bump("rust", 3)
            if (bins.get("uv") or {}).get("path") or (bins.get("python3") or {}).get("path"):
                _bump("python", 2)

        if toolchain.get("agy_fast_ok") or toolchain.get("graphify_ok") or int(toolchain.get("skills_count") or 0) > 0:
            _bump("antigravity", 5)

    top_languages = [
        lang
        for lang, _ in sorted(lang_scores.items(), key=lambda kv: (-kv[1], kv[0]))
        if lang in _LANG_QUERY_MAP
    ]
    stack_keywords = [
        tok
        for tok, _ in sorted(stack_scores.items(), key=lambda kv: (-kv[1], kv[0]))
        if tok in _ALLOWED_STACK_TOKENS
    ]
    mcp_focus = [tok for tok in stack_keywords if tok in _MCP_CANDIDATE_TOKENS][:3]
    if not mcp_focus:
        mcp_focus = ["sqlite", "windows" if IS_WINDOWS else "linux", "python"]

    installed_repos, installed_names = _collect_installed_sets(toolchain, cfg)

    profile_sig_payload = {
        "top_languages": top_languages[:4],
        "stack_keywords": stack_keywords[:10],
    }
    profile_hash = hashlib.sha256(
        json.dumps(profile_sig_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "top_languages": top_languages,
        "stack_keywords": stack_keywords,
        "mcp_focus_keywords": mcp_focus,
        "installed_repos": sorted(installed_repos),
        "installed_names": sorted(installed_names),
        "profile_hash": profile_hash,
    }


def _build_radar_queries(
    profile: dict[str, Any],
    now_dt: datetime,
    category: str = "all",
    ecosystems: list[str] | None = None,
    min_stars: int = 5,
) -> list[tuple[str, str]]:
    """Build up to 4 privacy-safe GitHub Search API queries using allowlisted tokens only."""
    raw_mcp = profile.get("mcp_focus_keywords") or []
    mcp_kws = [
        str(tok).lower()
        for tok in raw_mcp
        if isinstance(tok, str) and tok.lower() in _ALLOWED_STACK_TOKENS
    ][:3]
    if not mcp_kws:
        mcp_kws = ["sqlite", "windows" if IS_WINDOWS else "linux", "python"]
    mcp_clause = mcp_kws[0] if len(mcp_kws) == 1 else f"({' OR '.join(mcp_kws)})"

    raw_langs = profile.get("top_languages") or []
    top_langs = [
        str(tok).lower()
        for tok in raw_langs
        if isinstance(tok, str) and tok.lower() in _LANG_QUERY_MAP
    ][:2]
    if not top_langs:
        top_langs = ["python", "rust"]
    primary_lang = _LANG_QUERY_MAP[top_langs[0]]
    since_date = (now_dt - timedelta(days=365)).strftime("%Y-%m-%d")
    sf = max(5, int(min_stars))

    cat_norm = str(category or "all").strip()
    if cat_norm == "Antigravity Plugin":
        return [
            ("ag_plugin_topic", f"topic:antigravity-plugin stars:>={sf} archived:false"),
            ("ag_plugin_kw", f"(antigravity OR gemini-cli) plugin stars:>={sf} archived:false"),
            ("antigravity_eco", f"antigravity in:topics,name,description stars:>={sf} archived:false"),
        ]
    if cat_norm == "Antigravity Skill":
        return [
            ("ag_skill_topic", f"topic:antigravity-skill stars:>={sf} archived:false"),
            ("ag_skill_kw", f"(antigravity OR gemini-cli) skill SKILL.md stars:>={sf} archived:false"),
            ("antigravity_gemini_ext", f"(antigravity OR gemini-cli) (extension OR skill) stars:>={sf} archived:false"),
        ]
    if cat_norm == "Agent Skill":
        return [
            ("multi_coder_skills", f"topic:agent-skills stars:>={sf} archived:false"),
            ("cc_codex_skills", f"(topic:claude-code OR topic:codex) skill stars:>={sf} archived:false"),
            ("skill_md_agents", f"SKILL.md (claude OR codex OR gemini) stars:>={sf} archived:false"),
        ]
    if cat_norm == "MCP Server":
        return [
            ("mcp_stack", f"topic:mcp-server {mcp_clause} stars:>={max(sf, 10)} archived:false"),
            ("mcp_recent", f"topic:mcp-server pushed:>{since_date} stars:>={max(sf, 20)} archived:false"),
            ("mcp_lang", f"topic:model-context-protocol language:{primary_lang} stars:>={sf} archived:false"),
        ]
    if cat_norm == "Dev CLI":
        return [
            ("dev_cli_lang", f"topic:cli language:{primary_lang} stars:>={max(sf, 150)} pushed:>{since_date} archived:false"),
            ("dev_cli_rust", f"topic:cli language:rust stars:>={max(sf, 150)} pushed:>{since_date} archived:false"),
            ("dev_cli_devtools", f"topic:devtools (cli OR terminal) pushed:>{since_date} stars:>={max(sf, 100)} archived:false"),
        ]

    eco_set = {str(e).strip().lower() for e in (ecosystems or ["antigravity", "claude-code", "codex", "mcp", "dev-cli"]) if isinstance(e, str)}
    queries: list[tuple[str, str]] = []
    if "antigravity" in eco_set:
        queries.append(("antigravity_eco", f"(topic:antigravity-plugin OR topic:antigravity-skill OR (antigravity (plugin OR skill))) stars:>={sf} archived:false"))
    if eco_set & {"claude-code", "codex", "gemini-cli", "cursor", "windsurf", "opencode"}:
        queries.append(("multi_coder_skills", f'(topic:claude-code OR topic:codex OR topic:agent-skills OR ("claude code" OR "gemini-cli" OR codex) (skill OR plugin)) stars:>={max(sf, 10)} archived:false'))
    if "mcp" in eco_set:
        queries.append(("mcp_stack", f"topic:mcp-server {mcp_clause} stars:>={max(sf, 15)} pushed:>{since_date} archived:false"))
    if "dev-cli" in eco_set:
        queries.append(("dev_cli_lang", f"topic:cli language:{primary_lang} stars:>={max(sf, 150)} pushed:>{since_date} archived:false"))
    return queries[:4] or [
        ("antigravity_eco", f"antigravity (plugin OR skill) stars:>={sf} archived:false"),
        ("mcp_stack", f"topic:mcp-server {mcp_clause} stars:>={max(sf, 15)} archived:false"),
    ]


def _fetch_search_query(
    query_id: str,
    query_str: str,
    headers: dict[str, str],
    rate_limit_abort: threading.Event,
    timeout_s: float = RADAR_TIMEOUT_S,
) -> dict[str, Any]:
    if rate_limit_abort.is_set():
        return {
            "id": query_id,
            "query": query_str,
            "status": "rate_limited",
            "items": [],
            "error": "skipped (quota guard)",
            "rate_limit_remaining": 0,
            "rate_limit_reset": None,
        }

    qs = urllib.parse.urlencode({"q": query_str, "sort": "updated", "per_page": str(RADAR_PER_PAGE)})
    url = f"{RADAR_SEARCH_URL}?{qs}"
    if not _is_allowed_github_url(url):
        return {
            "id": query_id,
            "query": query_str,
            "status": "error",
            "items": [],
            "error": "disallowed_host",
            "rate_limit_remaining": None,
            "rate_limit_reset": None,
        }

    opener = urllib.request.build_opener(_NoAuthCrossHostRedirectHandler())
    req = urllib.request.Request(url, headers=headers)
    rl_remaining: int | None = None
    rl_reset: int | None = None
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            rl_remaining = _parse_int_header(resp.headers, "X-RateLimit-Remaining")
            rl_reset = _parse_int_header(resp.headers, "X-RateLimit-Reset")
            if rl_remaining is not None and rl_remaining <= 1:
                rate_limit_abort.set()
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RADAR_RESPONSE_BYTES:
                    return {
                        "id": query_id,
                        "query": query_str,
                        "status": "error",
                        "items": [],
                        "error": "response_too_large",
                        "rate_limit_remaining": rl_remaining,
                        "rate_limit_reset": rl_reset,
                    }
                chunks.append(chunk)
            payload = json.loads(b"".join(chunks).decode("utf-8"))
            items = payload.get("items") if isinstance(payload, dict) else None
            if not isinstance(items, list):
                return {
                    "id": query_id,
                    "query": query_str,
                    "status": "error",
                    "items": [],
                    "error": "invalid_payload",
                    "rate_limit_remaining": rl_remaining,
                    "rate_limit_reset": rl_reset,
                }
            return {
                "id": query_id,
                "query": query_str,
                "status": "ok",
                "items": items,
                "error": None,
                "rate_limit_remaining": rl_remaining,
                "rate_limit_reset": rl_reset,
            }
    except urllib.error.HTTPError as exc:
        rl_remaining = _parse_int_header(exc.headers, "X-RateLimit-Remaining")
        rl_reset = _parse_int_header(exc.headers, "X-RateLimit-Reset")
        if exc.code == 429 or (exc.code == 403 and (rl_remaining == 0 or rl_remaining is None)):
            rate_limit_abort.set()
            return {
                "id": query_id,
                "query": query_str,
                "status": "rate_limited",
                "items": [],
                "error": f"HTTP {exc.code}",
                "rate_limit_remaining": 0,
                "rate_limit_reset": rl_reset,
            }
        return {
            "id": query_id,
            "query": query_str,
            "status": "error",
            "items": [],
            "error": f"HTTP {exc.code}",
            "rate_limit_remaining": rl_remaining,
            "rate_limit_reset": rl_reset,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "id": query_id,
            "query": query_str,
            "status": "offline",
            "items": [],
            "error": type(exc).__name__,
            "rate_limit_remaining": rl_remaining,
            "rate_limit_reset": rl_reset,
        }
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        return {
            "id": query_id,
            "query": query_str,
            "status": "error",
            "items": [],
            "error": type(exc).__name__,
            "rate_limit_remaining": rl_remaining,
            "rate_limit_reset": rl_reset,
        }


def _classify_category(
    topics: set[str],
    name_low: str,
    desc_low: str,
    query_ids: set[str],
) -> str:
    combined = f"{name_low} {desc_low}"
    if "antigravity-skill" in topics or ("antigravity" in combined and "skill" in combined):
        return "Antigravity Skill"
    if (
        "antigravity-plugin" in topics
        or ("antigravity" in combined and ("plugin" in combined or "extension" in combined))
        or "gemini-cli" in combined
    ):
        return "Antigravity Plugin"
    if (
        topics & {"agent-skills", "agent-skill", "claude-code", "codex"}
        or ("multi_coder_skills" in query_ids and ("skill" in combined or "plugin" in combined))
    ):
        return "Agent Skill"
    if "mcp-server" in topics or "mcp" in topics or "model-context-protocol" in topics or "mcp_stack" in query_ids:
        return "MCP Server"
    return "Dev CLI"


def _classify_install_strategy(
    category: str,
    topics: set[str],
    lang_low: str,
    all_tokens: set[str],
    name_low: str = "",
    desc_low: str = "",
) -> str:
    if _is_noise_or_curated_repo(name_low, desc_low, topics) or bool(
        all_tokens & {"awesome", "curated", "cheatsheet", "demo", "template", "tutorial"}
    ):
        return "manual_only"
    if category == "Antigravity Skill" or "antigravity-skill" in topics:
        return "antigravity_skill"
    if category == "Agent Skill" or bool(topics & {"agent-skills", "agent-skill", "claude-code-skill", "codex-skill"}):
        return "agent_skill"
    if category == "Antigravity Plugin" or "antigravity-plugin" in topics:
        if "antigravity-plugin" in topics or lang_low in {"typescript", "javascript", "python", "rust", "go"}:
            return "antigravity_plugin"
        return "manual_only"
    if category == "MCP Server" or bool(topics & {"mcp-server", "model-context-protocol"}):
        return "mcp_server"
    if category == "Dev CLI" and (
        lang_low in {"python", "rust", "go", "typescript", "javascript", "c", "c++", "zig"}
        or bool(all_tokens & {"cli", "devtools", "terminal", "linter", "formatter", "tool"})
    ):
        return "cli_binary"
    return "manual_only"


def _build_install_hint(category: str, html_url: str, lang_low: str) -> str:
    if category == "Antigravity Plugin":
        return f"Inspect first: {html_url} (verify manifest/permissions before adding to Plugins Manager)"
    if category == "Antigravity Skill":
        return f"Inspect first: {html_url} (review SKILL.md, then clone manually into ~/.gemini/config/skills/)"
    if category == "Agent Skill":
        return f"Inspect first: {html_url} (review SKILL.md; 1-click install to ~/.gemini/config/skills/ + optional agent mirrors)"
    if category == "MCP Server":
        return f"Inspect first: {html_url} (review transport/tools, then register manually in mcp_config.json)"
    if lang_low == "python":
        return f"Inspect first: {html_url} (manual install: uv tool install git+{html_url}.git)"
    if lang_low == "rust":
        return f"Inspect first: {html_url} (manual install: cargo install --git {html_url})"
    return f"Inspect first: {html_url} (check GitHub Releases before manual install)"


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _score_and_normalize_item(
    item: dict[str, Any],
    query_ids: set[str],
    stack_set: set[str],
    now_dt: datetime,
    custom_blocked: set[str] | None = None,
) -> dict[str, Any] | None:
    full_name = str(item.get("full_name") or "").strip()
    if not _SAFE_SLUG_RE.match(full_name):
        return None
    name = str(item.get("name") or full_name.split("/", 1)[1]).strip()

    raw_url = str(item.get("html_url") or "").strip()
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme.lower() == "https" and (parsed.hostname or "").lower() == "github.com":
        html_url = raw_url
    else:
        html_url = f"https://github.com/{full_name}"

    try:
        stars = max(0, int(item.get("stargazers_count") or 0))
    except (TypeError, ValueError):
        stars = 0

    raw_topics = item.get("topics")
    topics_list = (
        [str(t).strip().lower() for t in raw_topics if isinstance(t, str) and t.strip()]
        if isinstance(raw_topics, list)
        else []
    )
    topics_set = set(topics_list)

    language = str(item.get("language") or "").strip()
    lang_low = language.lower()
    if lang_low == "c++":
        lang_norm = "cpp"
    elif lang_low == "shell":
        lang_norm = "bash"
    else:
        lang_norm = lang_low

    description = _sanitize_text(item.get("description"), max_len=180)
    description_snippet = _sanitize_text(description, max_len=90)
    name_low = name.lower()
    desc_low = description.lower()

    raw_tokens = {part for part in _WORD_SPLIT_RE.split(f"{name_low} {desc_low}") if part} | topics_set
    sub_tokens = {seg for tok in raw_tokens for seg in tok.split("-") if seg}
    all_domain_tokens = raw_tokens | sub_tokens
    if _is_noise_or_curated_repo(name_low, desc_low, topics_set):
        return None
    if custom_blocked and (
        (all_domain_tokens & custom_blocked)
        or any(term in f"{name_low} {desc_low}" for term in custom_blocked)
    ):
        return None
    if all_domain_tokens & _BLOCKED_DOMAIN_TOKENS:
        return None

    candidate_tokens: set[str] = set()
    if lang_norm in _ALLOWED_STACK_TOKENS:
        candidate_tokens.add(lang_norm)
    for t in topics_set:
        if t in _ALLOWED_STACK_TOKENS:
            candidate_tokens.add(t)
        elif t == "model-context-protocol" or t == "mcp-server":
            candidate_tokens.add("mcp")
        elif t.startswith("antigravity"):
            candidate_tokens.add("antigravity")
        elif t == "shell":
            candidate_tokens.add("bash")
        elif t == "c++":
            candidate_tokens.add("cpp")
    for part in _WORD_SPLIT_RE.split(f"{name_low} {desc_low}"):
        if not part:
            continue
        if part in _ALLOWED_STACK_TOKENS:
            candidate_tokens.add(part)
        elif part == "shell":
            candidate_tokens.add("bash")
        elif part == "c++":
            candidate_tokens.add("cpp")

    dev_signals = {
        _SIGNAL_ALIASES.get(tok, tok)
        for tok in (all_domain_tokens | candidate_tokens)
        if tok in _DEV_WORKFLOW_SIGNALS
    }
    if not (topics_set & _EXPLICIT_AG_TOPICS) and len(dev_signals) < 2:
        return None

    matched_stack = sorted(candidate_tokens & stack_set)
    overlap_pts = len(matched_stack) * 10
    if "antigravity-plugin" in topics_set or "antigravity-skill" in topics_set:
        overlap_pts += 5
    overlap_score = min(40, overlap_pts)

    star_score = min(30, int(round(math.log10(max(1, stars) + 1) * 8.0)))

    pushed_at_raw = str(item.get("pushed_at") or "").strip()
    pushed_dt = _parse_iso_dt(pushed_at_raw)
    if pushed_dt is not None:
        age_days = max(0, (now_dt - pushed_dt).days)
        if age_days <= 30:
            recency_score = 20
        elif age_days <= 90:
            recency_score = 16
        elif age_days <= 180:
            recency_score = 12
        elif age_days <= 365:
            recency_score = 8
        elif age_days <= 730:
            recency_score = 3
        else:
            recency_score = 0
    else:
        recency_score = 0

    lic_obj = item.get("license")
    spdx_id = ""
    if isinstance(lic_obj, dict):
        spdx_id = str(lic_obj.get("spdx_id") or "").strip()
    spdx_low = spdx_id.lower()
    if spdx_low in _OSI_LICENSES:
        license_score = 10
    elif spdx_low and spdx_low != "noassertion":
        license_score = 3
    else:
        license_score = 0

    os_penalty = 0
    os_haystack = f"{name_low} {desc_low} {' '.join(topics_list)}"
    if IS_WINDOWS:
        if any(marker in os_haystack for marker in _NON_WINDOWS_MARKERS):
            os_penalty = 35
    elif IS_LINUX:
        if (
            "-windows" in name_low
            or "_windows" in name_low
            or "windows-only" in os_haystack
            or "windows only" in os_haystack
            or "auto-resume-windows" in os_haystack
        ) and "linux" not in os_haystack:
            return None
        if any(marker in os_haystack for marker in _NON_LINUX_MARKERS):
            os_penalty = 45
    elif IS_MACOS:
        if any(marker in os_haystack for marker in _NON_MACOS_MARKERS):
            os_penalty = 35

    relevance_score = max(0, min(100, overlap_score + star_score + recency_score + license_score - os_penalty))
    category = _classify_category(topics_set, name_low, desc_low, query_ids)
    install_strategy = _classify_install_strategy(category, topics_set, lang_low, all_domain_tokens, name_low=name_low, desc_low=desc_low)
    mini_desc = _build_mini_desc(description, category, matched_stack, language, topics_set)
    install_hint = _build_install_hint(category, html_url, lang_low)

    return {
        "full_name": full_name,
        "name": name,
        "category": category,
        "install_strategy": install_strategy,
        "relevance_score": relevance_score,
        "stars": stars,
        "language": language or None,
        "license": spdx_id if spdx_id and spdx_low != "noassertion" else None,
        "pushed_at": pushed_at_raw or None,
        "description": description,
        "description_snippet": description_snippet,
        "mini_desc": mini_desc,
        "topics": sorted(topics_set)[:8],
        "matched_stack": matched_stack,
        "html_url": html_url,
        "install_hint": install_hint,
    }


def _filter_recommendations(
    items: list[dict[str, Any]],
    installed_repos: set[str],
    installed_names: set[str],
    ignored_repos: set[str],
    max_results: int,
    balance_categories: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    installed_canon = {
        c for n in installed_names if len(c := canonicalize_tool_name(n)) >= 4
    }
    kept: list[dict[str, Any]] = []
    filtered_out = 0
    for rec in items:
        if not isinstance(rec, dict):
            filtered_out += 1
            continue
        full_low = str(rec.get("full_name") or "").strip().lower()
        name_low = str(rec.get("name") or (full_low.split("/", 1)[1] if "/" in full_low else full_low)).strip().lower()
        canon = canonicalize_tool_name(name_low)
        if not full_low or full_low in installed_repos or full_low in ignored_repos:
            filtered_out += 1
            continue
        if name_low in installed_names or name_low in ignored_repos or (len(canon) >= 4 and canon in installed_canon):
            filtered_out += 1
            continue
        kept.append(rec)

    sort_key = lambda r: (
        -int(r.get("relevance_score") or 0),
        -int(r.get("stars") or 0),
        str(r.get("full_name") or "").lower(),
    )
    kept.sort(key=sort_key)
    if not balance_categories or len(kept) <= max_results:
        return kept[:max_results], filtered_out

    groups: dict[str, list[dict[str, Any]]] = {}
    for rec in kept:
        groups.setdefault(str(rec.get("category") or "Dev CLI"), []).append(rec)
    if len(groups) < 2:
        return kept[:max_results], filtered_out

    per_cat_cap = min(max(2, math.ceil(max_results / len(groups))), max(2, max_results - len(groups) + 1))
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    for round_idx in range(per_cat_cap):
        for grp in groups.values():
            if round_idx < len(grp) and len(selected) < max_results:
                item = grp[round_idx]
                selected.append(item)
                selected_ids.add(str(item.get("full_name") or "").lower())
    if len(selected) < max_results:
        for rec in kept:
            if len(selected) >= max_results:
                break
            fn = str(rec.get("full_name") or "").lower()
            if fn not in selected_ids:
                selected.append(rec)
                selected_ids.add(fn)
    selected.sort(key=sort_key)
    return selected, filtered_out


def _load_radar_cache() -> dict[str, Any]:
    if not RADAR_CACHE_PATH.is_file():
        return {}
    try:
        loaded = json.loads(RADAR_CACHE_PATH.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _build_result_payload(
    *,
    status: str,
    cached: bool,
    stale_fallback: bool,
    notice: str | None,
    checked_at: float | None,
    profile_summary: dict[str, Any],
    recommendations: list[dict[str, Any]],
    total_filtered: int,
    queries: list[dict[str, Any]],
    rate_limit_remaining: int | None,
    rate_limit_reset: int | None,
) -> dict[str, Any]:
    return {
        "status": status,
        "cached": cached,
        "stale_fallback": stale_fallback,
        "notice": notice,
        "checked_at": checked_at,
        "checked_at_iso": (
            datetime.fromtimestamp(checked_at, tz=timezone.utc).isoformat() if checked_at else None
        ),
        "cache_path": str(RADAR_CACHE_PATH),
        "profile": profile_summary,
        "recommendations": recommendations,
        "recommendations_count": len(recommendations),
        "filtered_count": total_filtered,
        "queries": queries,
        "rate_limit": {
            "remaining": rate_limit_remaining,
            "reset": rate_limit_reset,
            "reset_iso": (
                datetime.fromtimestamp(rate_limit_reset, tz=timezone.utc).isoformat()
                if rate_limit_reset
                else None
            ),
        },
    }


def discover_github_recommendations(
    profile: dict[str, Any],
    cfg: dict[str, Any],
    force_refresh: bool = False,
    dry_run: bool = False,
    category: str = "all",
    only_new: bool = False,
) -> dict[str, Any]:
    """Run read-only, rate-limit-safe GitHub discovery with 24h private cache fallback."""
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()

    top_languages = [
        str(tok).lower()
        for tok in (profile.get("top_languages") or [])
        if isinstance(tok, str) and tok.lower() in _LANG_QUERY_MAP
    ]
    stack_keywords = [
        str(tok).lower()
        for tok in (profile.get("stack_keywords") or [])
        if isinstance(tok, str) and tok.lower() in _ALLOWED_STACK_TOKENS
    ]
    mcp_focus = [
        str(tok).lower()
        for tok in (profile.get("mcp_focus_keywords") or [])
        if isinstance(tok, str) and tok.lower() in _ALLOWED_STACK_TOKENS
    ]
    profile_hash = str(profile.get("profile_hash") or "").strip()
    if not profile_hash:
        profile_hash = hashlib.sha256(
            json.dumps(
                {"top_languages": top_languages[:4], "stack_keywords": stack_keywords[:10]},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:16]

    profile_summary = {
        "top_languages": top_languages[:4],
        "stack_keywords": stack_keywords[:10],
        "mcp_focus_keywords": mcp_focus[:3],
        "profile_hash": profile_hash,
    }

    try:
        ttl_seconds = max(60, int(cfg.get("radar_cache_ttl_seconds", 86400)))
    except (TypeError, ValueError):
        ttl_seconds = 86400
    try:
        max_results = max(1, min(50, int(cfg.get("radar_max_results", 12))))
    except (TypeError, ValueError):
        max_results = 12
    try:
        min_stars = max(5, int(cfg.get("radar_min_stars", 10)))
    except (TypeError, ValueError):
        min_stars = 10
    raw_ecos = cfg.get("radar_ecosystems")
    ecosystems = (
        [str(e).strip().lower() for e in raw_ecos if isinstance(e, str) and e.strip()]
        if isinstance(raw_ecos, list) and raw_ecos
        else ["antigravity", "claude-code", "codex", "mcp", "dev-cli"]
    )
    raw_blocked = cfg.get("radar_custom_blocked_terms")
    custom_blocked = (
        {str(x).strip().lower() for x in raw_blocked if isinstance(x, str) and x.strip()}
        if isinstance(raw_blocked, list)
        else set()
    )

    if not cfg.get("radar_enabled", True) and not force_refresh:
        return _build_result_payload(
            status="disabled",
            cached=False,
            stale_fallback=False,
            notice="Radar GitHub desactive dans config.json (radar_enabled=false).",
            checked_at=None,
            profile_summary=profile_summary,
            recommendations=[],
            total_filtered=0,
            queries=[],
            rate_limit_remaining=None,
            rate_limit_reset=None,
        )

    installed_repos, installed_names = _collect_installed_sets(None, cfg)
    for slug in profile.get("installed_repos") or []:
        _add_slug(installed_repos, slug)
    for name in profile.get("installed_names") or []:
        if isinstance(name, str) and name.strip():
            installed_names.add(name.strip().lower())

    raw_ignored = cfg.get("radar_ignored_repos")
    ignored_repos = (
        {str(x).strip().lower() for x in raw_ignored if isinstance(x, str) and x.strip()}
        if isinstance(raw_ignored, list)
        else set()
    )

    cache = _load_radar_cache()
    cached_schema = str(cache.get("schema") or "")
    schema_ok = cached_schema == RADAR_CACHE_SCHEMA
    cached_recs = (
        cache.get("recommendations")
        if (schema_ok and isinstance(cache.get("recommendations"), list))
        else None
    )
    prev_seen_list = cache.get("seen_repos") if isinstance(cache.get("seen_repos"), list) else []
    prev_seen_set = {str(x).strip().lower() for x in prev_seen_list if isinstance(x, str) and x.strip()}
    cat_filter = str(category or "all").strip()
    translate_fr = bool(cfg.get("radar_translate_fr", True))
    cached_at_raw = cache.get("checked_at") if schema_ok else None
    cached_at = float(cached_at_raw) if isinstance(cached_at_raw, (int, float)) else None
    cached_hash = str(cache.get("profile_hash") or "") if schema_ok else ""
    meta = cache.get("_meta") if (schema_ok and isinstance(cache.get("_meta"), dict)) else {}
    meta_rem = meta.get("rate_limit_remaining") if isinstance(meta.get("rate_limit_remaining"), int) else None
    meta_reset = int(meta["rate_limit_reset"]) if isinstance(meta.get("rate_limit_reset"), (int, float)) else None

    eco_sig = ",".join(sorted(set(ecosystems)))
    cache_key = f"{RADAR_CACHE_SCHEMA}:{profile_hash}:s{min_stars}:e{eco_sig}"
    cached_key = str(cache.get("cache_key") or "") if schema_ok else ""
    if (
        not force_refresh
        and cat_filter == "all"
        and not only_new
        and schema_ok
        and cached_recs is not None
        and cached_at is not None
        and cached_hash == profile_hash
        and (not cached_key or cached_key == cache_key)
        and (now_ts - cached_at) < ttl_seconds
    ):
        recs, filtered_cnt = _filter_recommendations(
            cached_recs, installed_repos, installed_names, ignored_repos, max_results, balance_categories=True
        )
        translate_radar_descriptions_fr(recs, enabled=translate_fr, dry_run=dry_run)
        return _build_result_payload(
            status="cached",
            cached=True,
            stale_fallback=False,
            notice=None,
            checked_at=cached_at,
            profile_summary=profile_summary,
            recommendations=recs,
            total_filtered=filtered_cnt,
            queries=cache.get("queries") if isinstance(cache.get("queries"), list) else [],
            rate_limit_remaining=meta_rem,
            rate_limit_reset=meta_reset,
        )

    if not force_refresh and meta_rem == 0 and meta_reset is not None and now_ts < float(meta_reset):
        reset_iso = datetime.fromtimestamp(meta_reset, tz=timezone.utc).isoformat()
        stale_recs, filtered_cnt = _filter_recommendations(
            cached_recs or [], installed_repos, installed_names, ignored_repos, max_results
        )
        return _build_result_payload(
            status="rate_limited",
            cached=True,
            stale_fallback=bool(stale_recs),
            notice=f"GitHub Search API quota epuise (reset: {reset_iso}) — cache existant utilise.",
            checked_at=cached_at,
            profile_summary=profile_summary,
            recommendations=stale_recs,
            total_filtered=filtered_cnt,
            queries=cache.get("queries") if isinstance(cache.get("queries"), list) else [],
            rate_limit_remaining=0,
            rate_limit_reset=meta_reset,
        )

    queries = _build_radar_queries(
        {
            "top_languages": top_languages,
            "mcp_focus_keywords": mcp_focus,
        },
        now_dt,
        category=cat_filter,
        ecosystems=ecosystems,
        min_stars=min_stars,
    )
    headers = {**_github_headers(), "X-GitHub-Api-Version": "2022-11-28"}
    if cfg.get("auto_detect_credentials", True) and "Authorization" not in headers:
        _gh_tok, _gh_src = resolve_github_token_in_memory(cfg)
        if _gh_tok:
            headers["Authorization"] = f"Bearer {_gh_tok}"
    abort_ev = threading.Event()
    query_results: list[dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_fetch_search_query, qid, qstr, headers, abort_ev, RADAR_TIMEOUT_S)
            for qid, qstr in queries
        ]
        for fut in futs:
            query_results.append(fut.result())

    best_rem: int | None = None
    best_reset: int | None = None
    ok_count = 0
    rl_count = 0
    offline_count = 0
    error_count = 0
    query_summaries: list[dict[str, Any]] = []
    merged_raw: dict[str, tuple[dict[str, Any], set[str]]] = {}

    for qr in query_results:
        st = qr.get("status", "error")
        rem_v = qr.get("rate_limit_remaining")
        rst_v = qr.get("rate_limit_reset")
        if isinstance(rem_v, int) and (best_rem is None or rem_v < best_rem):
            best_rem = rem_v
        if isinstance(rst_v, int) and (best_reset is None or rst_v > best_reset):
            best_reset = rst_v

        items = qr.get("items") or []
        if st == "ok":
            ok_count += 1
            for item in items:
                if not isinstance(item, dict):
                    continue
                fn = str(item.get("full_name") or "").strip().lower()
                if not fn:
                    continue
                if fn not in merged_raw:
                    merged_raw[fn] = (item, {str(qr["id"])})
                else:
                    merged_raw[fn][1].add(str(qr["id"]))
        elif st == "rate_limited":
            rl_count += 1
        elif st == "offline":
            offline_count += 1
        else:
            error_count += 1

        query_summaries.append(
            {
                "id": qr.get("id"),
                "query": qr.get("query"),
                "status": st,
                "count": len(items) if st == "ok" else 0,
                "error": qr.get("error"),
            }
        )

    failed_details = [
        f"{q.get('id') or '?'}:{q.get('error') or q.get('status') or 'error'}"
        for q in query_summaries
        if q.get("status") != "ok"
    ]

    if ok_count == 0:
        stale_recs, filtered_cnt = _filter_recommendations(
            cached_recs or [], installed_repos, installed_names, ignored_repos, max_results
        )
        if rl_count > 0:
            status = "rate_limited"
            if best_reset is not None:
                reset_iso = datetime.fromtimestamp(best_reset, tz=timezone.utc).isoformat()
                notice = f"GitHub Search API HTTP 403/429 (reset: {reset_iso}) — cache existant utilise."
            else:
                notice = "GitHub Search API rate-limited (HTTP 403/429) — cache existant utilise."
            if not dry_run and best_reset is not None:
                updated_cache = dict(cache) if isinstance(cache, dict) else {}
                updated_cache["_meta"] = {
                    "rate_limit_remaining": 0,
                    "rate_limit_reset": best_reset,
                }
                try:
                    atomic_write(
                        RADAR_CACHE_PATH,
                        json.dumps(updated_cache, indent=2, ensure_ascii=False) + "\n",
                        dry_run=dry_run,
                        private=True,
                    )
                except OSError:
                    pass
        else:
            status = "error" if (error_count > 0 and offline_count == 0) else "offline"
            detail_str = f" ({', '.join(failed_details)})" if failed_details else ""
            notice = f"GitHub Search API en echec{detail_str} — cache existant utilise."

        return _build_result_payload(
            status=status,
            cached=bool(cached_recs),
            stale_fallback=bool(stale_recs),
            notice=notice,
            checked_at=cached_at,
            profile_summary=profile_summary,
            recommendations=stale_recs,
            total_filtered=filtered_cnt,
            queries=query_summaries,
            rate_limit_remaining=best_rem if best_rem is not None else meta_rem,
            rate_limit_reset=best_reset if best_reset is not None else meta_reset,
        )

    stack_set = set(stack_keywords) | set(top_languages)
    scored: list[dict[str, Any]] = []
    pre_filtered = 0
    for _fn_low, (item, qids) in merged_raw.items():
        if item.get("archived") or item.get("fork") or item.get("disabled"):
            pre_filtered += 1
            continue
        raw_topics = item.get("topics")
        topics_set = (
            {str(t).strip().lower() for t in raw_topics if isinstance(t, str)}
            if isinstance(raw_topics, list)
            else set()
        )
        try:
            stars = max(0, int(item.get("stargazers_count") or 0))
        except (TypeError, ValueError):
            stars = 0
        if stars < min_stars:
            pre_filtered += 1
            continue
        normalized = _score_and_normalize_item(item, qids, stack_set, now_dt, custom_blocked=custom_blocked)
        if normalized is None:
            pre_filtered += 1
            continue
        scored.append(normalized)

    all_sorted, _ = _filter_recommendations(
        scored, set(), set(), set(), MAX_CACHED_RECOMMENDATIONS
    )
    for rec in all_sorted:
        fn_low = str(rec.get("full_name") or "").strip().lower()
        rec["is_new"] = bool(fn_low and (fn_low not in prev_seen_set))

    filtered_pool = all_sorted
    if cat_filter in RADAR_CATEGORIES:
        filtered_pool = [r for r in filtered_pool if str(r.get("category") or "") == cat_filter]
    if only_new and prev_seen_set:
        filtered_pool = [r for r in filtered_pool if bool(r.get("is_new"))]

    recs, post_filtered = _filter_recommendations(
        filtered_pool,
        installed_repos,
        installed_names,
        ignored_repos,
        max_results,
        balance_categories=(cat_filter == "all"),
    )
    translate_radar_descriptions_fr(recs, enabled=translate_fr, dry_run=dry_run)

    merged_seen = list(prev_seen_set | {str(r.get("full_name") or "").strip().lower() for r in all_sorted if r.get("full_name")})
    merged_seen = sorted(x for x in merged_seen if x)[:MAX_SEEN_REPOS]

    cache_payload = {
        "schema": RADAR_CACHE_SCHEMA,
        "cache_key": cache_key,
        "checked_at": now_ts,
        "profile_hash": profile_hash,
        "profile": profile_summary,
        "queries": query_summaries,
        "recommendations": all_sorted,
        "seen_repos": merged_seen,
        "_meta": {
            "rate_limit_remaining": best_rem,
            "rate_limit_reset": best_reset,
        },
    }
    try:
        atomic_write(
            RADAR_CACHE_PATH,
            json.dumps(cache_payload, indent=2, ensure_ascii=False) + "\n",
            dry_run=dry_run,
            private=True,
        )
    except OSError:
        pass

    degraded = rl_count + offline_count + error_count
    if degraded == 0:
        status = "ok"
        notice = None
    else:
        status = "partial"
        detail_str = ", ".join(failed_details)
        notice = f"Resultats partiels ({ok_count}/{len(queries)} requetes OK; echecs: {detail_str})."

    return _build_result_payload(
        status=status,
        cached=False,
        stale_fallback=False,
        notice=notice,
        checked_at=now_ts,
        profile_summary=profile_summary,
        recommendations=recs,
        total_filtered=pre_filtered + post_filtered,
        queries=query_summaries,
        rate_limit_remaining=best_rem,
        rate_limit_reset=best_reset,
    )


__all__ = [
    "RADAR_CACHE_SCHEMA",
    "RADAR_CATEGORIES",
    "RADAR_SEARCH_URL",
    "discover_github_recommendations",
    "extract_workspace_profile",
    "translate_radar_descriptions_fr",
]
