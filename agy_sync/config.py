"""agy_sync.config — Constants, regexes, schema 9.2 config, atomic I/O, SemVer & WorkspaceLock."""
from __future__ import annotations

import contextlib
import json
import math
import os
import re
import shutil
import sys
import tempfile
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .platform_compat import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    WorkspaceLock as _PlatformWorkspaceLock,
    enable_console_utf8_and_vt,
    get_app_root,
    is_portable_mode,
    resolve_app_dirs,
    run_cmd_platform,
    safe_fchmod,
)

VERSION = "9.3.0"
SCHEMA_VERSION = "9.3"

ENTRYPOINT_PATH = Path(__file__).resolve().parent.parent / "agy_workspace_sync.py"
APP_ROOT = get_app_root(ENTRYPOINT_PATH)
HOME = Path.home()
CONFIG_DIR, CACHE_DIR, LOCAL_BIN_DIR = resolve_app_dirs(APP_ROOT)
PORTABLE_MODE: bool = is_portable_mode(APP_ROOT)
CONFIG_PATH = CONFIG_DIR / "config.json"
REPORT_MD = CACHE_DIR / "last_report.md"
REPORT_JSON = CACHE_DIR / "last_report.json"
PREV_REPORT_JSON = CACHE_DIR / "prev_report.json"
DASHBOARD_HTML = CACHE_DIR / "dashboard.html"
GITHUB_CACHE_PATH = CACHE_DIR / "github_updates_cache.json"
RADAR_CACHE_PATH = CACHE_DIR / "github_radar_cache.json"
RADAR_I18N_CACHE_PATH = CACHE_DIR / "radar_i18n_cache.json"
UPDATER_LOG_PATH = CACHE_DIR / "updates.log"
UPDATER_STATUS_PATH = CACHE_DIR / "last_update_status.json"
CLEANUP_LOG_PATH = CACHE_DIR / "cleanup.log"
APP_AUDIT_LOG_PATH = CACHE_DIR / "app_audit.jsonl"
SKILL_PACKS_STATE_PATH = CONFIG_DIR / "skill_packs_state.json"

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".agent",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "target",
        "dist",
        "build",
        ".cache",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "graphify-out",
        "rapports",
        "data",
        ".tox",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "coverage",
        ".gradle",
        ".idea",
    }
)

CLEANABLE_CACHE_DIRS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})

CODE_EXTS = frozenset(
    {
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go",
        ".java", ".kt", ".kts", ".c", ".cc", ".cpp", ".h", ".hpp", ".sh",
        ".bash", ".zsh", ".sql", ".html", ".htm", ".css", ".scss", ".vue",
        ".svelte", ".xml", ".toml", ".yaml", ".yml", ".json",
    }
)

LINE_COUNT_EXTS = frozenset(
    {
        ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".rs", ".go",
        ".java", ".kt", ".kts", ".c", ".cpp", ".sh", ".bash", ".sql",
        ".html", ".htm", ".css", ".scss", ".vue", ".svelte",
    }
)

UI_WEB_EXTS = frozenset({".html", ".htm", ".css", ".scss", ".vue", ".svelte", ".tsx", ".jsx"})

PROJECT_MARKERS = frozenset(
    {
        ".git", ".agent", "pyproject.toml", "requirements.txt", "setup.py",
        "package.json", "Cargo.toml", "go.mod", "Makefile", "CMakeLists.txt",
        "build.gradle", "build.gradle.kts", "settings.gradle.kts",
        "run.sh", "start.sh", "src", "backend", "app",
    }
)

SENSITIVE_BASENAMES = frozenset(
    {
        "cookies.sqlite", "places.sqlite", "favicons.sqlite", "webappsstore.sqlite",
        "cookies", "history", "login data", "web data", ".master.key", ".env",
    }
)

SQLITE_EXTS = frozenset({".db", ".sqlite", ".sqlite3"})
BINARY_EXTS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".pdf", ".zip",
        ".tar", ".gz", ".7z", ".kdbx", ".woff2", ".woff", ".ttf", ".otf",
        ".mp4", ".mp3", ".mkv", ".apk", ".jar", ".so", ".dll", ".exe",
    }
)

DEFAULT_GITHUB_REPOS: dict[str, str] = {
    "graphify": "Graphify-Labs/graphify",
    "agy-fast": "INK-Q/agy-fast",
    "ponytail": "DietrichGebert/ponytail",
    "agent-skills": "addyosmani/agent-skills",
    "unslop-anything": "erkamyaman/unslop-anything",
    "wrappli": "arikw/wrappli",
    "context-mode": "Domush/antigravity-plugin-context-mode",
    "uv": "astral-sh/uv",
    "fd": "sharkdp/fd",
    "rg": "BurntSushi/ripgrep",
}

DEFAULT_SKILL_PACKS: dict[str, dict[str, Any]] = {
    "agent-skills": {
        "repo": "addyosmani/agent-skills",
        "subdir": "skills",
        "mode": "tarball_skills",
        "description": "Engineering lifecycle (26 skills — Addy Osmani)",
        "skills": [
            "accessibility-engineering",
            "api-and-interface-design",
            "browser-testing-with-devtools",
            "ci-cd-and-automation",
            "code-review-and-quality",
            "code-simplification",
            "constraint-driven-development",
            "context-engineering",
            "debugging-and-error-recovery",
            "deprecation-and-migration",
            "documentation-and-adrs",
            "doubt-driven-development",
            "frontend-ui-engineering",
            "git-workflow-and-versioning",
            "idea-refine",
            "incremental-implementation",
            "interview-me",
            "observability-and-instrumentation",
            "performance-optimization",
            "planning-and-task-breakdown",
            "security-and-hardening",
            "shipping-and-launch",
            "source-driven-development",
            "spec-driven-development",
            "test-driven-development",
            "using-agent-skills",
        ],
    },
    "ponytail": {
        "repo": "DietrichGebert/ponytail",
        "subdir": "skills",
        "mode": "tarball_skills",
        "description": "Minimalist coding, audit, debt & PRs (7 skills)",
        "skills": [
            "ponytail",
            "ponytail-audit",
            "ponytail-debt",
            "ponytail-gain",
            "ponytail-help",
            "ponytail-review",
            "ponytail-task-to-pr",
        ],
    },
    "unslop-anything": {
        "repo": "erkamyaman/unslop-anything",
        "subdir": "skills",
        "mode": "tarball_skills",
        "description": "Anti-AI-slop UI/UX review + local detect.js (1 skill)",
        "skills": ["unslop-anything"],
    },
    "graphify": {
        "repo": "Graphify-Labs/graphify",
        "subdir": "skills",
        "mode": "pipx_and_install",
        "description": "0-token AST knowledge graph CLI + skill (1 skill)",
        "skills": ["graphify"],
    },
    "wrappli": {
        "repo": "arikw/wrappli",
        "subdir": "",
        "mode": "local",
        "description": "Wrappli Android WebView APK wrapper reference (external repo, no SKILL.md pack)",
        "skills": ["wrappli"],
    },
}

def _build_default_important_dirs() -> list[dict[str, Any]]:
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        npm_dir = Path(appdata) / "npm" if appdata else HOME / "AppData" / "Roaming" / "npm"
        return [
            {"path": str(HOME / ".gemini"), "label": ".gemini (Antigravity/Skills)", "expect_in_path": False, "check_json": True},
            {"path": str(HOME / ".context-mode"), "label": ".context-mode (SQLite FTS5)", "expect_in_path": False, "check_json": True},
            {"path": str(LOCAL_BIN_DIR), "label": ".local/bin (CLI user)", "expect_in_path": True, "check_json": False},
            {"path": str(npm_dir), "label": "npm (APPDATA global)", "expect_in_path": True, "check_json": False},
            {"path": str(HOME / ".cargo"), "label": ".cargo (Rust toolchain)", "expect_in_path": False, "check_json": False},
            {"path": str(HOME / ".cargo" / "bin"), "label": ".cargo/bin (Rust CLI)", "expect_in_path": True, "check_json": False},
            {"path": str(CONFIG_DIR), "label": "agy-sync config", "expect_in_path": False, "check_json": True},
            {"path": str(CACHE_DIR), "label": "agy-sync cache", "expect_in_path": False, "check_json": True},
        ]
    return [
        {"path": str(HOME / ".gemini"), "label": ".gemini (Antigravity/Skills)", "expect_in_path": False, "check_json": True},
        {"path": str(HOME / ".context-mode"), "label": ".context-mode (SQLite FTS5)", "expect_in_path": False, "check_json": True},
        {"path": str(LOCAL_BIN_DIR), "label": ".local/bin (CLI user)", "expect_in_path": True, "check_json": False},
        {"path": str(HOME / ".local" / "lib" / "agy-workspace-sync"), "label": "agy-workspace-sync (Engine)", "expect_in_path": False, "check_json": False},
        {"path": str(HOME / ".cargo"), "label": ".cargo (Rust toolchain)", "expect_in_path": False, "check_json": False},
        {"path": str(HOME / ".cargo" / "bin"), "label": ".cargo/bin (Rust CLI)", "expect_in_path": True, "check_json": False},
        {"path": str(HOME / ".nvm"), "label": ".nvm (Node.js versions)", "expect_in_path": False, "check_json": False},
        {"path": str(HOME / ".local" / "share" / "pipx"), "label": "pipx (Python CLI venvs)", "expect_in_path": False, "check_json": False},
        {"path": str(CONFIG_DIR), "label": "agy-sync config", "expect_in_path": False, "check_json": True},
        {"path": str(CACHE_DIR), "label": "agy-sync cache", "expect_in_path": False, "check_json": True},
    ]


DEFAULT_IMPORTANT_DIRS: list[dict[str, Any]] = _build_default_important_dirs()


def apply_portable_mode(app_root: Path | None = None, portable: bool = True) -> tuple[Path, Path, Path]:
    """Re-resolve CONFIG_DIR/CACHE_DIR/LOCAL_BIN_DIR for portable mode and sync loaded modules."""
    global CONFIG_DIR, CACHE_DIR, LOCAL_BIN_DIR, PORTABLE_MODE
    global CONFIG_PATH, REPORT_MD, REPORT_JSON, PREV_REPORT_JSON, DASHBOARD_HTML
    global GITHUB_CACHE_PATH, RADAR_CACHE_PATH, RADAR_I18N_CACHE_PATH, UPDATER_LOG_PATH, UPDATER_STATUS_PATH
    global CLEANUP_LOG_PATH, APP_AUDIT_LOG_PATH, SKILL_PACKS_STATE_PATH, DEFAULT_IMPORTANT_DIRS

    root = app_root or APP_ROOT
    CONFIG_DIR, CACHE_DIR, LOCAL_BIN_DIR = resolve_app_dirs(root, portable=portable)
    PORTABLE_MODE = is_portable_mode(root, portable=portable)
    CONFIG_PATH = CONFIG_DIR / "config.json"
    REPORT_MD = CACHE_DIR / "last_report.md"
    REPORT_JSON = CACHE_DIR / "last_report.json"
    PREV_REPORT_JSON = CACHE_DIR / "prev_report.json"
    DASHBOARD_HTML = CACHE_DIR / "dashboard.html"
    GITHUB_CACHE_PATH = CACHE_DIR / "github_updates_cache.json"
    RADAR_CACHE_PATH = CACHE_DIR / "github_radar_cache.json"
    RADAR_I18N_CACHE_PATH = CACHE_DIR / "radar_i18n_cache.json"
    UPDATER_LOG_PATH = CACHE_DIR / "updates.log"
    UPDATER_STATUS_PATH = CACHE_DIR / "last_update_status.json"
    CLEANUP_LOG_PATH = CACHE_DIR / "cleanup.log"
    APP_AUDIT_LOG_PATH = CACHE_DIR / "app_audit.jsonl"
    SKILL_PACKS_STATE_PATH = CONFIG_DIR / "skill_packs_state.json"
    DEFAULT_IMPORTANT_DIRS = _build_default_important_dirs()

    updates = {
        "CONFIG_DIR": CONFIG_DIR,
        "CACHE_DIR": CACHE_DIR,
        "LOCAL_BIN_DIR": LOCAL_BIN_DIR,
        "PORTABLE_MODE": PORTABLE_MODE,
        "CONFIG_PATH": CONFIG_PATH,
        "REPORT_MD": REPORT_MD,
        "REPORT_JSON": REPORT_JSON,
        "PREV_REPORT_JSON": PREV_REPORT_JSON,
        "DASHBOARD_HTML": DASHBOARD_HTML,
        "GITHUB_CACHE_PATH": GITHUB_CACHE_PATH,
        "RADAR_CACHE_PATH": RADAR_CACHE_PATH,
        "RADAR_I18N_CACHE_PATH": RADAR_I18N_CACHE_PATH,
        "UPDATER_LOG_PATH": UPDATER_LOG_PATH,
        "UPDATER_STATUS_PATH": UPDATER_STATUS_PATH,
        "CLEANUP_LOG_PATH": CLEANUP_LOG_PATH,
        "APP_AUDIT_LOG_PATH": APP_AUDIT_LOG_PATH,
        "SKILL_PACKS_STATE_PATH": SKILL_PACKS_STATE_PATH,
        "DEFAULT_IMPORTANT_DIRS": DEFAULT_IMPORTANT_DIRS,
    }
    for mod_name, mod in list(sys.modules.items()):
        if mod is None or mod is CONFIG_MOD:
            continue
        if mod_name == "agy_workspace_sync" or mod_name.startswith("agy_sync."):
            for attr, value in updates.items():
                if hasattr(mod, attr):
                    setattr(mod, attr, value)
    return CONFIG_DIR, CACHE_DIR, LOCAL_BIN_DIR

DEFAULT_WORKFLOW_MD = """# Agy-Fast Tooling, Skills & Context-Hygiene Workflow

- **Graphify First (0-LLM):** Query `.agent/REPO_MAP.md`, `.agent/FORENSIC_REPORT.md` & `graphify-out/graph.json` via `graphify def`, `callers`, `outline`, `affected`, `god-nodes`, `cycles` before reading files. Never rebuild `graphify-out/` inside an LLM turn (use `agy-sync` or `graphify update .` locally).
- **Agy-Fast:** Pack queries in 1 `batch_search` (`symbol`/`related`/`enclosing: true`) -> `quick_outline` (`skeleton`) on `>800`-line files -> `read_slices` (`<=200` lines) -> `apply_edits` -> `run_checks` (`compact`, `failFast: true`).
- **Context-Mode:** Route bulk logs, large inspections & multi-step queries through `ctx_execute`, `ctx_search` & `ctx_batch` so raw outputs stay out of LLM context.
- **Installed Skills Routing:** Check `## Recommended Antigravity Skills` in `.agent/REPO_MAP.md` first — mandatory `/unslop-anything` (+ `frontend-ui-engineering` / `accessibility-engineering`) for UI/UX, `/ponytail` (`/ponytail-audit`, `/ponytail-debt`) for minimalism & refactors, and `using-agent-skills` (`addyosmani/agent-skills`) for specs, TDD & security reviews.
- **Rule 3 Hygiene:** NEVER load images, PDFs, SQLite binaries (`.png`, `.jpg`, `.webp`, `.pdf`, `.db`), or whole `>800`-line files into LLM context. Use `.agent/DB_SCHEMA_MAP.md` & `.agent/FORENSIC_REPORT.md`.
- **Doc-Drift Guard:** `.agent/HANDOFF.md` + live code always supersede stale static `.agent/*.md` docs.
"""

CUSTOM_START = "<!-- CUSTOM_NOTES_START -->"
CUSTOM_END = "<!-- CUSTOM_NOTES_END -->"

# ---------------------------------------------------------------------------
# Pre-compiled Regexes
# ---------------------------------------------------------------------------
RE_TODO = re.compile(r"\b(?:TODO|FIXME|HACK|XXX|BUG)\b")
RE_PONYTAIL_DEBT = re.compile(r"(?:#|//)\s*(?:shortcut|ponytail)\s*:\s*(.+)", re.IGNORECASE)
RE_NON_ALNUM = re.compile(r"[^a-z0-9]+")
RE_DOC_PATH = re.compile(
    r"`((?:src|backend|frontend|rust_core|scripts|tests|app|crates|lib)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)`"
)
RE_SIBLING_REF = re.compile(r"\.\./([A-Za-z0-9._-]+)")
RE_DESKTOP_EXEC = re.compile(r"^Exec=(.+)$", re.MULTILINE)
RE_SEMVER = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")
RE_GITHUB_URL = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
RE_YAML_VERSION = re.compile(r"^\s*version\s*:\s*['\"]?([vV]?\d+\.\d+(?:\.\d+)?)['\"]?", re.MULTILINE)
RE_YAML_KEY = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")
RE_JSONC_BLOCK = re.compile(r"/\*.*?\*/", re.DOTALL)
RE_JSONC_LINE = re.compile(r"(?m)^(\s*)//.*$")
RE_JSONC_TRAILING_COMMA = re.compile(r",\s*([}\]])")
RE_UNSLOP_FINDING = re.compile(r":\d+\b|\b(critical|noticeable|minor|slop-)\b", re.IGNORECASE)
RE_UNSLOP_TOTAL = re.compile(r"\b(\d+)\s+findings?\b", re.IGNORECASE)
RE_SAFE_SKILL_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

# Rust forensics
RE_RS_USE = re.compile(r"^\s*(?:pub\s+)?use\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.MULTILINE)
RE_RS_MOD = re.compile(r"^\s*(?:pub\s+)?mod\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;", re.MULTILINE)
RE_RS_PUB_FN = re.compile(r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.MULTILINE)
RE_RS_PUB_TYPE = re.compile(r"^\s*pub(?:\([^)]*\))?\s+(?:struct|enum|trait)\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.MULTILINE)
RE_RS_UNSAFE = re.compile(r"\bunsafe\s*\{")
RE_RS_UNWRAP = re.compile(r"\.unwrap\s*\(")
RE_RS_ROUTE = re.compile(r"#\[(?:tauri::command|get|post|put|delete|patch)\b")
RE_RS_UI = re.compile(r"\b(?:egui|eframe|iced|tauri|gtk4|gtk|slint|dioxus|ratatui|cursive)\b")

# JS / TS forensics
RE_JS_IMPORT = re.compile(
    r"""(?:import\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*)['"]([^'"]+)['"]"""
)
RE_JS_EXPORT = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|interface|type)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)",
    re.MULTILINE,
)
RE_JS_ROUTE = re.compile(r"\b(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(\s*['\"]([^'\"]+)['\"]")
RE_JS_XSS = re.compile(r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write)\b|\beval\s*\(")

# Kotlin / Java forensics
RE_JVM_IMPORT = re.compile(r"^\s*import\s+([a-zA-Z_][a-zA-Z0-9_.]*)", re.MULTILINE)
RE_JVM_TYPE = re.compile(
    r"^\s*(?:public\s+|internal\s+|open\s+|data\s+|sealed\s+|abstract\s+)*(?:class|object|interface|enum\s+class)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
RE_KT_FUN = re.compile(
    r"^\s*(?:override\s+|suspend\s+|private\s+|internal\s+|public\s+)*fun\s+(?:<[^>]+>\s+)?([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
RE_KT_COMPOSABLE = re.compile(r"@Composable\b")
RE_ANDROID_COMP = re.compile(r"\b(?:Activity|Fragment|Service|BroadcastReceiver|ViewModel|Worker)\b")

# Shell forensics
RE_SH_FUNC = re.compile(r"^\s*(?:function\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*\)\s*\{", re.MULTILINE)
RE_SH_STRICT = re.compile(r"set\s+-[A-Za-z]*e[A-Za-z]*u[A-Za-z]*o\s+pipefail|set\s+-euo\s+pipefail")
RE_SH_SMELL = re.compile(r"\beval\s+|\brm\s+-rf\s+/")

# UI / UX forensics
RE_UI_INLINE_STYLE = re.compile(r'style\s*=\s*["\']', re.IGNORECASE)
RE_UI_IMPORTANT = re.compile(r"!important\b")
RE_UI_ARIA = re.compile(r"\baria-[a-z-]+\s*=", re.IGNORECASE)
RE_UI_ROLE = re.compile(r'\brole\s*=\s*["\']', re.IGNORECASE)
RE_UI_MEDIA = re.compile(r"@media\b")
RE_UI_CSS_VAR_DEF = re.compile(r"--[a-zA-Z0-9_-]+\s*:")
RE_UI_CSS_VAR_USE = re.compile(r"\bvar\s*\(\s*--[a-zA-Z0-9_-]+")
RE_UI_HEX_COLOR = re.compile(r"#[0-9a-fA-F]{3,8}\b")
RE_UI_IMG_TAG = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
RE_UI_INLINE_HANDLER = re.compile(r"\bon(?:click|change|input|submit|keyup|keydown|load)\s*=", re.IGNORECASE)
RE_UI_THEME = re.compile(r"prefers-color-scheme|data-theme|\.dark\b|dark-mode", re.IGNORECASE)
RE_PY_UI_LIB = re.compile(r"\b(?:PySide6|PyQt6|PyQt5|streamlit|textual|tkinter|customtkinter|gradio|nicegui|flet)\b")

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


_MEM_WRITE_CAPTURE = threading.local()


@contextlib.contextmanager
def capture_atomic_write() -> Iterator[list[str]]:
    """Capture atomic_write() payloads in memory on the current thread without disk I/O."""
    buf: list[str] = []
    prev = getattr(_MEM_WRITE_CAPTURE, "buf", None)
    _MEM_WRITE_CAPTURE.buf = buf
    try:
        yield buf
    finally:
        _MEM_WRITE_CAPTURE.buf = prev


def atomic_write(path: Path, content: str, dry_run: bool = False, private: bool = False) -> None:
    buf = getattr(_MEM_WRITE_CAPTURE, "buf", None)
    if buf is not None:
        if not dry_run:
            buf.append(content)
        return
    if dry_run:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    opened = False
    try:
        if private:
            safe_fchmod(fd, 0o600)
        opened = True
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if not opened:
            try:
                os.close(fd)
            except OSError:
                pass
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_install_binary(src_bytes: bytes, dest_path: Path, mode: int = 0o755) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_path.name}.", suffix=".tmp", dir=str(dest_path.parent))
    tmp_path = Path(tmp_name)
    opened = False
    try:
        safe_fchmod(fd, mode)
        opened = True
        with os.fdopen(fd, "wb") as fh:
            fh.write(src_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
    except Exception:
        if not opened:
            try:
                os.close(fd)
            except OSError:
                pass
        tmp_path.unlink(missing_ok=True)
        raise


def run_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    timeout_s: float = 120.0,
    finalization_ms: int = 400,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    return run_cmd_platform(
        cmd, cwd=cwd, timeout_s=timeout_s, finalization_ms=finalization_ms, env=env
    )


def notify_desktop(title: str, body: str, urgency: str = "normal") -> None:
    if IS_WINDOWS:
        return
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        if shutil.which("notify-send"):
            run_cmd(["notify-send", "-u", urgency, "-a", "Agy-Workspace-Sync", title, body], timeout_s=5)


def _github_headers() -> dict[str, str]:
    headers = {
        "User-Agent": f"agy-workspace-sync/{VERSION}",
        "Accept": "application/vnd.github+json",
    }
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    return headers


def parse_semver(raw: str | None) -> tuple[int, int, int] | None:
    if not raw:
        return None
    m = RE_SEMVER.search(raw.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _is_hex_sha_prefix(raw: str) -> bool:
    return len(raw) >= 7 and all(ch in "0123456789abcdef" for ch in raw[:7].lower())


def is_newer_version(local_ver: str | None, remote_ver: str | None) -> bool | None:
    lv = parse_semver(local_ver)
    rv = parse_semver(remote_ver)
    if lv is not None and rv is not None:
        return rv > lv
    if local_ver and remote_ver:
        l_clean = local_ver.strip().lstrip("v")
        r_clean = remote_ver.strip().lstrip("v")
        if _is_hex_sha_prefix(l_clean) and _is_hex_sha_prefix(r_clean):
            return l_clean[:7].lower() != r_clean[:7].lower()
    return None


def is_version_at_least(local_ver: str | None, target_ver: str | None) -> bool:
    """Return True when local_ver >= target_ver (SemVer) or matching 7+ char hex SHA."""
    lv = parse_semver(local_ver)
    tv = parse_semver(target_ver)
    if lv is not None and tv is not None:
        return lv >= tv
    if local_ver and target_ver:
        l_clean = local_ver.strip().lstrip("v")
        r_clean = target_ver.strip().lstrip("v")
        if _is_hex_sha_prefix(l_clean) and _is_hex_sha_prefix(r_clean):
            return l_clean[:7].lower() == r_clean[:7].lower()
    return False


class WorkspaceLock(_PlatformWorkspaceLock):
    """Cross-platform advisory lock defaulting to XDG_RUNTIME_DIR (POSIX) or live CACHE_DIR."""

    def __init__(self, name: str = "agy-workspace-sync", lock_dir: Path | None = None) -> None:
        super().__init__(name=name, lock_dir=lock_dir, default_dir=CACHE_DIR)


def _copy_default_skill_packs() -> dict[str, dict[str, Any]]:
    return {k: {**v, "skills": list(v.get("skills") or [])} for k, v in DEFAULT_SKILL_PACKS.items()}


def load_or_init_config(extra_roots: list[Path]) -> dict[str, Any]:
    if IS_WINDOWS:
        win_candidates = [
            HOME / "Documents" / "Projet",
            HOME / "Projects",
            HOME / "source" / "repos",
        ]
        default_roots = [str(p) for p in win_candidates if p.is_dir()] or [str(HOME / "Documents" / "Projet")]
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")
        home_link_scan_dirs = [
            p
            for p in (
                appdata,
                localappdata,
                str(HOME / ".gemini"),
            )
            if p
        ]
        desktop_dirs = [str(HOME / "Desktop"), str(HOME / "Bureau")]
    else:
        default_roots = [str(HOME / "Documents" / "Projet")]
        if (HOME / "Projets").is_dir():
            default_roots.append(str(HOME / "Projets"))
        home_link_scan_dirs = [
            str(HOME / ".config"),
            str(HOME / ".local" / "share"),
            str(HOME / ".cache"),
        ]
        desktop_dirs = [
            str(HOME / ".local" / "share" / "applications"),
            str(HOME / "Bureau"),
            str(HOME / "Desktop"),
        ]

    cfg: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_roots": default_roots,
        "extra_projects": [],
        "home_link_scan_dirs": home_link_scan_dirs,
        "desktop_dirs": desktop_dirs,
        "important_dirs": [dict(d) for d in _build_default_important_dirs()],
        "linked_paths_by_project": {},
        "github_repos": dict(DEFAULT_GITHUB_REPOS),
        "skill_packs": _copy_default_skill_packs(),
        **_default_settings_map(),
    }

    needs_persist = False
    if CONFIG_PATH.is_file():
        try:
            loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev_schema = str(loaded.get("schema_version", "1.0"))
                loaded_repos = loaded.get("github_repos")
                loaded_packs = loaded.get("skill_packs")
                cfg.update(loaded)
                merged_repos = dict(DEFAULT_GITHUB_REPOS)
                if isinstance(loaded_repos, dict):
                    for k, v in loaded_repos.items():
                        if isinstance(v, str) and v.strip():
                            merged_repos[k] = v.strip()
                cfg["github_repos"] = merged_repos
                merged_packs = _copy_default_skill_packs()
                if isinstance(loaded_packs, dict):
                    for pk, pv in loaded_packs.items():
                        if isinstance(pv, dict) and (pv.get("repo") or pv.get("mode") == "local"):
                            merged_packs[pk] = pv
                cfg["skill_packs"] = merged_packs
                _normalize_loaded_settings(cfg)
                if prev_schema in {"1.0", "2.0", "3.0", "3.1", "3.2", "3.3", "4.0", "4.2", "5.0", "5.1", "5.2", "6.0", "7.0", "7.1", "8.0", "9.0", "9.1", "9.2"}:
                    cfg.setdefault("important_dirs", [dict(d) for d in DEFAULT_IMPORTANT_DIRS])
                    imp_list = cfg.get("important_dirs")
                    if isinstance(imp_list, list):
                        cm_path = str(HOME / ".context-mode")
                        if not any(isinstance(d, dict) and d.get("path") == cm_path for d in imp_list):
                            imp_list.append(
                                {"path": cm_path, "label": ".context-mode (SQLite FTS5)", "expect_in_path": False, "check_json": True}
                            )
                    for sk, sv in _default_settings_map().items():
                        cfg.setdefault(sk, sv)
                    cfg["schema_version"] = SCHEMA_VERSION
                    needs_persist = True
        except Exception as exc:
            print(
                c(f"[WARN] Config invalide ({CONFIG_PATH}): {exc} -> valeurs par defaut utilisees", "33"),
                file=sys.stderr,
            )
    else:
        needs_persist = True

    if needs_persist:
        try:
            atomic_write(CONFIG_PATH, json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", private=True)
        except OSError:
            pass

    if extra_roots:
        cfg["project_roots"] = [str(Path(p).expanduser().resolve()) for p in extra_roots]

    return cfg


_REDACTED_MASK = "***REDACTED***"


def load_report_json(path: Path) -> dict[str, Any]:
    """Safely load a JSON report snapshot, returning {} if missing or invalid."""
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def compute_run_delta(prev_report: dict[str, Any], cur_report: dict[str, Any]) -> dict[str, Any]:
    """Compute run-to-run delta between prev_report.json and cur_report (last_report.json)."""
    def _opt_int(val: Any) -> int | None:
        return int(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else None

    def _opt_float(val: Any) -> float | None:
        return round(float(val), 1) if isinstance(val, (int, float)) and not isinstance(val, bool) else None

    def _delta(prev: int | float | None, cur: int | float | None) -> int | float | None:
        if prev is None or cur is None:
            return None
        diff = cur - prev
        return round(diff, 1) if isinstance(diff, float) else diff

    prev_projs = {str(p.get("name")): p for p in (prev_report.get("projects") or []) if isinstance(p, dict) and p.get("name")}
    cur_projs = {str(p.get("name")): p for p in (cur_report.get("projects") or []) if isinstance(p, dict) and p.get("name")}
    prev_names = set(prev_projs.keys())
    cur_names = set(cur_projs.keys())

    prev_warns: set[str] = set()
    cur_warns: set[str] = set()
    prev_drift_refs: set[str] = set()
    cur_drift_refs: set[str] = set()
    prev_nodes = prev_edges = prev_drift_cnt = 0
    cur_nodes = cur_edges = cur_drift_cnt = 0

    for name, p in prev_projs.items():
        for w in p.get("warnings") or []:
            prev_warns.add(f"{name}: {w}")
        for m in p.get("doc_drift_missing") or []:
            prev_drift_refs.add(f"{name}: {m}")
        prev_drift_cnt += int(p.get("doc_drift_count", 0) or 0)
        g = p.get("graph") or {}
        prev_nodes += int(g.get("nodes", 0) or 0)
        prev_edges += int(g.get("edges", 0) or 0)

    for name, p in cur_projs.items():
        for w in p.get("warnings") or []:
            cur_warns.add(f"{name}: {w}")
        for m in p.get("doc_drift_missing") or []:
            cur_drift_refs.add(f"{name}: {m}")
        cur_drift_cnt += int(p.get("doc_drift_count", 0) or 0)
        g = p.get("graph") or {}
        cur_nodes += int(g.get("nodes", 0) or 0)
        cur_edges += int(g.get("edges", 0) or 0)

    prev_st = ((prev_report.get("toolchain") or {}).get("storage_breakdown") or {})
    cur_st = ((cur_report.get("toolchain") or {}).get("storage_breakdown") or {})
    gem_prev = _opt_float((prev_st.get("gemini") or {}).get("total_mb"))
    gem_cur = _opt_float((cur_st.get("gemini") or {}).get("total_mb"))
    cargo_prev = _opt_float((prev_st.get("cargo") or {}).get("total_mb"))
    cargo_cur = _opt_float((cur_st.get("cargo") or {}).get("total_mb"))

    hs_prev = _opt_int(prev_report.get("health_score"))
    hs_cur = _opt_int(cur_report.get("health_score"))

    return {
        "prev_generated_at": prev_report.get("generated_at"),
        "cur_generated_at": cur_report.get("generated_at"),
        "health_prev": hs_prev,
        "health_cur": hs_cur,
        "health_delta": _delta(hs_prev, hs_cur),
        "warnings_prev": len(prev_warns),
        "warnings_cur": len(cur_warns),
        "warnings_delta": len(cur_warns) - len(prev_warns),
        "warnings_new": sorted(cur_warns - prev_warns),
        "warnings_resolved": sorted(prev_warns - cur_warns),
        "drift_prev": prev_drift_cnt,
        "drift_cur": cur_drift_cnt,
        "drift_delta": cur_drift_cnt - prev_drift_cnt,
        "drift_new": sorted(cur_drift_refs - prev_drift_refs),
        "drift_resolved": sorted(prev_drift_refs - cur_drift_refs),
        "projects_added": sorted(cur_names - prev_names),
        "projects_removed": sorted(prev_names - cur_names),
        "nodes_prev": prev_nodes,
        "nodes_cur": cur_nodes,
        "nodes_delta": cur_nodes - prev_nodes,
        "edges_prev": prev_edges,
        "edges_cur": cur_edges,
        "edges_delta": cur_edges - prev_edges,
        "gemini_mb_prev": gem_prev,
        "gemini_mb_cur": gem_cur,
        "gemini_mb_delta": _delta(gem_prev, gem_cur),
        "cargo_mb_prev": cargo_prev,
        "cargo_mb_cur": cargo_cur,
        "cargo_mb_delta": _delta(cargo_prev, cargo_cur),
    }


def build_antigravity_prompt(
    name: str,
    path: str,
    *,
    code_files: int = 0,
    nodes: int = 0,
    edges: int = 0,
    cycles_cnt: int = 0,
    mono_cnt: int = 0,
    drift_cnt: int = 0,
    warnings_cnt: int = 0,
    dlp_cnt: int = 0,
    routing: str = "-",
    routing_reason: str = "",
    top_action: str = "-",
    god_nodes: list[Any] | None = None,
    recommended_skills: list[str] | None = None,
    priority_actions: list[dict[str, Any]] | None = None,
) -> str:
    """Shared GRAPHIFY-FIRST + agy-fast v0.4.1 prompt builder (HTML dashboard & menu [4]->[8])."""
    gn_list: list[str] = []
    for gn in (god_nodes or [])[:5]:
        if isinstance(gn, (list, tuple)) and len(gn) >= 2:
            gn_list.append(f"{gn[0]} ({gn[1]})")
        elif isinstance(gn, dict):
            gn_list.append(f"{gn.get('label') or gn.get('id') or '?'} ({gn.get('degree', '?')})")
        else:
            gn_list.append(str(gn))
    sk_list = [str(s) for s in (recommended_skills or [])[:6] if s]
    route_line = f"{routing} ({routing_reason})" if routing_reason else routing
    lines = [
        f"PROJET : {name} ({path})",
        f"ROUTING : {route_line}",
        "MODELES : Neon High (planning/audit) / Helium Med (execution)",
        "WORKFLOW : GRAPHIFY-FIRST (zero rebuild) -> agy-fast v0.4.1 batch_search -> quick_outline(mode='skeleton') -> read_slices (<=200L) -> apply_edits.",
        f"ETAT : {code_files} fichiers · Graphify {nodes}N/{edges}E · {cycles_cnt} cycle(s) · {mono_cnt} monolith(s) >2k · {drift_cnt} doc-drift · {warnings_cnt} warn · {dlp_cnt} DLP ({_REDACTED_MASK}).",
    ]
    if priority_actions:
        lines.append("PRIORITES :")
        for act in priority_actions[:5]:
            if isinstance(act, dict):
                lines.append(
                    f"- [{act.get('priority', '?')}] {act.get('tag', '?')}: {act.get('detail', '')} (`{act.get('command', '')}`)"
                )
    elif top_action and top_action != "-":
        lines.append(f"PRIORITE : {top_action}")
    if gn_list:
        lines.append(f"GOD NODES : {', '.join(gn_list)}")
    if sk_list:
        lines.append(f"SKILLS : {', '.join(sk_list)}")
    lines.append("REGLES : Zero rebuild graphify-out/ · Zero secret affiche · Minimal diffs (/ponytail).")
    return "\n".join(lines)


RE_ENV_VAR_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{1,63}$")
RE_EMAIL_BASIC = re.compile(r"^[^\s@\r\n\x00]{1,64}@[^\s@\r\n\x00]{1,189}\.[^\s@\r\n\x00]{2,63}$")
RE_GH_OWNER = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
RE_GIT_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
RE_GPG_KEY_ID = re.compile(r"^([A-Fa-f0-9]{8,40})?$")

SETTINGS_SECTIONS: dict[str, tuple[str, ...]] = {
    "scanning": (
        "major_change_min_files",
        "monolith_warn_lines",
        "monolith_split_lines",
        "large_text_kb_threshold",
        "max_workers",
        "excluded_dirs_extra",
        "deep_hash_reuse_ast",
        "unslop_auto_on_forensic",
        "graphify_timeout_seconds",
        "dynamic_agent_discovery",
    ),
    "security": (
        "dlp_enabled",
        "dlp_scan_test_fixtures",
        "dlp_entropy_threshold",
        "dlp_check_env_perms",
        "dlp_allowlist_paths",
    ),
    "remediation": (
        "remediation_auto_backup",
        "remediation_max_backups_keep",
    ),
    "logging": (
        "log_level",
        "log_verbose",
        "log_max_entries",
        "log_max_file_mb",
        "log_retention_days",
        "llm_export_anonymize",
        "llm_export_max_lines",
        "llm_target_model_hint",
    ),
    "cleanup": (
        "wal_bloat_mb_threshold",
        "cargo_cache_warn_mb",
        "cleanup_exclude_paths",
        "cleanup_tmp_min_age_hours",
        "cleanup_include_cargo_src",
        "sqlite_auto_maintain_on_sync",
    ),
    "updates": (
        "github_check_ttl_seconds",
        "auto_update_in_background",
        "auto_install_missing_tools",
        "github_token_env_var",
    ),
    "radar": (
        "radar_enabled",
        "radar_translate_fr",
        "radar_cache_ttl_seconds",
        "radar_max_results",
        "radar_min_stars",
        "radar_ignored_repos",
        "radar_custom_blocked_terms",
        "radar_ecosystems",
        "radar_install_mirror_agents",
    ),
    "ui": (
        "ui_language",
        "ui_default_palette",
        "ui_default_theme",
        "ui_default_tab",
        "web_default_port",
        "web_auto_open_browser",
        "web_auto_shutdown_on_close",
        "web_app_window_mode",
        "desktop_notifications_enabled",
        "auto_redirect_synthesis",
    ),
    "optimizer": (
        "opt_auto_generate_agents_md",
        "opt_mirror_agent_entrypoints",
        "opt_hot_max_lines",
        "opt_enabled_tools",
        "opt_auto_exclude_git_info",
    ),
    "publish": (
        "git_author_name",
        "git_author_email",
        "github_default_owner",
        "github_default_visibility",
        "github_default_branch",
        "release_block_on_pii",
        "release_block_on_cycles",
        "release_block_on_tests_fail",
        "release_clean_old_dist",
        "release_watch_ci",
        "release_download_assets",
        "release_update_repo_meta",
        "gpg_sign_tags",
        "gpg_key_id",
        "auto_detect_credentials",
        "release_scan_artifacts",
        "privacy_blocked_terms",
    ),
}

_SETTINGS_BOOL_KEYS = frozenset(
    {
        "deep_hash_reuse_ast",
        "unslop_auto_on_forensic",
        "dlp_enabled",
        "dlp_scan_test_fixtures",
        "dlp_check_env_perms",
        "remediation_auto_backup",
        "log_verbose",
        "llm_export_anonymize",
        "cleanup_include_cargo_src",
        "sqlite_auto_maintain_on_sync",
        "auto_update_in_background",
        "auto_install_missing_tools",
        "radar_enabled",
        "radar_translate_fr",
        "web_auto_open_browser",
        "web_auto_shutdown_on_close",
        "web_app_window_mode",
        "desktop_notifications_enabled",
        "dynamic_agent_discovery",
        "auto_redirect_synthesis",
        "telemetry_enabled",
        "new_project_watch",
        "opt_auto_generate_agents_md",
        "opt_auto_exclude_git_info",
        "release_block_on_pii",
        "release_block_on_cycles",
        "release_block_on_tests_fail",
        "release_clean_old_dist",
        "release_watch_ci",
        "release_download_assets",
        "release_update_repo_meta",
        "gpg_sign_tags",
        "auto_detect_credentials",
        "release_scan_artifacts",
    }
)
_SETTINGS_INT_RANGES: dict[str, tuple[int, int]] = {
    "radar_cache_ttl_seconds": (60, 604800),
    "radar_max_results": (1, 50),
    "radar_min_stars": (0, 100000),
    "github_check_ttl_seconds": (60, 604800),
    "major_change_min_files": (1, 500),
    "monolith_warn_lines": (100, 20000),
    "monolith_split_lines": (200, 50000),
    "large_text_kb_threshold": (16, 10240),
    "wal_bloat_mb_threshold": (1, 4096),
    "cargo_cache_warn_mb": (64, 102400),
    "max_workers": (1, 16),
    "graphify_timeout_seconds": (15, 3600),
    "remediation_max_backups_keep": (1, 50),
    "log_max_entries": (100, 50000),
    "log_max_file_mb": (1, 100),
    "log_retention_days": (1, 365),
    "llm_export_max_lines": (20, 2000),
    "web_default_port": (0, 65535),
    "opt_hot_max_lines": (80, 300),
}
_SETTINGS_FLOAT_RANGES: dict[str, tuple[float, float]] = {
    "cleanup_tmp_min_age_hours": (0.0, 8760.0),
    "dlp_entropy_threshold": (1.0, 6.0),
}
_SETTINGS_ENUMS: dict[str, tuple[frozenset[str], str]] = {
    "ui_language": (frozenset({"fr", "en"}), "lower"),
    "log_level": (frozenset({"DEBUG", "INFO", "WARN", "ERROR"}), "upper"),
    "ui_default_palette": (frozenset({"teal", "sage", "slate", "amber"}), "lower"),
    "ui_default_theme": (frozenset({"auto", "dark", "light"}), "lower"),
    "ui_default_tab": (
        frozenset({"overview", "projects", "cleaner", "toolchain", "radar", "logs", "settings", "about"}),
        "lower",
    ),
    "github_default_visibility": (frozenset({"public", "private"}), "lower"),
}
_SETTINGS_STR_LISTS: dict[str, tuple[int, bool, bool]] = {
    # key -> (max_items, lowercase, disallow_slashes)
    "radar_ignored_repos": (200, True, False),
    "cleanup_exclude_paths": (100, False, False),
    "excluded_dirs_extra": (100, False, True),
    "dlp_allowlist_paths": (200, False, False),
    "radar_custom_blocked_terms": (200, True, False),
    "privacy_blocked_terms": (100, False, False),
}
VALID_RADAR_ECOSYSTEMS = frozenset(
    {"antigravity", "claude-code", "codex", "gemini-cli", "cursor", "windsurf", "opencode", "mcp", "dev-cli"}
)
VALID_MIRROR_AGENTS = frozenset({"antigravity", "claude-code", "codex"})
VALID_OPT_MIRROR_AGENTS = frozenset({"antigravity", "claude-code", "codex", "cursor", "windsurf"})
VALID_OPT_TOOLS = frozenset({"graphify", "agy-fast", "context-mode", "unslop-anything", "ponytail"})
_SETTINGS_ENUM_LISTS: dict[str, tuple[frozenset[str], int, bool]] = {
    "radar_ecosystems": (VALID_RADAR_ECOSYSTEMS, 12, False),
    "radar_install_mirror_agents": (VALID_MIRROR_AGENTS, 6, False),
    "opt_mirror_agent_entrypoints": (VALID_OPT_MIRROR_AGENTS, 5, True),
    "opt_enabled_tools": (VALID_OPT_TOOLS, 5, True),
}


def _default_settings_map() -> dict[str, Any]:
    return {
        # scanning
        "major_change_min_files": 5,
        "monolith_warn_lines": 800,
        "monolith_split_lines": 2000,
        "large_text_kb_threshold": 150,
        "max_workers": min(8, max(2, os.cpu_count() or 4)),
        "excluded_dirs_extra": [],
        "deep_hash_reuse_ast": True,
        "unslop_auto_on_forensic": True,
        "graphify_timeout_seconds": 180,
        "dynamic_agent_discovery": True,
        # security
        "dlp_enabled": True,
        "dlp_scan_test_fixtures": True,
        "dlp_entropy_threshold": 2.5,
        "dlp_check_env_perms": True,
        "dlp_allowlist_paths": [],
        # remediation
        "remediation_auto_backup": True,
        "remediation_max_backups_keep": 5,
        # logging
        "log_level": "INFO",
        "log_verbose": False,
        "log_max_entries": 2000,
        "log_max_file_mb": 5,
        "log_retention_days": 14,
        "llm_export_anonymize": True,
        "llm_export_max_lines": 120,
        "llm_target_model_hint": "Neon High + Helium Med",
        # cleanup
        "wal_bloat_mb_threshold": 32,
        "cargo_cache_warn_mb": 2048,
        "cleanup_exclude_paths": [],
        "cleanup_tmp_min_age_hours": 24,
        "cleanup_include_cargo_src": True,
        "sqlite_auto_maintain_on_sync": True,
        # updates
        "github_check_ttl_seconds": 21600,
        "auto_update_in_background": True,
        "auto_install_missing_tools": True,
        "github_token_env_var": "GITHUB_TOKEN",
        # radar
        "radar_enabled": True,
        "radar_translate_fr": True,
        "radar_cache_ttl_seconds": 86400,
        "radar_max_results": 12,
        "radar_min_stars": 10,
        "radar_ignored_repos": [],
        "radar_custom_blocked_terms": [],
        "radar_ecosystems": ["antigravity", "claude-code", "codex", "mcp", "dev-cli"],
        "radar_install_mirror_agents": ["antigravity"],
        # ui
        "ui_language": "fr",
        "ui_default_palette": "teal",
        "ui_default_theme": "auto",
        "ui_default_tab": "overview",
        "web_default_port": 0,
        "web_auto_open_browser": True,
        "web_auto_shutdown_on_close": True,
        "web_app_window_mode": True,
        "desktop_notifications_enabled": True,
        "auto_redirect_synthesis": True,
        "telemetry_enabled": True,
        "new_project_watch": True,
        # optimizer
        "opt_auto_generate_agents_md": True,
        "opt_mirror_agent_entrypoints": ["antigravity", "claude-code", "codex"],
        "opt_hot_max_lines": 190,
        "opt_enabled_tools": ["graphify", "agy-fast", "context-mode", "unslop-anything", "ponytail"],
        "opt_auto_exclude_git_info": True,
        # publish
        "git_author_name": "Johan Crokaert",
        "git_author_email": "agata.sensei@gmail.com",
        "github_default_owner": "Utaku08",
        "github_default_visibility": "public",
        "github_default_branch": "main",
        "release_block_on_pii": True,
        "release_block_on_cycles": True,
        "release_block_on_tests_fail": True,
        "release_clean_old_dist": True,
        "release_watch_ci": True,
        "release_download_assets": True,
        "release_update_repo_meta": True,
        "gpg_sign_tags": False,
        "gpg_key_id": "",
        "auto_detect_credentials": True,
        "release_scan_artifacts": True,
        "privacy_blocked_terms": [],
    }


def _normalize_loaded_settings(cfg: dict[str, Any]) -> None:
    defaults = _default_settings_map()
    for bk in _SETTINGS_BOOL_KEYS:
        cfg[bk] = bool(cfg.get(bk, defaults[bk]))
    for ik, (lo, hi) in _SETTINGS_INT_RANGES.items():
        raw = cfg.get(ik, defaults[ik])
        try:
            iv = int(raw) if not isinstance(raw, bool) else int(defaults[ik])
            cfg[ik] = max(lo, min(hi, iv))
        except (TypeError, ValueError):
            cfg[ik] = defaults[ik]
    for fk, (lo, hi) in _SETTINGS_FLOAT_RANGES.items():
        raw = cfg.get(fk, defaults[fk])
        try:
            fv = float(raw) if not isinstance(raw, bool) else float(defaults[fk])
            cfg[fk] = fv if (math.isfinite(fv) and lo <= fv <= hi) else defaults[fk]
        except (TypeError, ValueError):
            cfg[fk] = defaults[fk]
    for ek, (allowed, case_mode) in _SETTINGS_ENUMS.items():
        raw = cfg.get(ek, defaults[ek])
        s = str(raw or "").strip()
        s = s.upper() if case_mode == "upper" else s.lower()
        cfg[ek] = s if s in allowed else defaults[ek]
    for lk, (max_items, lower_case, no_slashes) in _SETTINGS_STR_LISTS.items():
        raw = cfg.get(lk)
        if not isinstance(raw, list):
            cfg[lk] = []
            continue
        cleaned: list[str] = []
        for x in raw:
            if not isinstance(x, str):
                continue
            item = x.strip()
            if not item or "\x00" in item:
                continue
            if lk == "privacy_blocked_terms" and (len(item) < 2 or len(item) > 200 or "\r" in item or "\n" in item):
                continue
            if no_slashes and ("/" in item or "\\" in item):
                continue
            cleaned.append(item.lower() if lower_case else item)
        cfg[lk] = (sorted(set(cleaned)) if lk != "cleanup_exclude_paths" else cleaned)[:max_items]
    for ek, (allowed, max_items, allow_empty) in _SETTINGS_ENUM_LISTS.items():
        raw = cfg.get(ek)
        if not isinstance(raw, list):
            cfg[ek] = list(defaults[ek])
            continue
        cleaned_e = list(dict.fromkeys(s for x in raw if isinstance(x, str) and (s := x.strip().lower()) in allowed))[:max_items]
        cfg[ek] = cleaned_e if (cleaned_e or allow_empty) else list(defaults[ek])
    env_var = cfg.get("github_token_env_var", defaults["github_token_env_var"])
    env_s = env_var.strip() if isinstance(env_var, str) else ""
    cfg["github_token_env_var"] = env_s if RE_ENV_VAR_NAME.fullmatch(env_s) else defaults["github_token_env_var"]
    hint = cfg.get("llm_target_model_hint", defaults["llm_target_model_hint"])
    hint_s = hint.strip() if isinstance(hint, str) else ""
    if not hint_s or len(hint_s) > 120 or any(ch in hint_s for ch in ("\r", "\n", "\x00")):
        cfg["llm_target_model_hint"] = defaults["llm_target_model_hint"]
    else:
        cfg["llm_target_model_hint"] = hint_s
    author_name = cfg.get("git_author_name", defaults["git_author_name"])
    an_s = author_name.strip() if isinstance(author_name, str) else ""
    cfg["git_author_name"] = an_s if (1 <= len(an_s) <= 120 and not any(ch in an_s for ch in ("\r", "\n", "\x00"))) else defaults["git_author_name"]
    author_email = cfg.get("git_author_email", defaults["git_author_email"])
    ae_s = author_email.strip() if isinstance(author_email, str) else ""
    cfg["git_author_email"] = ae_s if (len(ae_s) <= 254 and RE_EMAIL_BASIC.fullmatch(ae_s)) else defaults["git_author_email"]
    owner = cfg.get("github_default_owner", defaults["github_default_owner"])
    ow_s = owner.strip() if isinstance(owner, str) else ""
    cfg["github_default_owner"] = ow_s if RE_GH_OWNER.fullmatch(ow_s) else defaults["github_default_owner"]
    branch = cfg.get("github_default_branch", defaults["github_default_branch"])
    br_s = branch.strip() if isinstance(branch, str) else ""
    cfg["github_default_branch"] = br_s if (RE_GIT_BRANCH.fullmatch(br_s) and not br_s.startswith("/") and not br_s.endswith("/") and ".." not in br_s) else defaults["github_default_branch"]
    gpg_id = cfg.get("gpg_key_id", defaults["gpg_key_id"])
    gp_s = gpg_id.strip() if isinstance(gpg_id, str) else ""
    cfg["gpg_key_id"] = gp_s if RE_GPG_KEY_ID.fullmatch(gp_s) else defaults["gpg_key_id"]


def update_config_validated(patch: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Validate and persist a partial config patch with atomic .bak.<ts> backup and 0o600 write."""
    errors: list[str] = []
    cur = load_or_init_config([])
    if not isinstance(patch, dict):
        return cur, ["patch must be a JSON object"]

    updates: dict[str, Any] = {}
    for key, val in patch.items():
        if key in _SETTINGS_ENUMS:
            allowed, case_mode = _SETTINGS_ENUMS[key]
            raw_s = val.strip() if isinstance(val, str) else ""
            s = raw_s.upper() if case_mode == "upper" else raw_s.lower()
            if s not in allowed:
                opts = ", ".join(sorted(allowed))
                errors.append(f"{key} must be one of: {opts}")
            else:
                updates[key] = s
        elif key in _SETTINGS_BOOL_KEYS:
            if not isinstance(val, bool):
                errors.append(f"{key} must be a boolean")
            else:
                updates[key] = val
        elif key in _SETTINGS_INT_RANGES:
            lo, hi = _SETTINGS_INT_RANGES[key]
            if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
                errors.append(f"{key} must be an integer between {lo} and {hi}")
            else:
                updates[key] = val
        elif key in _SETTINGS_FLOAT_RANGES:
            lo, hi = _SETTINGS_FLOAT_RANGES[key]
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(float(val))
                or not (lo <= float(val) <= hi)
            ):
                errors.append(f"{key} must be a finite number between {lo} and {hi}")
            else:
                updates[key] = float(val)
        elif key in _SETTINGS_STR_LISTS:
            max_items, lower_case, no_slashes = _SETTINGS_STR_LISTS[key]
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                errors.append(f"{key} must be a list of strings")
                continue
            bad = False
            items: list[str] = []
            for x in val:
                s = x.strip()
                if not s:
                    continue
                if "\x00" in s:
                    errors.append(f"{key} must not contain null bytes")
                    bad = True
                    break
                if key == "privacy_blocked_terms" and (len(s) < 2 or len(s) > 200 or "\r" in s or "\n" in s):
                    errors.append("privacy_blocked_terms entries must be single-line strings (2..200 chars)")
                    bad = True
                    break
                if no_slashes and ("/" in s or "\\" in s):
                    errors.append(f"{key} entries must be directory names without slashes")
                    bad = True
                    break
                items.append(s.lower() if lower_case else s)
            if not bad:
                updates[key] = (sorted(set(items)) if key != "cleanup_exclude_paths" else items)[:max_items]
        elif key in _SETTINGS_ENUM_LISTS:
            allowed, max_items, allow_empty = _SETTINGS_ENUM_LISTS[key]
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                errors.append(f"{key} must be a list of strings")
                continue
            cleaned_e = list(dict.fromkeys(x.strip().lower() for x in val if x.strip()))
            bad_vals = [x for x in cleaned_e if x not in allowed]
            if bad_vals:
                errors.append(f"{key} contains unsupported values: {', '.join(bad_vals)} (allowed: {', '.join(sorted(allowed))})")
            elif not cleaned_e and not allow_empty:
                errors.append(f"{key} must contain at least one value")
            elif len(cleaned_e) > max_items:
                errors.append(f"{key} must contain at most {max_items} values")
            else:
                updates[key] = cleaned_e
        elif key == "github_token_env_var":
            s = val.strip() if isinstance(val, str) else ""
            if not RE_ENV_VAR_NAME.fullmatch(s):
                errors.append("github_token_env_var must match ^[A-Z_][A-Z0-9_]{1,63}$ (env var name only, never a token)")
            else:
                updates[key] = s
        elif key == "llm_target_model_hint":
            s = val.strip() if isinstance(val, str) else ""
            if not s or len(s) > 120 or any(ch in s for ch in ("\r", "\n", "\x00")):
                errors.append("llm_target_model_hint must be a single-line string (1..120 chars)")
            else:
                updates[key] = s
        elif key == "git_author_name":
            s = val.strip() if isinstance(val, str) else ""
            if not s or len(s) > 120 or any(ch in s for ch in ("\r", "\n", "\x00")):
                errors.append("git_author_name must be a non-empty single-line string (1..120 chars)")
            else:
                updates[key] = s
        elif key == "git_author_email":
            s = val.strip() if isinstance(val, str) else ""
            if not s or len(s) > 254 or not RE_EMAIL_BASIC.fullmatch(s):
                errors.append("git_author_email must be a valid email address")
            else:
                updates[key] = s
        elif key == "github_default_owner":
            s = val.strip() if isinstance(val, str) else ""
            if not RE_GH_OWNER.fullmatch(s):
                errors.append("github_default_owner must match ^[A-Za-z0-9_.-]{1,64}$")
            else:
                updates[key] = s
        elif key == "github_default_branch":
            s = val.strip() if isinstance(val, str) else ""
            if not RE_GIT_BRANCH.fullmatch(s) or s.startswith("/") or s.endswith("/") or ".." in s:
                errors.append("github_default_branch must match ^[A-Za-z0-9._/-]{1,64}$ without leading/trailing '/' or '..'")
            else:
                updates[key] = s
        elif key == "gpg_key_id":
            s = val.strip() if isinstance(val, str) else ""
            if not RE_GPG_KEY_ID.fullmatch(s):
                errors.append("gpg_key_id must be empty or 8..40 hexadecimal characters")
            else:
                updates[key] = s
        else:
            errors.append(f"unsupported setting key: {key}")

    if errors:
        return cur, errors

    warn_l = int(updates.get("monolith_warn_lines", cur.get("monolith_warn_lines", 800)))
    split_l = int(updates.get("monolith_split_lines", cur.get("monolith_split_lines", 2000)))
    if split_l < warn_l:
        return cur, ["monolith_split_lines must be >= monolith_warn_lines"]

    updated = dict(cur)
    updated.update(updates)
    updated["schema_version"] = SCHEMA_VERSION

    if CONFIG_PATH.is_file():
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak_path = CONFIG_PATH.with_name(f"{CONFIG_PATH.name}.bak.{ts}")
        atomic_write(bak_path, CONFIG_PATH.read_text(encoding="utf-8"), private=True)

    atomic_write(CONFIG_PATH, json.dumps(updated, indent=2, ensure_ascii=False) + "\n", private=True)
    return updated, []


def reset_config_to_defaults(section: str | None = None) -> tuple[dict[str, Any], list[str]]:
    """Reset all settings or one settings section back to schema defaults."""
    defaults = _default_settings_map()
    if section is None:
        return update_config_validated(defaults)
    sec = section.strip().lower() if isinstance(section, str) else ""
    if sec not in SETTINGS_SECTIONS:
        valid = ", ".join(SETTINGS_SECTIONS)
        return load_or_init_config([]), [f"unknown settings section: {section!r} (valid: {valid})"]
    patch = {k: defaults[k] for k in SETTINGS_SECTIONS[sec]}
    return update_config_validated(patch)


CONFIG_MOD = sys.modules[__name__]
