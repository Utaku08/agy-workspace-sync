"""agy_sync.cleaner_rules — Static sanctuary rules, path guards, process checks & RO catalog."""
from __future__ import annotations

import csv
import ctypes
import fnmatch
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .config import HOME, SENSITIVE_BASENAMES
from .platform_compat import (
    IS_WINDOWS,
    is_file_locked_os,
    is_windows_store_stub,
    run_cmd_platform,
)

_PATCHABLE_NAMES = (
    "HOME",
    "IS_WINDOWS",
    "_TOP_USER_ROOTS",
    "_STATIC_PROTECTED_TREES",
    "run_cmd_platform",
    "_get_running_processes",
)
_ORIG_BINDINGS: dict[str, Any] = {}


def _rt(name: str) -> Any:
    """Resolve runtime binding, honoring monkeypatches on agy_sync.cleaner."""
    val = globals()[name]
    mod = sys.modules.get("agy_sync.cleaner")
    if mod is not None:
        mod_val = getattr(mod, name, val)
        if mod_val is not _ORIG_BINDINGS.get(name):
            return mod_val
    return val


TIER_SAFE = "SAFE"
TIER_REVIEW = "REVIEW"
TIER_SYSTEM_RO = "SYSTEM_RO"

_ALLOWED_CLEAN_COMMANDS = frozenset(
    {"uv", "pip", "pip3", "npm", "pnpm", "yarn", "go", "flatpak"}
)

_ELECTRON_APPS: dict[str, tuple[str, ...]] = {
    "Antigravity": ("antigravity",),
    "Code": ("code", "code-insiders", "code - insiders", "code-oss"),
    "Cursor": ("cursor",),
    "discord": ("discord", "discordcanary", "discordptb"),
    "obsidian": ("obsidian",),
}

_ELECTRON_ALLOWED_TOP = frozenset(
    {"Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs", "Crashpad", "logs"}
)
_ELECTRON_ALLOWED_TOP_LOWER = frozenset(x.lower() for x in _ELECTRON_ALLOWED_TOP)

_FIREFOX_PROCESS_MARKERS = (
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "firefox-nightly",
    "librewolf",
)

_OFFLOAD_CACHE_ROOTS: tuple[Path, ...] = (Path("/data/antigravity-data/caches"),)

_SHALLOW_SYSTEM_ROOTS = frozenset(
    Path(p)
    for p in (
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
        "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin",
        "/srv", "/sys", "/tmp", "/usr", "/var",
        "/var/cache", "/var/log", "/var/crash",
        "/data", "/data/antigravity-data", "/data/antigravity-data/caches",
    )
)

_TOP_USER_ROOTS = frozenset(
    {
        HOME,
        HOME / ".cache",
        HOME / ".config",
        HOME / ".local",
        HOME / ".local" / "share",
        HOME / ".local" / "share" / "Trash",
        HOME / ".var",
        HOME / ".var" / "app",
        HOME / ".cargo",
        HOME / ".cargo" / "registry",
        HOME / ".gradle",
        HOME / ".gradle" / "caches",
        HOME / ".gradle" / "daemon",
        HOME / ".mozilla",
        HOME / ".cache" / "mozilla",
        HOME / ".cache" / "mozilla" / "firefox",
    }
)

_STATIC_PROTECTED_TREES = (
    HOME / ".gemini",
    HOME / ".gemini" / "antigravity",
    HOME / ".gemini" / "config",
    HOME / ".gemini" / "antigravity-cli",
    HOME / ".context-mode",
    Path("/data/antigravity-data/app"),
    Path("/data/antigravity-data/app/.gemini"),
    Path("/data/antigravity-data/app/.context-mode"),
    HOME / ".cache" / "nvidia",
    HOME / ".cache" / "cinnamon",
    HOME / ".cargo" / "bin",
    HOME / ".nvm",
    HOME / ".ssh",
    HOME / ".gnupg",
    HOME / ".mozilla",
)

_SANCTUARY_PARTS = frozenset(
    {
        ".git", ".agent", "graphify-out", ".venv", "venv", "node_modules",
        ".ssh", ".gnupg", "local storage", "indexeddb", "service worker",
        "session storage", "global storage", "globalstorage",
    }
)

_SANCTUARY_BASENAMES = frozenset(SENSITIVE_BASENAMES) | frozenset(
    {
        "mcp_config.json", "settings.json", "keybindings.json",
        "cookies", "cookies-journal", "history", "history-journal",
        "login data", "web data", "local state", "preferences",
        ".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
        "authorized_keys", "known_hosts", "secring.gpg", "pubring.kbx",
        "ntuser.dat", "usrclass.dat",
    }
)

_SANCTUARY_SUFFIXES = frozenset(
    {".db", ".sqlite", ".sqlite3", ".kdbx", ".pem", ".key", ".p12", ".pfx", ".gpg", ".asc"}
)

_SANCTUARY_MULTI_SUFFIXES = (
    ".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm", ".sqlite3-wal", ".sqlite3-shm",
)

_RUST_SAFE_SUBDIRS = ("release", "incremental", "doc")
_GRADLE_LOG_MAX_AGE_S = 7 * 86400
_BACKUP_MAX_AGE_S = 14 * 86400
_BACKUP_KEEP_NEWEST = 2
_BAK_RE = re.compile(r"^(.+)\.bak\.[^/\\]+$")
_SIZE_RE = re.compile(
    r"([0-9]+(?:[.,][0-9]+)?)\s*(KiB|MiB|GiB|TiB|KB|MB|GB|TB|Ko|Mo|Go|To|[KMGTBo])",
    re.IGNORECASE,
)
_UNIT_MULT = {
    "b": 1, "o": 1,
    "k": 1024, "kb": 1000, "kib": 1024, "ko": 1024,
    "m": 1024**2, "mb": 1000**2, "mib": 1024**2, "mo": 1024**2,
    "g": 1024**3, "gb": 1000**3, "gib": 1024**3, "go": 1024**3,
    "t": 1024**4, "tb": 1000**4, "tib": 1024**4, "to": 1024**4,
}


def _win_appdata() -> Path:
    raw = os.environ.get("APPDATA", "").strip()
    return Path(raw) if raw else _rt("HOME") / "AppData" / "Roaming"


def _win_localappdata() -> Path:
    raw = os.environ.get("LOCALAPPDATA", "").strip()
    return Path(raw) if raw else _rt("HOME") / "AppData" / "Local"


def _win_system_drive_root() -> Path:
    drv = (os.environ.get("SystemDrive") or "C:").strip()
    if not drv.endswith(("\\", "/")):
        drv = drv + "\\"
    return Path(drv)


def _temp_root() -> Path:
    return Path(tempfile.gettempdir()) if _rt("IS_WINDOWS") else Path("/tmp")


def _norm_win_str(raw: str) -> str:
    s = os.path.normcase(raw).replace("\\", "/")
    s = re.sub(r"/{2,}", "/", s)
    if len(s) > 3 and s[1] == ":" and s[2] == "/":
        s = s.rstrip("/")
    elif len(s) > 1 and s != "/":
        s = s.rstrip("/")
    return s.lower()


def _split_parts_low(path: Path) -> tuple[str, ...]:
    if _rt("IS_WINDOWS"):
        return tuple(p for p in _norm_win_str(str(path)).split("/") if p)
    return tuple(p.lower() for p in path.parts)


def _rel_parts_under(path: Path, root: Path) -> tuple[str, ...] | None:
    if _rt("IS_WINDOWS"):
        p = _norm_win_str(str(path))
        r = _norm_win_str(str(root))
        if p == r:
            return ()
        prefix = r if r.endswith("/") else r + "/"
        if p.startswith(prefix):
            return tuple(seg for seg in p[len(prefix):].split("/") if seg)
        return None
    try:
        return path.relative_to(root).parts
    except ValueError:
        return None


def _windows_top_user_roots() -> tuple[Path, ...]:
    home = _rt("HOME")
    drive = _win_system_drive_root()
    local = _win_localappdata()
    appdata = _win_appdata()
    return (
        drive,
        drive / "Users",
        home,
        home / "AppData",
        appdata,
        local,
        home / "AppData" / "LocalLow",
        Path(tempfile.gettempdir()),
        local / "Temp",
        local / "Mozilla",
        local / "Mozilla" / "Firefox",
        local / "Mozilla" / "Firefox" / "Profiles",
    )


def _windows_protected_trees() -> tuple[Path, ...]:
    home = _rt("HOME")
    local = _win_localappdata()
    appdata = _win_appdata()
    trees: list[Path] = [
        Path(r"C:\Windows"),
        Path(os.environ.get("SystemRoot") or r"C:\Windows"),
        Path(os.environ.get("WINDIR") or r"C:\Windows"),
        Path(r"C:\Program Files"),
        Path(os.environ.get("ProgramFiles") or r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
        Path(os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"),
        home / ".gemini",
        home / ".context-mode",
        home / ".ssh",
        home / ".gnupg",
        home / ".cargo" / "bin",
        local / "NVIDIA" / "DXCache",
        local / "NVIDIA" / "GLCache",
        local / "NVIDIA Corporation" / "NV_Cache",
        local / "D3DSCache",
        local / "AMD" / "DxCache",
        local / "AMD" / "DxcCache",
        local / "Intel" / "ShaderCache",
        local / "Intel" / "D3DSCache",
        appdata / "Mozilla",
        local / "rclone",
        appdata / "rclone",
        home / "OneDrive",
    ]
    for env_key in ("OneDrive", "OneDriveCommercial", "OneDriveConsumer"):
        val = os.environ.get(env_key, "").strip()
        if val:
            trees.append(Path(val))
    return tuple(trees)


def _resolve_clean_bin(*names: str) -> str | None:
    is_win = _rt("IS_WINDOWS")
    for name in names:
        found = shutil.which(name)
        if not found:
            continue
        if is_win and is_windows_store_stub(found):
            continue
        return found
    return None


def _first_cleanable_dir(*candidates: Path | None) -> Path | None:
    for cand in candidates:
        if cand is not None and _is_cleanable_dir(cand):
            return cand
    return None


@dataclass
class CleanupItem:
    id: str
    tier: str
    category: str
    label: str
    action: str
    paths: list[Path] = field(default_factory=list)
    size_bytes: int = 0
    item_count: int = 0
    command: list[str] | None = None
    copy_paste_cmd: str | None = None
    selected_by_default: bool = False
    busy: bool = False
    busy_reason: str | None = None
    process_markers: tuple[str, ...] = ()
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tier": self.tier,
            "category": self.category,
            "label": self.label,
            "action": self.action,
            "paths": [str(p) for p in self.paths],
            "size_bytes": self.size_bytes,
            "item_count": self.item_count,
            "command": list(self.command) if self.command else None,
            "copy_paste_cmd": self.copy_paste_cmd,
            "selected_by_default": self.selected_by_default,
            "busy": self.busy,
            "busy_reason": self.busy_reason,
            "process_markers": list(self.process_markers),
            "note": self.note,
        }


@dataclass
class CleanupItemResult:
    id: str
    tier: str
    label: str
    action: str
    status: str
    freed_bytes: int = 0
    detail: str = ""


def _is_same_or_under(path: Path, root: Path) -> bool:
    if _rt("IS_WINDOWS"):
        p = _norm_win_str(str(path))
        r = _norm_win_str(str(root))
        r_prefix = r if r.endswith("/") else r + "/"
        return p == r or p.startswith(r_prefix)
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_strictly_under(path: Path, root: Path) -> bool:
    if _rt("IS_WINDOWS"):
        return _norm_win_str(str(path)) != _norm_win_str(str(root)) and _is_same_or_under(path, root)
    return path != root and _is_same_or_under(path, root)


def _is_allowed_electron_rel(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    first = parts[0]
    if _rt("IS_WINDOWS"):
        first_low = first.lower()
        if first_low == "cache":
            return len(parts) >= 2 and parts[1].lower() == "cache_data"
        if first_low in _ELECTRON_ALLOWED_TOP_LOWER:
            return True
        return fnmatch.fnmatch(first_low, "dawn*cache")
    if first == "Cache":
        return len(parts) >= 2 and parts[1] == "Cache_Data"
    if first in _ELECTRON_ALLOWED_TOP:
        return True
    return fnmatch.fnmatch(first, "Dawn*Cache")


def _check_single_sanctuary(candidate: Path, extra_roots: list[Path]) -> bool:
    home = _rt("HOME")
    is_win = _rt("IS_WINDOWS")
    top_user_roots = _rt("_TOP_USER_ROOTS")
    static_protected = _rt("_STATIC_PROTECTED_TREES")
    home_resolved = home.resolve(strict=False)
    electron_lower = {k.lower() for k in _ELECTRON_APPS}

    if is_win:
        cand_norm = _norm_win_str(str(candidate))
        for top_r in _windows_top_user_roots():
            if cand_norm == _norm_win_str(str(top_r)) or cand_norm == _norm_win_str(str(top_r.resolve(strict=False))):
                return True
        if _is_same_or_under(home_resolved, candidate):
            return True
        for tree in _windows_protected_trees():
            t_res = tree.resolve(strict=False)
            if _is_same_or_under(candidate, tree) or _is_same_or_under(tree, candidate):
                return True
            if _is_same_or_under(candidate, t_res) or _is_same_or_under(t_res, candidate):
                return True
        # Protect any OneDrive folder directly under HOME
        for h_root in (home, home_resolved):
            rel = _rel_parts_under(candidate, h_root)
            if rel and rel[0].lower().startswith("onedrive"):
                return True
        # Dynamic rclone prefix guard under temp / appdata / .cache
        for dyn_root in (
            Path(tempfile.gettempdir()),
            _win_localappdata(),
            _win_appdata(),
            home / ".cache",
            home_resolved / ".cache",
        ):
            rel = _rel_parts_under(candidate, dyn_root)
            if rel and rel[0].lower().startswith("rclone"):
                return True
        # Electron apps under %APPDATA%: default-deny allowlist of rebuildable caches only
        appdata_root = _win_appdata()
        for app_r in (appdata_root, appdata_root.resolve(strict=False)):
            rel = _rel_parts_under(candidate, app_r)
            if rel and rel[0].lower() in electron_lower and not _is_allowed_electron_rel(rel[1:]):
                return True
        # Firefox under %LOCALAPPDATA%\Mozilla\Firefox\Profiles: only <profile>\cache2\** permitted
        ff_win = _win_localappdata() / "Mozilla" / "Firefox" / "Profiles"
        for ff_root in (ff_win, ff_win.resolve(strict=False)):
            if _is_same_or_under(candidate, ff_root):
                rel = _rel_parts_under(candidate, ff_root)
                if rel is None or len(rel) < 2 or rel[1].lower() != "cache2":
                    return True
    else:
        if candidate in _SHALLOW_SYSTEM_ROOTS or candidate in top_user_roots:
            return True
        if any(candidate == r.resolve(strict=False) for r in top_user_roots):
            return True
        if _is_same_or_under(candidate, Path("/run")):
            return True

        if _is_same_or_under(home_resolved, candidate):
            return True

        for tree in static_protected:
            t_res = tree.resolve(strict=False)
            if _is_same_or_under(candidate, tree) or _is_same_or_under(tree, candidate):
                return True
            if _is_same_or_under(candidate, t_res) or _is_same_or_under(t_res, candidate):
                return True

        # Dynamic prefix protection in /tmp
        tmp_roots = {Path("/tmp"), Path("/tmp").resolve(strict=False)}
        for tmp_root in tmp_roots:
            if _is_strictly_under(candidate, tmp_root):
                first = candidate.relative_to(tmp_root).parts[0].lower()
                if first.startswith("rclone"):
                    return True

        # Flatpak: only ~/.var/app/<app>/cache/** is permitted
        for var_app in (home / ".var" / "app", home_resolved / ".var" / "app"):
            if _is_same_or_under(candidate, var_app):
                rel = candidate.relative_to(var_app).parts
                if len(rel) < 2 or rel[1] != "cache":
                    return True

        # Electron apps: default-deny allowlist of rebuildable caches only
        for cfg_root in (home / ".config", home_resolved / ".config"):
            if _is_strictly_under(candidate, cfg_root):
                rel = candidate.relative_to(cfg_root).parts
                if rel[0].lower() in electron_lower and not _is_allowed_electron_rel(rel[1:]):
                    return True

        # Firefox: only ~/.cache/mozilla/firefox/<profile>/cache2/** is permitted
        for ff_root in (home / ".cache" / "mozilla" / "firefox", home_resolved / ".cache" / "mozilla" / "firefox"):
            if _is_same_or_under(candidate, ff_root):
                rel = candidate.relative_to(ff_root).parts
                if len(rel) < 2 or rel[1] != "cache2":
                    return True

    # Cross-platform dynamic prefix protection in ~/.cache (incl. offload targets)
    cache_roots = {
        home / ".cache",
        home_resolved / ".cache",
        (home / ".cache").resolve(strict=False),
        *_OFFLOAD_CACHE_ROOTS,
        *(r.resolve(strict=False) for r in _OFFLOAD_CACHE_ROOTS),
    }
    for cache_root in cache_roots:
        rel = _rel_parts_under(candidate, cache_root)
        if rel:
            first = rel[0].lower()
            if first.startswith("mesa_shader_cache") or first.startswith("rclone"):
                return True

    # Workspace & dev sanctuary path components
    parts_low = _split_parts_low(candidate)
    if any(p in _SANCTUARY_PARTS for p in parts_low):
        return True
    for idx in range(len(parts_low) - 1):
        if parts_low[idx] == "target" and parts_low[idx + 1] == "debug":
            return True
    if parts_low and parts_low[-1] == "target":
        if (candidate / "debug").exists() or (candidate.parent / "Cargo.toml").is_file():
            return True

    # Protected basenames & extensions
    name_low = parts_low[-1] if (is_win and parts_low) else candidate.name.lower()
    if name_low in _SANCTUARY_BASENAMES or name_low.startswith(".env."):
        return True
    if is_win and (name_low.startswith("ntuser.dat") or name_low.startswith("usrclass.dat")):
        return True
    if candidate.suffix.lower() in _SANCTUARY_SUFFIXES or name_low.endswith(_SANCTUARY_MULTI_SUFFIXES):
        return True

    for excl in extra_roots:
        if _is_same_or_under(candidate, excl):
            return True
    return False


def is_sanctuary_path(
    path: Path | str,
    extra_excludes: Sequence[str | Path] | None = None,
) -> bool:
    """Fail-closed guard: returns True if path must never be mutated or deleted."""
    raw = str(path).strip()
    if not raw or "\x00" in raw:
        return True
    if raw in ("/", "\\"):
        return True
    raw_posix_low = raw.replace("\\", "/").rstrip("/").lower()
    if (
        not raw_posix_low
        or (len(raw_posix_low) == 2 and raw_posix_low[0].isalpha() and raw_posix_low[1] == ":")
        or raw_posix_low == "/run/user"
        or raw_posix_low.startswith("/run/user/")
        or raw_posix_low.startswith("/tmp/rclone")
        or raw_posix_low == "/data/antigravity-data/app/.context-mode"
        or raw_posix_low.startswith("/data/antigravity-data/app/.context-mode/")
    ):
        return True
    is_win = _rt("IS_WINDOWS")
    try:
        if is_win:
            expanded = os.path.expandvars(os.path.expanduser(raw))
            if len(expanded) >= 3 and expanded[1] == ":" and expanded[2] in ("\\", "/"):
                lexical = Path(expanded)
                resolved = lexical
            else:
                lexical = Path(os.path.abspath(expanded))
                resolved = lexical.resolve(strict=False)
        else:
            expanded = os.path.expanduser(raw)
            lexical = Path(os.path.abspath(expanded))
            resolved = lexical.resolve(strict=False)
    except (OSError, ValueError, RuntimeError):
        return True

    if lexical == lexical.parent or resolved == resolved.parent:
        return True

    extra_roots: list[Path] = []
    if extra_excludes:
        for item in extra_excludes:
            s = str(item).strip()
            if not s:
                continue
            try:
                p = Path(os.path.abspath(os.path.expanduser(s)))
                extra_roots.append(p)
                extra_roots.append(p.resolve(strict=False))
            except (OSError, ValueError, RuntimeError):
                return True

    return _check_single_sanctuary(lexical, extra_roots) or (
        resolved != lexical and _check_single_sanctuary(resolved, extra_roots)
    )


def _is_excluded(path: Path, extra_excludes: Sequence[str | Path]) -> bool:
    if not extra_excludes:
        return False
    try:
        lex = Path(os.path.abspath(os.path.expanduser(str(path))))
        res = lex.resolve(strict=False)
    except (OSError, ValueError, RuntimeError):
        return True
    for raw in extra_excludes:
        s = str(raw).strip()
        if not s:
            continue
        try:
            ex_lex = Path(os.path.abspath(os.path.expanduser(s)))
            ex_res = ex_lex.resolve(strict=False)
            if _is_same_or_under(lex, ex_lex) or _is_same_or_under(res, ex_res):
                return True
        except (OSError, ValueError, RuntimeError):
            return True
    return False


def _is_allowed_offload_target(path: Path) -> bool:
    """True if path resolves strictly under an allowed user offload cache mount (never Sanctuary)."""
    try:
        target = path.resolve(strict=False)
    except (OSError, ValueError, RuntimeError):
        return False
    if is_sanctuary_path(target):
        return False
    return any(_is_strictly_under(target, r.resolve(strict=False)) for r in _OFFLOAD_CACHE_ROOTS)


def _is_cleanable_dir(path: Path) -> bool:
    """True for regular dirs or symlinks pointing strictly into allowed offload cache roots."""
    if not path.is_symlink():
        return path.is_dir()
    return _is_allowed_offload_target(path) and path.resolve(strict=False).is_dir()


def _symlink_escapes(path: Path, allowed_parent: Path | None = None) -> bool:
    if not path.is_symlink():
        return False
    try:
        target = path.resolve(strict=False)
    except (OSError, RuntimeError):
        return True
    if is_sanctuary_path(target):
        return True
    if allowed_parent is not None:
        return not _is_same_or_under(target, allowed_parent.resolve(strict=False))
    return not _is_allowed_offload_target(path)


def _dir_size_bytes(path: Path) -> int:
    total = 0
    try:
        st = path.lstat()
    except OSError:
        return 0
    if path.is_symlink():
        if not _is_allowed_offload_target(path):
            return 0
        try:
            target = path.resolve(strict=False)
        except (OSError, RuntimeError):
            return 0
        if not target.is_dir():
            return 0
        stack = [target]
    elif not path.is_dir():
        return st.st_size
    else:
        stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _format_bytes(size_bytes: int) -> str:
    val = float(max(0, size_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TiB"


def _parse_human_size(text: str) -> int:
    m = _SIZE_RE.search(text or "")
    if not m:
        return 0
    num_s = m.group(1).replace(",", ".")
    unit = m.group(2).lower()
    try:
        return int(float(num_s) * _UNIT_MULT.get(unit, 1))
    except ValueError:
        return 0


def _run_cmd_c_locale(cmd: list[str], timeout_s: float = 20.0) -> tuple[int, str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    try:
        cp = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return cp.returncode, cp.stdout or "", cp.stderr or ""
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def _get_running_processes() -> tuple[set[str], set[str], bool]:
    if _rt("IS_WINDOWS"):
        rc, out, _ = _rt("run_cmd_platform")(["tasklist", "/FO", "CSV", "/NH"], timeout_s=10.0)
        if rc != 0:
            return set(), set(), False
        names: set[str] = set()
        cmdline_tokens: set[str] = set()
        for row in csv.reader(io.StringIO(out or "")):
            if not row:
                continue
            img = row[0].strip().lower()
            if not img or img.startswith("info:"):
                continue
            names.add(img)
            cmdline_tokens.add(img)
            if img.endswith(".exe"):
                names.add(img[:-4])
        return names, cmdline_tokens, True

    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return set(), set(), False
    names: set[str] = set()
    cmdline_tokens: set[str] = set()
    my_pid = str(os.getpid())
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return set(), set(), False

    for pid_dir in entries:
        if not pid_dir.name.isdigit() or pid_dir.name == my_pid:
            continue
        try:
            comm = (pid_dir / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
            if comm:
                names.add(comm)
        except OSError:
            pass
        try:
            exe_name = Path(os.readlink(pid_dir / "exe")).name.lower()
            if exe_name:
                names.add(exe_name)
        except OSError:
            pass
        try:
            raw = (pid_dir / "cmdline").read_bytes()
            if raw:
                argv0 = raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                if argv0:
                    base = Path(argv0).name.lower()
                    cmdline_tokens.add(base)
        except OSError:
            pass
    return names, cmdline_tokens, True


def _is_app_running(
    markers: Sequence[str],
    running_snapshot: tuple[set[str], set[str], bool] | None = None,
) -> bool:
    if not markers:
        return False
    names, cmd_tokens, ok = (
        running_snapshot if running_snapshot is not None else _rt("_get_running_processes")()
    )
    if not ok:
        return True  # fail-closed when process table cannot be inspected
    all_seen = names | cmd_tokens
    for marker in markers:
        m = marker.lower()
        m_base = m[:-4] if m.endswith(".exe") else m
        if m in all_seen or m_base in all_seen or f"{m_base}.exe" in all_seen:
            return True
        if any(tok.startswith(f"{m_base}-") and tok.endswith(".appimage") for tok in cmd_tokens):
            return True
    return False


def _has_open_handles_under(paths: Sequence[Path]) -> bool:
    if not paths:
        return False
    if _rt("IS_WINDOWS"):
        # Sample lock/index files first, then regular files up to a small cap via CreateFileW.
        checked = 0
        max_samples = 32
        priority: list[Path] = []
        regular: list[Path] = []
        stack = [p for p in paths if p.is_dir() and not p.is_symlink()]
        while stack and (len(priority) + len(regular)) < max_samples * 2:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            ep = Path(entry.path)
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(ep)
                            elif entry.is_file(follow_symlinks=False):
                                low = entry.name.lower()
                                if low in {"lock", "lockfile", "index"}:
                                    priority.append(ep)
                                elif len(regular) < max_samples:
                                    regular.append(ep)
                        except OSError:
                            continue
            except OSError:
                continue
        for fp in priority + regular:
            if checked >= max_samples:
                break
            checked += 1
            if is_file_locked_os(fp):
                return True
        return False

    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return True
    resolved_targets = [p.resolve(strict=False) for p in paths]
    my_pid = str(os.getpid())
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return True

    for pid_dir in entries:
        if not pid_dir.name.isdigit() or pid_dir.name == my_pid:
            continue
        fd_dir = pid_dir / "fd"
        try:
            for fd_entry in fd_dir.iterdir():
                try:
                    raw_target = os.readlink(fd_entry)
                except OSError:
                    continue
                if not raw_target.startswith("/"):
                    continue
                target_p = Path(raw_target)
                for root in resolved_targets:
                    if _is_same_or_under(target_p, root):
                        return True
        except OSError:
            continue
    return False


def _detect_unused_flatpak_runtimes() -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """Read-only detection of unused Flatpak runtimes. Returns (user_unused, system_unused)."""
    if not shutil.which("flatpak"):
        return [], []
    rc_app, out_app, _ = _run_cmd_c_locale(
        ["flatpak", "list", "--app", "--columns=runtime,installation"], timeout_s=15.0
    )
    rc_rt, out_rt, _ = _run_cmd_c_locale(
        ["flatpak", "list", "--runtime", "--columns=ref,size,installation"], timeout_s=15.0
    )
    if rc_app != 0 or rc_rt != 0:
        return [], []

    used_refs: dict[str, set[str]] = {"user": set(), "system": set()}
    for line in out_app.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        rt, inst = parts[0].strip(), parts[1].strip().lower()
        scope = "user" if "user" in inst else "system"
        if rt:
            used_refs[scope].add(rt)

    user_unused: list[tuple[str, int]] = []
    system_unused: list[tuple[str, int]] = []
    for line in out_rt.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        ref, size_txt, inst = parts[0].strip(), parts[1].strip(), parts[2].strip().lower()
        if not ref or ref.endswith(".Locale") or ref.endswith(".Debug"):
            continue
        scope = "user" if "user" in inst else "system"
        if ref in used_refs[scope]:
            continue
        # Only flag base/platform/SDK runtimes not referenced by installed apps
        if any(tok in ref for tok in (".Platform/", ".Sdk/")):
            size_b = _parse_human_size(size_txt)
            if scope == "user":
                user_unused.append((ref, size_b))
            else:
                system_unused.append((ref, size_b))
    return user_unused, system_unused


def _collect_electron_cache_dirs(app_dir: Path, excludes: Sequence[str]) -> list[Path]:
    found: list[Path] = []
    candidates: list[Path] = [
        app_dir / "Cache" / "Cache_Data",
        app_dir / "Code Cache",
        app_dir / "GPUCache",
        app_dir / "CachedData",
        app_dir / "CachedExtensionVSIXs",
        app_dir / "Crashpad",
        app_dir / "logs",
    ]
    try:
        for p in app_dir.glob("Dawn*Cache"):
            candidates.append(p)
    except OSError:
        pass
    for cpath in candidates:
        if cpath.is_dir() and not cpath.is_symlink() and not is_sanctuary_path(cpath, excludes):
            found.append(cpath)
    return sorted(set(found))


def _query_windows_recycle_bin() -> tuple[int, int] | None:
    if not _rt("IS_WINDOWS"):
        return None
    try:
        class _SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_uint32),
                ("i64Size", ctypes.c_int64),
                ("i64NumItems", ctypes.c_int64),
            ]

        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr != 0:
            return None
        return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        return None


def _scan_system_ro_windows() -> list[CleanupItem]:
    items: list[CleanupItem] = []
    sys_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    winsxs = sys_root / "WinSxS"
    items.append(
        CleanupItem(
            id="system_ro:win_winsxs",
            tier=TIER_SYSTEM_RO,
            category="system",
            label="Windows Component Store (WinSxS — lecture seule, admin requis)",
            action="system_ro",
            paths=[winsxs] if winsxs.exists() else [],
            size_bytes=0,
            item_count=0,
            copy_paste_cmd="Dism /Online /Cleanup-Image /StartComponentCleanup",
            selected_by_default=False,
            note="Executer dans PowerShell Administrateur (0 UAC auto)",
        )
    )

    cleanmgr_exe = sys_root / "System32" / "cleanmgr.exe"
    if shutil.which("cleanmgr") or cleanmgr_exe.is_file():
        items.append(
            CleanupItem(
                id="system_ro:win_cleanmgr",
                tier=TIER_SYSTEM_RO,
                category="system",
                label="Nettoyage de disque Windows (cleanmgr — lecture seule)",
                action="system_ro",
                paths=[],
                size_bytes=0,
                item_count=0,
                copy_paste_cmd="cleanmgr /sagerun:1",
                selected_by_default=False,
                note="Executer cleanmgr /sageset:1 une fois pour choisir les categories",
            )
        )

    rb = _query_windows_recycle_bin()
    rb_size, rb_count = rb if rb is not None else (0, 0)
    items.append(
        CleanupItem(
            id="system_ro:win_recycle_bin",
            tier=TIER_SYSTEM_RO,
            category="system",
            label="Corbeille Windows (Recycle Bin — lecture seule)",
            action="system_ro",
            paths=[],
            size_bytes=rb_size,
            item_count=rb_count,
            copy_paste_cmd="Clear-RecycleBin -Confirm",
            selected_by_default=False,
            note=(
                f"{rb_count} element(s) ({_format_bytes(rb_size)})"
                if rb is not None
                else "Taille indisponible (SHQueryRecycleBinW)"
            ),
        )
    )

    if shutil.which("winget"):
        items.append(
            CleanupItem(
                id="system_ro:win_winget",
                tier=TIER_SYSTEM_RO,
                category="system",
                label="Mises a jour paquets Windows (winget — lecture seule)",
                action="system_ro",
                paths=[],
                size_bytes=0,
                item_count=0,
                copy_paste_cmd="winget upgrade",
                selected_by_default=False,
                note="Verification manuelle recommandee",
            )
        )
    return items


def _scan_system_ro() -> list[CleanupItem]:
    if _rt("IS_WINDOWS"):
        return _scan_system_ro_windows()
    items: list[CleanupItem] = []

    apt_dir = Path("/var/cache/apt/archives")
    if apt_dir.is_dir():
        apt_bytes = 0
        deb_count = 0
        try:
            with os.scandir(apt_dir) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or entry.name == "lock":
                            continue
                        if entry.is_file(follow_symlinks=False) and entry.name.endswith(".deb"):
                            apt_bytes += entry.stat(follow_symlinks=False).st_size
                            deb_count += 1
                    except OSError:
                        continue
        except OSError:
            pass
        if apt_bytes > 0 or deb_count > 0:
            items.append(
                CleanupItem(
                    id="system_ro:apt_cache",
                    tier=TIER_SYSTEM_RO,
                    category="system",
                    label="Paquets APT en cache (/var/cache/apt/archives)",
                    action="system_ro",
                    paths=[apt_dir],
                    size_bytes=apt_bytes,
                    item_count=deb_count,
                    copy_paste_cmd="sudo apt clean && sudo apt autoremove --purge",
                    selected_by_default=False,
                )
            )

    journal_bytes = 0
    if shutil.which("journalctl"):
        rc, out, err = _run_cmd_c_locale(["journalctl", "--disk-usage"], timeout_s=10.0)
        if rc == 0:
            journal_bytes = _parse_human_size(f"{out}\n{err}")
    if journal_bytes == 0 and Path("/var/log/journal").is_dir():
        journal_bytes = _dir_size_bytes(Path("/var/log/journal"))
    if journal_bytes > 0:
        items.append(
            CleanupItem(
                id="system_ro:journal",
                tier=TIER_SYSTEM_RO,
                category="system",
                label="Journaux systemd (/var/log/journal)",
                action="system_ro",
                paths=[Path("/var/log/journal")],
                size_bytes=journal_bytes,
                item_count=1,
                copy_paste_cmd="sudo journalctl --vacuum-size=100M",
                selected_by_default=False,
            )
        )

    crash_dir = Path("/var/crash")
    if crash_dir.is_dir():
        crash_bytes = 0
        crash_count = 0
        try:
            with os.scandir(crash_dir) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or entry.name.endswith(".lock"):
                            continue
                        if entry.is_file(follow_symlinks=False):
                            crash_bytes += entry.stat(follow_symlinks=False).st_size
                            crash_count += 1
                    except OSError:
                        continue
        except OSError:
            pass
        if crash_count > 0:
            items.append(
                CleanupItem(
                    id="system_ro:crash_dumps",
                    tier=TIER_SYSTEM_RO,
                    category="system",
                    label="Rapports de crash (/var/crash)",
                    action="system_ro",
                    paths=[crash_dir],
                    size_bytes=crash_bytes,
                    item_count=crash_count,
                    copy_paste_cmd="sudo rm -f /var/crash/*.crash",
                    selected_by_default=False,
                )
            )
    return items


def build_system_ro_command(items: Sequence[CleanupItem]) -> str:
    """Build one deduplicated copy-paste command for SYSTEM_RO targets (never executed)."""
    cmds: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item.tier == TIER_SYSTEM_RO and item.copy_paste_cmd:
            cmd = item.copy_paste_cmd.strip()
            if cmd and cmd not in seen:
                seen.add(cmd)
                cmds.append(cmd)
    return ("; " if _rt("IS_WINDOWS") else " && ").join(cmds)


_ORIG_BINDINGS.update({k: globals()[k] for k in _PATCHABLE_NAMES})

__all__ = [
    "TIER_SAFE",
    "TIER_REVIEW",
    "TIER_SYSTEM_RO",
    "_ALLOWED_CLEAN_COMMANDS",
    "_ELECTRON_APPS",
    "_ELECTRON_ALLOWED_TOP",
    "_ELECTRON_ALLOWED_TOP_LOWER",
    "_FIREFOX_PROCESS_MARKERS",
    "_OFFLOAD_CACHE_ROOTS",
    "_SHALLOW_SYSTEM_ROOTS",
    "_TOP_USER_ROOTS",
    "_STATIC_PROTECTED_TREES",
    "_SANCTUARY_PARTS",
    "_SANCTUARY_BASENAMES",
    "_SANCTUARY_SUFFIXES",
    "_SANCTUARY_MULTI_SUFFIXES",
    "_RUST_SAFE_SUBDIRS",
    "_GRADLE_LOG_MAX_AGE_S",
    "_BACKUP_MAX_AGE_S",
    "_BACKUP_KEEP_NEWEST",
    "_BAK_RE",
    "_SIZE_RE",
    "_UNIT_MULT",
    "_win_appdata",
    "_win_localappdata",
    "_win_system_drive_root",
    "_temp_root",
    "_norm_win_str",
    "_split_parts_low",
    "_rel_parts_under",
    "_windows_top_user_roots",
    "_windows_protected_trees",
    "_resolve_clean_bin",
    "_first_cleanable_dir",
    "CleanupItem",
    "CleanupItemResult",
    "_is_same_or_under",
    "_is_strictly_under",
    "_is_allowed_electron_rel",
    "_check_single_sanctuary",
    "is_sanctuary_path",
    "_is_excluded",
    "_is_allowed_offload_target",
    "_is_cleanable_dir",
    "_symlink_escapes",
    "_dir_size_bytes",
    "_format_bytes",
    "_parse_human_size",
    "_run_cmd_c_locale",
    "_get_running_processes",
    "_is_app_running",
    "_has_open_handles_under",
    "_detect_unused_flatpak_runtimes",
    "_collect_electron_cache_dirs",
    "_query_windows_recycle_bin",
    "_scan_system_ro_windows",
    "_scan_system_ro",
    "build_system_ro_command",
]
