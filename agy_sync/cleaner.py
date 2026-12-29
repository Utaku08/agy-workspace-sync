"""agy_sync.cleaner — Ultra-safe 0-token Linux Mint & Windows dev cache scanner/cleaner."""
from __future__ import annotations

import concurrent.futures
import os
import shutil
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .cleaner_rules import (
    TIER_REVIEW,
    TIER_SAFE,
    TIER_SYSTEM_RO,
    CleanupItem,
    CleanupItemResult,
    _ALLOWED_CLEAN_COMMANDS,
    _BACKUP_KEEP_NEWEST,
    _BACKUP_MAX_AGE_S,
    _BAK_RE,
    _ELECTRON_ALLOWED_TOP,
    _ELECTRON_ALLOWED_TOP_LOWER,
    _ELECTRON_APPS,
    _FIREFOX_PROCESS_MARKERS,
    _GRADLE_LOG_MAX_AGE_S,
    _OFFLOAD_CACHE_ROOTS,
    _RUST_SAFE_SUBDIRS,
    _SANCTUARY_BASENAMES,
    _SANCTUARY_MULTI_SUFFIXES,
    _SANCTUARY_PARTS,
    _SANCTUARY_SUFFIXES,
    _SHALLOW_SYSTEM_ROOTS,
    _SIZE_RE,
    _STATIC_PROTECTED_TREES,
    _TOP_USER_ROOTS,
    _UNIT_MULT,
    _check_single_sanctuary,
    _collect_electron_cache_dirs,
    _detect_unused_flatpak_runtimes,
    _dir_size_bytes,
    _first_cleanable_dir,
    _format_bytes,
    _get_running_processes,
    _has_open_handles_under,
    _is_allowed_electron_rel,
    _is_allowed_offload_target,
    _is_app_running,
    _is_cleanable_dir,
    _is_excluded,
    _is_same_or_under,
    _is_strictly_under,
    _norm_win_str,
    _parse_human_size,
    _query_windows_recycle_bin,
    _rel_parts_under,
    _resolve_clean_bin,
    _run_cmd_c_locale,
    _scan_system_ro,
    _scan_system_ro_windows,
    _split_parts_low,
    _symlink_escapes,
    _temp_root,
    _win_appdata,
    _win_localappdata,
    _win_system_drive_root,
    _windows_protected_trees,
    _windows_top_user_roots,
    build_system_ro_command,
    is_sanctuary_path,
)
from .config import (
    CACHE_DIR,
    CLEANABLE_CACHE_DIRS,
    CLEANUP_LOG_PATH,
    CONFIG_DIR,
    EXCLUDED_DIRS,
    HOME,
    SENSITIVE_BASENAMES,
    SQLITE_EXTS,
    WorkspaceLock,
    run_cmd,
)
from .forensics import is_file_in_use
from .platform_compat import (
    IS_WINDOWS,
    is_owned_by_current_user,
    run_cmd_platform,
    safe_open_append_private,
)
from .scanner import discover_projects

def _scan_safe_project_and_tmp(
    projects: Sequence[Path],
    excludes: Sequence[str],
    tmp_min_age_s: float,
) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    py_cache_dirs: list[Path] = []
    py_cache_bytes = 0
    skip_dirs = EXCLUDED_DIRS - CLEANABLE_CACHE_DIRS

    for proj in projects:
        stack = [proj]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                continue
                            name = entry.name
                            p = Path(entry.path)
                            if name in CLEANABLE_CACHE_DIRS:
                                if not is_sanctuary_path(p, excludes):
                                    py_cache_dirs.append(p)
                                    py_cache_bytes += _dir_size_bytes(p)
                                continue
                            if name in skip_dirs:
                                continue
                            stack.append(p)
                        except OSError:
                            continue
            except OSError:
                continue

    if py_cache_dirs:
        items.append(
            CleanupItem(
                id="safe:project_py_caches",
                tier=TIER_SAFE,
                category="python",
                label="Caches Python/test projets (__pycache__, .pytest/.mypy/.ruff_cache)",
                action="rmtree",
                paths=sorted(py_cache_dirs),
                size_bytes=py_cache_bytes,
                item_count=len(py_cache_dirs),
                selected_by_default=True,
            )
        )

    now = time.time()
    tmp_targets: list[Path] = []
    tmp_bytes = 0
    tmp_root = _temp_root()
    patterns = ("agy_*", "*_pytest_cache") if IS_WINDOWS else ("*_pytest_cache", "agy_dl_*", "agy_sync_*")
    for pattern in patterns:
        try:
            for p in tmp_root.glob(pattern):
                if p.name.lower().startswith("rclone") or p.is_symlink():
                    continue
                if is_sanctuary_path(p, excludes):
                    continue
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if not is_owned_by_current_user(p) or (now - st.st_mtime) < tmp_min_age_s:
                    continue
                tmp_targets.append(p)
                tmp_bytes += _dir_size_bytes(p) if p.is_dir() else st.st_size
        except OSError:
            continue

    if tmp_targets:
        tmp_label = (
            "Caches %TEMP% temporaires (agy_*, *_pytest_cache > seuil)"
            if IS_WINDOWS
            else "Caches /tmp temporaires (pytest, agy_dl_*, agy_sync_* > seuil)"
        )
        items.append(
            CleanupItem(
                id="safe:tmp_stale",
                tier=TIER_SAFE,
                category="tmp",
                label=tmp_label,
                action="rmtree",
                paths=sorted(set(tmp_targets)),
                size_bytes=tmp_bytes,
                item_count=len(set(tmp_targets)),
                selected_by_default=True,
            )
        )
    return items


def _scan_safe_dev_pkg_caches(excludes: Sequence[str]) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    uv_bin = _resolve_clean_bin("uv")
    pip_bin = _resolve_clean_bin("pip3", "pip")
    npm_bin = _resolve_clean_bin("npm")
    pnpm_bin = _resolve_clean_bin("pnpm")
    yarn_bin = _resolve_clean_bin("yarn")
    go_bin = _resolve_clean_bin("go")

    if IS_WINDOWS:
        local = _win_localappdata()
        appdata = _win_appdata()
        uv_env = os.environ.get("UV_CACHE_DIR", "").strip()
        go_env = os.environ.get("GOCACHE", "").strip()
        uv_dir = _first_cleanable_dir(Path(uv_env) if uv_env else None, local / "uv" / "cache", HOME / ".cache" / "uv")
        pip_dir = _first_cleanable_dir(local / "pip" / "Cache", HOME / ".cache" / "pip")
        npm_dir = _first_cleanable_dir(local / "npm-cache", appdata / "npm-cache", HOME / ".npm")
        pnpm_dir = _first_cleanable_dir(local / "pnpm" / "store", local / "pnpm-store", HOME / ".pnpm-store")
        yarn_dir = _first_cleanable_dir(local / "Yarn" / "Cache", HOME / ".cache" / "yarn")
        go_dir = _first_cleanable_dir(Path(go_env) if go_env else None, local / "go-build", HOME / ".cache" / "go-build")
        dev_dirs = (
            (_first_cleanable_dir(local / "ruff" / "cache", HOME / ".cache" / "ruff"), "ruff", "Cache ruff (%LOCALAPPDATA%\\ruff\\cache)"),
            (_first_cleanable_dir(local / "mypy", HOME / ".cache" / "mypy"), "mypy", "Cache mypy (%LOCALAPPDATA%\\mypy)"),
            (_first_cleanable_dir(local / "node-gyp" / "Cache", HOME / ".cache" / "node-gyp"), "node-gyp", "Cache node-gyp (%LOCALAPPDATA%\\node-gyp\\Cache)"),
        )
    else:
        uv_dir = HOME / ".cache" / "uv"
        pip_dir = HOME / ".cache" / "pip"
        npm_dir = HOME / ".npm"
        pnpm_dir = next(
            (
                d
                for d in (
                    HOME / ".local" / "share" / "pnpm" / "store",
                    HOME / ".pnpm-store",
                    HOME / ".cache" / "pnpm",
                )
                if d.is_dir() and not d.is_symlink()
            ),
            None,
        )
        yarn_dir = HOME / ".cache" / "yarn"
        go_dir = HOME / ".cache" / "go-build"
        dev_dirs = (
            (HOME / ".cache" / "ruff", "ruff", "Cache ruff (~/.cache/ruff)"),
            (HOME / ".cache" / "mypy", "mypy", "Cache mypy (~/.cache/mypy)"),
            (HOME / ".cache" / "node-gyp", "node-gyp", "Cache node-gyp (~/.cache/node-gyp)"),
        )

    cli_specs = [
        ("safe:uv_prune", uv_bin, uv_dir, [uv_bin or "uv", "cache", "prune"] if IS_WINDOWS else ["uv", "cache", "prune"], "uv cache prune", "Cache uv (prune CLI natif)"),
        ("safe:pip_purge", pip_bin, pip_dir, [pip_bin or "pip", "cache", "purge"], "pip cache purge", "Cache pip (purge CLI natif)"),
        ("safe:npm_clean", npm_bin, npm_dir, [npm_bin or "npm", "cache", "clean", "--force"] if IS_WINDOWS else ["npm", "cache", "clean", "--force"], "npm cache clean --force", "Cache npm (CLI natif)"),
        ("safe:pnpm_prune", pnpm_bin, pnpm_dir, [pnpm_bin or "pnpm", "store", "prune"] if IS_WINDOWS else ["pnpm", "store", "prune"], "pnpm store prune", "Store pnpm (prune CLI natif)"),
        ("safe:yarn_clean", yarn_bin, yarn_dir, [yarn_bin or "yarn", "cache", "clean"] if IS_WINDOWS else ["yarn", "cache", "clean"], "yarn cache clean", "Cache yarn (CLI natif)"),
        ("safe:go_clean", go_bin, go_dir, [go_bin or "go", "clean", "-cache", "-testcache"] if IS_WINDOWS else ["go", "clean", "-cache", "-testcache"], "go clean -cache -testcache", "Cache build/test Go (CLI natif)"),
    ]
    for item_id, binary, target_dir, cmd, note, label in cli_specs:
        if not binary or target_dir is None or not _is_cleanable_dir(target_dir):
            continue
        if _is_excluded(target_dir, excludes):
            continue
        size_b = _dir_size_bytes(target_dir)
        if size_b <= 0:
            continue
        items.append(
            CleanupItem(
                id=item_id,
                tier=TIER_SAFE,
                category="pkg_cache",
                label=label,
                action="command",
                paths=[target_dir],
                size_bytes=size_b,
                item_count=1,
                command=cmd,
                selected_by_default=True,
                note=note,
            )
        )

    for sub, cache_key, label in dev_dirs:
        if sub is not None and _is_cleanable_dir(sub) and not is_sanctuary_path(sub, excludes):
            size_b = _dir_size_bytes(sub)
            if size_b > 0:
                items.append(
                    CleanupItem(
                        id=f"safe:cache_{cache_key}",
                        tier=TIER_SAFE,
                        category="dev_cache",
                        label=label,
                        action="dir_contents",
                        paths=[sub],
                        size_bytes=size_b,
                        item_count=1,
                        selected_by_default=True,
                    )
                )
    return items


def _scan_safe_rust(projects: Sequence[Path], excludes: Sequence[str]) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    for cargo_dir, item_id, label in (
        (
            HOME / ".cargo" / "registry" / "cache",
            "safe:cargo_registry_cache",
            "Archives crates ~/.cargo/registry/cache (re-telechargeables)",
        ),
        (
            HOME / ".cargo" / "registry" / "src",
            "safe:cargo_registry_src",
            "Sources crates extraites ~/.cargo/registry/src (re-extraites au build)",
        ),
        (
            HOME / ".cargo" / "tmp",
            "safe:cargo_tmp",
            "Temporaires Cargo ~/.cargo/tmp",
        ),
    ):
        if _is_cleanable_dir(cargo_dir) and not is_sanctuary_path(cargo_dir, excludes):
            size_b = _dir_size_bytes(cargo_dir)
            if size_b > 0:
                items.append(
                    CleanupItem(
                        id=item_id,
                        tier=TIER_SAFE,
                        category="rust",
                        label=label,
                        action="dir_contents",
                        paths=[cargo_dir],
                        size_bytes=size_b,
                        item_count=1,
                        selected_by_default=True,
                    )
                )

    rust_dirs: list[Path] = []
    rust_bytes = 0
    for proj in projects:
        target_dir = proj / "target"
        if not target_dir.is_dir() or target_dir.is_symlink():
            continue
        if not (proj / "Cargo.toml").is_file() and not any((target_dir / s).is_dir() for s in _RUST_SAFE_SUBDIRS):
            continue
        for sub_name in _RUST_SAFE_SUBDIRS:
            sub = target_dir / sub_name
            if sub.is_dir() and not sub.is_symlink() and not is_sanctuary_path(sub, excludes):
                sz = _dir_size_bytes(sub)
                if sz > 0:
                    rust_dirs.append(sub)
                    rust_bytes += sz

    if rust_dirs:
        items.append(
            CleanupItem(
                id="safe:rust_project_targets",
                tier=TIER_SAFE,
                category="rust",
                label="Rust target/{release,incremental,doc} (preserve target/debug/deps/)",
                action="rmtree",
                paths=sorted(rust_dirs),
                size_bytes=rust_bytes,
                item_count=len(rust_dirs),
                selected_by_default=True,
            )
        )
    return items


def _scan_safe_mint_and_flatpak(excludes: Sequence[str]) -> tuple[list[CleanupItem], list[CleanupItem]]:
    if IS_WINDOWS:
        return [], []
    safe_items: list[CleanupItem] = []
    sys_items: list[CleanupItem] = []

    for sub, item_id, label in (
        (HOME / ".cache" / "thumbnails", "safe:mint_thumbnails", "Miniatures Nemo (~/.cache/thumbnails)"),
        (HOME / ".cache" / "fontconfig", "safe:mint_fontconfig", "Cache fontconfig (~/.cache/fontconfig)"),
    ):
        if sub.is_dir() and not sub.is_symlink() and not is_sanctuary_path(sub, excludes):
            sz = _dir_size_bytes(sub)
            if sz > 0:
                safe_items.append(
                    CleanupItem(
                        id=item_id,
                        tier=TIER_SAFE,
                        category="mint_cache",
                        label=label,
                        action="dir_contents",
                        paths=[sub],
                        size_bytes=sz,
                        item_count=1,
                        selected_by_default=True,
                    )
                )

    var_app = HOME / ".var" / "app"
    if var_app.is_dir() and not var_app.is_symlink():
        fp_caches: list[Path] = []
        fp_bytes = 0
        try:
            for app_dir in sorted(var_app.iterdir()):
                if app_dir.is_symlink() or not app_dir.is_dir():
                    continue
                cache_sub = app_dir / "cache"
                if cache_sub.is_dir() and not cache_sub.is_symlink() and not is_sanctuary_path(cache_sub, excludes):
                    sz = _dir_size_bytes(cache_sub)
                    if sz > 0:
                        fp_caches.append(cache_sub)
                        fp_bytes += sz
        except OSError:
            pass
        if fp_caches:
            safe_items.append(
                CleanupItem(
                    id="safe:flatpak_app_caches",
                    tier=TIER_SAFE,
                    category="flatpak",
                    label="Caches apps Flatpak (~/.var/app/*/cache uniquement)",
                    action="dir_contents",
                    paths=fp_caches,
                    size_bytes=fp_bytes,
                    item_count=len(fp_caches),
                    selected_by_default=True,
                )
            )

    user_unused, system_unused = _detect_unused_flatpak_runtimes()
    if user_unused:
        safe_items.append(
            CleanupItem(
                id="safe:flatpak_unused_user",
                tier=TIER_SAFE,
                category="flatpak",
                label="Runtimes Flatpak user inutilises",
                action="command",
                paths=[],
                size_bytes=sum(s for _, s in user_unused),
                item_count=len(user_unused),
                command=["flatpak", "uninstall", "--user", "--unused", "-y"],
                selected_by_default=True,
                note=", ".join(r for r, _ in user_unused[:5]),
            )
        )
    if system_unused:
        sys_items.append(
            CleanupItem(
                id="system_ro:flatpak_unused_system",
                tier=TIER_SYSTEM_RO,
                category="flatpak",
                label="Runtimes Flatpak systeme inutilises (lecture seule)",
                action="system_ro",
                size_bytes=sum(s for _, s in system_unused),
                item_count=len(system_unused),
                copy_paste_cmd="flatpak uninstall --unused",
                selected_by_default=False,
                note=", ".join(r for r, _ in system_unused[:5]),
            )
        )
    return safe_items, sys_items


def _scan_safe_gradle(excludes: Sequence[str]) -> list[CleanupItem]:
    items: list[CleanupItem] = []
    now = time.time()
    daemon_dir = HOME / ".gradle" / "daemon"
    old_logs: list[Path] = []
    log_bytes = 0
    if daemon_dir.is_dir() and not daemon_dir.is_symlink():
        for pattern in ("*.out.log", "*/*.out.log"):
            try:
                for p in daemon_dir.glob(pattern):
                    if p.is_symlink() or not p.is_file() or is_sanctuary_path(p, excludes):
                        continue
                    try:
                        st = p.lstat()
                    except OSError:
                        continue
                    if (now - st.st_mtime) > _GRADLE_LOG_MAX_AGE_S:
                        old_logs.append(p)
                        log_bytes += st.st_size
            except OSError:
                continue
    if old_logs:
        items.append(
            CleanupItem(
                id="safe:gradle_daemon_logs",
                tier=TIER_SAFE,
                category="gradle",
                label="Logs daemon Gradle > 7j (~/.gradle/daemon/*.out.log)",
                action="unlink",
                paths=sorted(set(old_logs)),
                size_bytes=log_bytes,
                item_count=len(set(old_logs)),
                selected_by_default=True,
            )
        )

    caches_dir = HOME / ".gradle" / "caches"
    build_caches: list[Path] = []
    bc_bytes = 0
    if _is_cleanable_dir(caches_dir):
        try:
            for p in sorted(caches_dir.glob("build-cache-*")):
                if p.is_dir() and not p.is_symlink() and not is_sanctuary_path(p, excludes):
                    sz = _dir_size_bytes(p)
                    if sz > 0:
                        build_caches.append(p)
                        bc_bytes += sz
        except OSError:
            pass
    if build_caches:
        items.append(
            CleanupItem(
                id="safe:gradle_build_caches",
                tier=TIER_SAFE,
                category="gradle",
                label="Build caches Gradle (~/.gradle/caches/build-cache-*)",
                action="rmtree",
                paths=build_caches,
                size_bytes=bc_bytes,
                item_count=len(build_caches),
                selected_by_default=True,
            )
        )
    return items


def _scan_safe_sqlite(projects: Sequence[Path], excludes: Sequence[str]) -> list[CleanupItem]:
    unlocked: list[Path] = []
    locked: list[Path] = []
    unlocked_wal_bytes = 0
    seen: set[Path] = set()

    for proj in projects:
        stack: list[tuple[Path, bool]] = [(proj, True)]
        while stack:
            cur, is_root = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            name = entry.name
                            p = Path(entry.path)
                            if entry.is_dir(follow_symlinks=False):
                                if name in EXCLUDED_DIRS:
                                    if name == "data" and is_root:
                                        stack.append((p, False))
                                    continue
                                stack.append((p, False))
                            elif p.suffix.lower() in SQLITE_EXTS and name.lower() not in SENSITIVE_BASENAMES:
                                res = p.resolve(strict=False)
                                if res in seen or _is_excluded(p, excludes):
                                    continue
                                seen.add(res)
                                if is_file_in_use(p):
                                    locked.append(p)
                                else:
                                    unlocked.append(p)
                                    wal = Path(f"{p}-wal")
                                    if wal.is_file() and not wal.is_symlink():
                                        try:
                                            unlocked_wal_bytes += wal.lstat().st_size
                                        except OSError:
                                            pass
                        except OSError:
                            continue
            except OSError:
                continue

    items: list[CleanupItem] = []
    if unlocked:
        items.append(
            CleanupItem(
                id="safe:sqlite_maintain",
                tier=TIER_SAFE,
                category="sqlite",
                label="Maintenance SQLite projets (WAL checkpoint PASSIVE + optimize)",
                action="sqlite_maintain",
                paths=sorted(unlocked),
                size_bytes=unlocked_wal_bytes,
                item_count=len(unlocked),
                selected_by_default=True,
                note=f"{len(unlocked)} DB(s) deverrouillee(s)",
            )
        )
    if locked:
        items.append(
            CleanupItem(
                id="safe:sqlite_locked",
                tier=TIER_SAFE,
                category="sqlite",
                label="Bases SQLite ouvertes (ignorees par securite)",
                action="sqlite_maintain",
                paths=sorted(locked),
                size_bytes=0,
                item_count=len(locked),
                selected_by_default=False,
                busy=True,
                busy_reason=f"BUSY ({len(locked)} DB ouverte(s))",
            )
        )
    return items


def _scan_stale_backups(projects: Sequence[Path], excludes: Sequence[str]) -> list[CleanupItem]:
    now = time.time()
    groups: dict[tuple[Path, str], list[tuple[float, int, Path]]] = {}
    roots = list(projects) + [CONFIG_DIR, CACHE_DIR]
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            continue
        stack = [root]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            name = entry.name
                            p = Path(entry.path)
                            if entry.is_dir(follow_symlinks=False):
                                if name in EXCLUDED_DIRS:
                                    continue
                                stack.append(p)
                                continue
                            m = _BAK_RE.match(name)
                            if not m or is_sanctuary_path(p, excludes):
                                continue
                            base_name = m.group(1)
                            if is_sanctuary_path(p.parent / base_name, excludes):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            groups.setdefault((p.parent, base_name), []).append((st.st_mtime, st.st_size, p))
                        except OSError:
                            continue
            except OSError:
                continue

    stale: list[Path] = []
    stale_bytes = 0
    for entries in groups.values():
        entries.sort(key=lambda t: t[0], reverse=True)
        for mtime, sz, p in entries[_BACKUP_KEEP_NEWEST:]:
            if (now - mtime) > _BACKUP_MAX_AGE_S:
                stale.append(p)
                stale_bytes += sz
    if not stale:
        return []
    return [
        CleanupItem(
            id="review:stale_backups",
            tier=TIER_REVIEW,
            category="backups",
            label="Anciens fichiers *.bak.* > 14j (2 plus recents toujours conserves)",
            action="unlink",
            paths=sorted(stale),
            size_bytes=stale_bytes,
            item_count=len(stale),
            selected_by_default=False,
        )
    ]


def _scan_review_targets(
    projects: Sequence[Path],
    excludes: Sequence[str],
    running_procs: tuple[set[str], set[str], bool],
) -> list[CleanupItem]:
    items: list[CleanupItem] = []

    # Electron / IDE / Antigravity rebuildable caches
    electron_base = _win_appdata() if IS_WINDOWS else (HOME / ".config")
    for app_name, markers in _ELECTRON_APPS.items():
        app_dir = electron_base / app_name
        if not app_dir.is_dir() or app_dir.is_symlink():
            continue
        cache_dirs = _collect_electron_cache_dirs(app_dir, excludes)
        if not cache_dirs:
            continue
        total_b = sum(_dir_size_bytes(d) for d in cache_dirs)
        if total_b <= 0:
            continue
        is_busy = _is_app_running(markers, running_procs) or _has_open_handles_under(cache_dirs)
        items.append(
            CleanupItem(
                id=f"review:electron:{app_name.lower()}",
                tier=TIER_REVIEW,
                category="electron",
                label=f"Caches {app_name} (rebuildables uniquement)",
                action="dir_contents",
                paths=cache_dirs,
                size_bytes=total_b,
                item_count=len(cache_dirs),
                selected_by_default=False,
                busy=is_busy,
                busy_reason=f"BUSY ({app_name} actif)" if is_busy else None,
                process_markers=markers,
            )
        )

    # Firefox cache2 only (skip PSD symlinks & running Firefox)
    ff_root = (
        _win_localappdata() / "Mozilla" / "Firefox" / "Profiles"
        if IS_WINDOWS
        else HOME / ".cache" / "mozilla" / "firefox"
    )
    if ff_root.is_dir() and not ff_root.is_symlink():
        ff_caches: list[Path] = []
        ff_bytes = 0
        try:
            for prof in sorted(ff_root.iterdir()):
                if prof.is_symlink() or not prof.is_dir():
                    continue
                c2 = prof / "cache2"
                if c2.is_dir() and not c2.is_symlink() and not is_sanctuary_path(c2, excludes):
                    sz = _dir_size_bytes(c2)
                    if sz > 0:
                        ff_caches.append(c2)
                        ff_bytes += sz
        except OSError:
            pass
        if ff_caches:
            ff_busy = _is_app_running(_FIREFOX_PROCESS_MARKERS, running_procs) or _has_open_handles_under(ff_caches)
            items.append(
                CleanupItem(
                    id="review:firefox_cache2",
                    tier=TIER_REVIEW,
                    category="browser",
                    label="Cache Firefox (cache2 uniquement, hors PSD/profils)",
                    action="dir_contents",
                    paths=ff_caches,
                    size_bytes=ff_bytes,
                    item_count=len(ff_caches),
                    selected_by_default=False,
                    busy=ff_busy,
                    busy_reason="BUSY (firefox actif)" if ff_busy else None,
                    process_markers=_FIREFOX_PROCESS_MARKERS,
                )
            )

    # User Trash (POSIX only; Windows exposes Recycle Bin info in SYSTEM_RO)
    if not IS_WINDOWS:
        trash_dirs = [HOME / ".local" / "share" / "Trash" / "files", HOME / ".local" / "share" / "Trash" / "info"]
        active_trash = [d for d in trash_dirs if d.is_dir() and not d.is_symlink() and not is_sanctuary_path(d, excludes)]
        if active_trash:
            trash_bytes = sum(_dir_size_bytes(d) for d in active_trash)
            trash_count = sum(1 for d in active_trash for _ in d.iterdir()) if trash_bytes >= 0 else 0
            if trash_count > 0 or trash_bytes > 0:
                items.append(
                    CleanupItem(
                        id="review:trash",
                        tier=TIER_REVIEW,
                        category="trash",
                        label="Corbeille utilisateur (~/.local/share/Trash/{files,info})",
                        action="dir_contents",
                        paths=active_trash,
                        size_bytes=trash_bytes,
                        item_count=trash_count,
                        selected_by_default=False,
                    )
                )

    items.extend(_scan_stale_backups(projects, excludes))

    # Full uv cache clean (stronger than safe prune)
    uv_bin = _resolve_clean_bin("uv")
    if IS_WINDOWS:
        uv_env = os.environ.get("UV_CACHE_DIR", "").strip()
        uv_cache = _first_cleanable_dir(
            Path(uv_env) if uv_env else None,
            _win_localappdata() / "uv" / "cache",
            HOME / ".cache" / "uv",
        )
    else:
        uv_cache = HOME / ".cache" / "uv"
    if uv_bin and uv_cache is not None and uv_cache.is_dir() and not uv_cache.is_symlink() and not _is_excluded(uv_cache, excludes):
        sz = _dir_size_bytes(uv_cache)
        if sz > 0:
            items.append(
                CleanupItem(
                    id="review:uv_clean_full",
                    tier=TIER_REVIEW,
                    category="pkg_cache",
                    label="Cache uv complet (uv cache clean — re-telechargement requis)",
                    action="command",
                    paths=[uv_cache],
                    size_bytes=sz,
                    item_count=1,
                    command=[uv_bin, "cache", "clean"] if IS_WINDOWS else ["uv", "cache", "clean"],
                    selected_by_default=False,
                    note="uv cache clean",
                )
            )

    browser_bins = (
        (
            (_first_cleanable_dir(_win_localappdata() / "ms-playwright", HOME / ".cache" / "ms-playwright"), "review:ms_playwright", "Navigateurs Playwright (%LOCALAPPDATA%\\ms-playwright)"),
            (HOME / ".cache" / "puppeteer", "review:puppeteer", "Navigateurs Puppeteer (~/.cache/puppeteer)"),
        )
        if IS_WINDOWS
        else (
            (HOME / ".cache" / "ms-playwright", "review:ms_playwright", "Navigateurs Playwright (~/.cache/ms-playwright)"),
            (HOME / ".cache" / "puppeteer", "review:puppeteer", "Navigateurs Puppeteer (~/.cache/puppeteer)"),
        )
    )
    for sub, item_id, label in browser_bins:
        if sub is not None and sub.is_dir() and not sub.is_symlink() and not is_sanctuary_path(sub, excludes):
            sz = _dir_size_bytes(sub)
            if sz > 0:
                items.append(
                    CleanupItem(
                        id=item_id,
                        tier=TIER_REVIEW,
                        category="browser_bin",
                        label=label,
                        action="rmtree",
                        paths=[sub],
                        size_bytes=sz,
                        item_count=1,
                        selected_by_default=False,
                    )
                )
    return items


def scan_cleanup_targets(
    cfg: dict[str, Any],
    projects: Sequence[Path] | None = None,
) -> dict[str, list[CleanupItem]]:
    """Parallel read-only scan returning SAFE, REVIEW and SYSTEM_RO CleanupItem lists."""
    project_list = list(projects) if projects is not None else discover_projects(cfg)
    raw_excl = cfg.get("cleanup_exclude_paths") or []
    excludes = [str(x).strip() for x in raw_excl if isinstance(x, str) and x.strip()]
    try:
        tmp_min_age_s = max(0.0, float(cfg.get("cleanup_tmp_min_age_hours", 24))) * 3600.0
    except (TypeError, ValueError):
        tmp_min_age_s = 24 * 3600.0

    running_procs = _get_running_processes()
    workers = min(8, max(2, int(cfg.get("max_workers", 4))))

    safe_items: list[CleanupItem] = []
    review_items: list[CleanupItem] = []
    system_items: list[CleanupItem] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        f_proj_tmp = pool.submit(_scan_safe_project_and_tmp, project_list, excludes, tmp_min_age_s)
        f_pkg = pool.submit(_scan_safe_dev_pkg_caches, excludes)
        f_rust = pool.submit(_scan_safe_rust, project_list, excludes)
        f_mint_fp = pool.submit(_scan_safe_mint_and_flatpak, excludes)
        f_gradle = pool.submit(_scan_safe_gradle, excludes)
        f_sqlite = pool.submit(_scan_safe_sqlite, project_list, excludes)
        f_review = pool.submit(_scan_review_targets, project_list, excludes, running_procs)
        f_sys = pool.submit(_scan_system_ro)

        for fut in (f_proj_tmp, f_pkg, f_rust, f_gradle, f_sqlite):
            safe_items.extend(fut.result())
        fp_safe, fp_sys = f_mint_fp.result()
        safe_items.extend(fp_safe)
        system_items.extend(fp_sys)
        review_items.extend(f_review.result())
        system_items.extend(f_sys.result())

    for bucket in (safe_items, review_items, system_items):
        bucket.sort(key=lambda x: (-x.size_bytes, x.id))

    return {
        TIER_SAFE: safe_items,
        TIER_REVIEW: review_items,
        TIER_SYSTEM_RO: system_items,
    }


def _safe_rmtree_checked(root: Path, excludes: Sequence[str]) -> tuple[int, str | None]:
    """Bottom-up removal verifying no escaping symlinks or sanctuary paths."""
    if is_sanctuary_path(root, excludes) or root.is_symlink():
        return 0, f"sanctuary refused: {root}"
    before = _dir_size_bytes(root)
    root_res = root.resolve(strict=False)
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        cur = Path(dirpath)
        for fname in filenames:
            fp = cur / fname
            if fp.is_symlink():
                if _symlink_escapes(fp, root_res):
                    continue
                try:
                    fp.unlink()
                except OSError:
                    continue
                continue
            if is_sanctuary_path(fp, excludes):
                return max(0, before - _dir_size_bytes(root)), f"sanctuary refused: {fp}"
            try:
                fp.unlink()
            except OSError:
                continue
        for dname in dirnames:
            dp = cur / dname
            if dp.is_symlink():
                if _symlink_escapes(dp, root_res):
                    continue
                try:
                    dp.unlink()
                except OSError:
                    continue
                continue
            if is_sanctuary_path(dp, excludes):
                return max(0, before - _dir_size_bytes(root)), f"sanctuary refused: {dp}"
            try:
                dp.rmdir()
            except OSError:
                continue
    try:
        root.rmdir()
    except OSError as exc:
        return max(0, before - _dir_size_bytes(root)), str(exc)
    return max(0, before - _dir_size_bytes(root)), None


def _clean_dir_contents_checked(root: Path, excludes: Sequence[str]) -> tuple[int, str | None]:
    if is_sanctuary_path(root, excludes):
        return 0, f"sanctuary refused: {root}"
    if root.is_symlink():
        if not _is_allowed_offload_target(root):
            return 0, f"sanctuary refused: {root}"
        target_root = root.resolve(strict=False)
        if not target_root.is_dir() or is_sanctuary_path(target_root, excludes):
            return 0, f"sanctuary refused: {root}"
    else:
        target_root = root
    before = _dir_size_bytes(target_root)
    root_res = target_root.resolve(strict=False)
    err_msg: str | None = None
    try:
        with os.scandir(target_root) as it:
            for entry in it:
                child = Path(entry.path)
                if child.is_symlink():
                    if _symlink_escapes(child, root_res):
                        continue
                    try:
                        child.unlink()
                    except OSError as exc:
                        err_msg = str(exc)
                    continue
                if is_sanctuary_path(child, excludes):
                    return max(0, before - _dir_size_bytes(target_root)), f"sanctuary refused: {child}"
                if child.is_dir():
                    _, sub_err = _safe_rmtree_checked(child, excludes)
                    if sub_err:
                        err_msg = sub_err
                else:
                    try:
                        child.unlink()
                    except OSError as exc:
                        err_msg = str(exc)
    except OSError as exc:
        err_msg = str(exc)
    return max(0, before - _dir_size_bytes(target_root)), err_msg


def _append_cleanup_log(log_path: Path, results: Sequence[CleanupItemResult]) -> None:
    if not results:
        return
    try:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines = [
            f"{ts} tier={r.tier} status={r.status} id={r.id} freed={r.freed_bytes} ({_format_bytes(r.freed_bytes)}) detail={r.detail}\n"
            for r in results
        ]
        with safe_open_append_private(log_path) as fh:
            fh.write("".join(lines))
    except OSError:
        pass


def _execute_item(
    item: CleanupItem,
    dry_run: bool,
    excludes: Sequence[str],
    tmp_min_age_s: float,
    running_procs: tuple[set[str], set[str], bool],
) -> CleanupItemResult:
    if item.tier == TIER_SYSTEM_RO or item.action == "system_ro":
        return CleanupItemResult(
            item.id, item.tier, item.label, item.action, "skipped_system_ro",
            0, item.copy_paste_cmd or "",
        )
    if item.busy or (item.process_markers and _is_app_running(item.process_markers, running_procs)):
        return CleanupItemResult(
            item.id, item.tier, item.label, item.action, "skipped_busy",
            0, item.busy_reason or "process active",
        )

    if item.action in {"rmtree", "unlink", "dir_contents"}:
        if item.process_markers and _has_open_handles_under(item.paths):
            return CleanupItemResult(
                item.id, item.tier, item.label, item.action, "skipped_busy",
                0, "open file handles",
            )
        tmp_root = _temp_root()
        tmp_roots = (tmp_root, tmp_root.resolve(strict=False))
        now = time.time()
        valid_paths: list[Path] = []
        for p in item.paths:
            if is_sanctuary_path(p, excludes):
                return CleanupItemResult(
                    item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                    0, f"refused: {p}",
                )
            if p.is_symlink():
                offload_ok = (
                    item.action in {"dir_contents", "command"}
                    and _is_allowed_offload_target(p)
                    and p.resolve(strict=False).is_dir()
                )
                if not offload_ok:
                    return CleanupItemResult(
                        item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                        0, f"refused: {p}",
                    )
            elif _symlink_escapes(p):
                return CleanupItemResult(
                    item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                    0, f"refused: {p}",
                )
            if not p.exists():
                continue
            if item.category == "tmp":
                p_res = p.resolve(strict=False)
                if not any(_is_strictly_under(p_res, tr) for tr in tmp_roots):
                    return CleanupItemResult(
                        item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                        0, f"tmp escape refused: {p}",
                    )
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if not is_owned_by_current_user(p) or (now - st.st_mtime) < tmp_min_age_s:
                    return CleanupItemResult(
                        item.id, item.tier, item.label, item.action, "skipped_excluded",
                        0, f"tmp guard refused: {p}",
                    )
            valid_paths.append(p)

        if not valid_paths:
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "skipped_missing", 0, "missing")

        if dry_run:
            measured = sum(_dir_size_bytes(p) if p.is_dir() else p.lstat().st_size for p in valid_paths if p.exists())
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "dry_run", measured, f"{len(valid_paths)} target(s)")

        freed = 0
        errors: list[str] = []
        for p in valid_paths:
            if item.action == "unlink":
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    sz = p.lstat().st_size
                    p.unlink(missing_ok=True)
                    freed += sz
                except OSError as exc:
                    errors.append(str(exc))
            elif item.action == "rmtree":
                if p.is_dir():
                    delta, err = _safe_rmtree_checked(p, excludes)
                    freed += delta
                    if err:
                        errors.append(err)
                elif p.is_file() and not p.is_symlink():
                    try:
                        sz = p.lstat().st_size
                        p.unlink(missing_ok=True)
                        freed += sz
                    except OSError as exc:
                        errors.append(str(exc))
            elif item.action == "dir_contents":
                delta, err = _clean_dir_contents_checked(p, excludes)
                freed += delta
                if err:
                    errors.append(err)
        status = "cleaned" if not errors else ("error" if freed == 0 else "cleaned")
        return CleanupItemResult(item.id, item.tier, item.label, item.action, status, freed, "; ".join(errors)[:200])

    if item.action == "command":
        cmd = list(item.command or [])
        cmd_name = Path(cmd[0]).name.lower() if cmd else ""
        if IS_WINDOWS:
            for ext in (".exe", ".cmd", ".bat"):
                if cmd_name.endswith(ext):
                    cmd_name = cmd_name[: -len(ext)]
                    break
        if not cmd or cmd_name not in _ALLOWED_CLEAN_COMMANDS:
            return CleanupItemResult(
                item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                0, f"command not allowlisted: {cmd[:1]}",
            )
        if any(is_sanctuary_path(p, excludes) for p in item.paths):
            return CleanupItemResult(
                item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                0, "sanctuary refused",
            )
        if any(_is_excluded(p, excludes) for p in item.paths):
            return CleanupItemResult(
                item.id, item.tier, item.label, item.action, "skipped_excluded",
                0, "excluded by config",
            )
        if dry_run:
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "dry_run", item.size_bytes, " ".join(cmd))
        before = sum(_dir_size_bytes(p) for p in item.paths if p.exists())
        rc, _, stderr = run_cmd(cmd, timeout_s=120.0)
        after = sum(_dir_size_bytes(p) for p in item.paths if p.exists())
        if rc != 0:
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "error", 0, stderr.strip()[:200] or f"rc={rc}")
        freed = max(0, before - after) if item.paths else item.size_bytes
        return CleanupItemResult(item.id, item.tier, item.label, item.action, "cleaned", freed, " ".join(cmd))

    if item.action == "sqlite_maintain":
        db_paths = [p for p in item.paths if p.is_file() and not p.is_symlink()]
        if not db_paths:
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "skipped_missing", 0, "no db")
        for p in db_paths:
            if (
                p.name.lower() in SENSITIVE_BASENAMES
                or is_sanctuary_path(p, excludes)
                or ".git" in p.parts
            ):
                return CleanupItemResult(
                    item.id, item.tier, item.label, item.action, "skipped_sanctuary",
                    0, f"db refused: {p}",
                )
        if dry_run:
            return CleanupItemResult(item.id, item.tier, item.label, item.action, "dry_run", item.size_bytes, f"{len(db_paths)} DB(s)")
        freed = 0
        maintained = 0
        skipped = 0
        errors: list[str] = []
        for db in db_paths:
            if is_file_in_use(db):
                skipped += 1
                continue
            wal = Path(f"{db}-wal")
            wal_before = wal.lstat().st_size if wal.is_file() and not wal.is_symlink() else 0
            try:
                conn = sqlite3.connect(str(db), timeout=3.0)
                try:
                    conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    conn.execute("PRAGMA optimize;")
                    conn.commit()
                    maintained += 1
                finally:
                    conn.close()
                wal_after = wal.lstat().st_size if wal.is_file() and not wal.is_symlink() else 0
                freed += max(0, wal_before - wal_after)
            except sqlite3.Error as exc:
                errors.append(f"{db.name}: {exc}")
        status = "error" if errors and maintained == 0 else "cleaned"
        detail = f"maintained={maintained} skipped_busy={skipped}" + (f" err={'; '.join(errors)[:120]}" if errors else "")
        return CleanupItemResult(item.id, item.tier, item.label, item.action, status, freed, detail)

    return CleanupItemResult(item.id, item.tier, item.label, item.action, "error", 0, f"unknown action: {item.action}")


def execute_cleanup(
    selected_items: Sequence[CleanupItem],
    dry_run: bool = True,
    *,
    cfg: dict[str, Any] | None = None,
    acquire_lock: bool = True,
    log_path: Path | None = None,
) -> dict[str, Any]:
    """Execute selected cleanup items with hard sanctuary checks, lock & audit log."""
    raw_excl = (cfg or {}).get("cleanup_exclude_paths") or []
    excludes = [str(x).strip() for x in raw_excl if isinstance(x, str) and x.strip()]
    try:
        tmp_min_age_s = max(0.0, float((cfg or {}).get("cleanup_tmp_min_age_hours", 24))) * 3600.0
    except (TypeError, ValueError):
        tmp_min_age_s = 24 * 3600.0

    target_log = log_path or CLEANUP_LOG_PATH
    system_ro_cmd = build_system_ro_command(selected_items)

    lock: WorkspaceLock | None = None
    if not dry_run and acquire_lock:
        lock = WorkspaceLock("agy-workspace-sync")
        if not lock.acquire():
            return {
                "dry_run": False,
                "locked": False,
                "freed_bytes": 0,
                "cleaned_count": 0,
                "skipped_count": len(selected_items),
                "error_count": 1,
                "log_path": str(target_log),
                "system_ro_command": system_ro_cmd,
                "error": "WorkspaceLock busy",
                "results": [],
            }

    results: list[CleanupItemResult] = []
    try:
        running_procs = _get_running_processes()
        for item in selected_items:
            results.append(_execute_item(item, dry_run, excludes, tmp_min_age_s, running_procs))
        if not dry_run:
            _append_cleanup_log(target_log, results)
    finally:
        if lock is not None:
            lock.release()

    freed_total = sum(r.freed_bytes for r in results)
    cleaned_count = sum(1 for r in results if r.status == "cleaned")
    error_count = sum(1 for r in results if r.status == "error")
    skipped_count = sum(1 for r in results if r.status.startswith("skipped_"))

    return {
        "dry_run": dry_run,
        "locked": True,
        "freed_bytes": freed_total,
        "cleaned_count": cleaned_count,
        "skipped_count": skipped_count,
        "error_count": error_count,
        "log_path": str(target_log),
        "system_ro_command": system_ro_cmd,
        "results": [
            {
                "id": r.id,
                "tier": r.tier,
                "label": r.label,
                "action": r.action,
                "status": r.status,
                "freed_bytes": r.freed_bytes,
                "detail": r.detail,
            }
            for r in results
        ],
    }


__all__ = [
    "TIER_SAFE",
    "TIER_REVIEW",
    "TIER_SYSTEM_RO",
    "CleanupItem",
    "CleanupItemResult",
    "is_sanctuary_path",
    "scan_cleanup_targets",
    "execute_cleanup",
    "build_system_ro_command",
]
