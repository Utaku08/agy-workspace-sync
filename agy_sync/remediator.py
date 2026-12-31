"""agy_sync.remediator — Verified, allowlisted internal auto-remediation engine."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

from .audit_log import record_audit_event
from .cleaner_rules import is_sanctuary_path
from .config import (
    DEFAULT_WORKFLOW_MD,
    HOME,
    REPORT_JSON,
    SENSITIVE_BASENAMES,
    SQLITE_EXTS,
    WorkspaceLock,
    atomic_write,
)
from .forensics import is_file_in_use
from .platform_compat import IS_WINDOWS, is_owned_by_current_user
from .scanner import is_self_project
from .security import (
    _is_sensitive_filename,
    atomic_backup_file,
    audit_mcp_configs,
    deduplicate_workspace_dlp_findings,
    redact_secrets,
)

ALLOWED_REMEDIATION_KINDS = frozenset(
    {
        "fix_weak_file_perms",
        "fix_mcp_disable_server",
        "fix_mcp_json",
        "fix_broken_symlinks",
        "fix_sqlite_maintain",
        "fix_doc_drift_ref",
        "fix_agent_workflow",
    }
)


def _stable_id(kind: str, target: str) -> str:
    digest = hashlib.sha1(f"{kind}:{target}".encode("utf-8", errors="replace")).hexdigest()[:10]
    return f"{kind}:{digest}"


def _exclude_paths(cfg: dict[str, Any]) -> list[str]:
    raw = cfg.get("cleanup_exclude_paths")
    return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()] if isinstance(raw, list) else []


_POSIX_SYSTEM_PREFIXES = (
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot",
    "/dev", "/proc", "/sys", "/run", "/root", "/system", "/var/lib", "/var/run",
)
_WIN_SYSTEM_PREFIXES = (
    "c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata",
)
_SQLITE_BLOCKED_PARTS = frozenset(
    {
        ".git", ".context-mode", ".gemini", ".ssh", ".gnupg", ".mozilla",
        "firefox", "thunderbird", "google-chrome", "chromium", "bravesoftware",
        "vivaldi", "opera", "librewolf", "waterfox", "local storage",
        "indexeddb", "session storage", "global storage", "globalstorage",
    }
)
_BROWSER_SQLITE_BASENAMES = frozenset(
    {
        "cookies.sqlite", "places.sqlite", "favicons.sqlite", "webappsstore.sqlite",
        "formhistory.sqlite", "permissions.sqlite", "content-prefs.sqlite",
        "storage.sqlite", "cert9.db", "key4.db",
        "cookies", "history", "login data", "web data",
    }
)


def _is_system_dir_path(path: Path) -> bool:
    """Return True if path (raw or resolved) falls inside OS system directories."""
    win_prefixes = list(_WIN_SYSTEM_PREFIXES)
    sys_root = os.environ.get("SystemRoot", "").strip().replace("/", "\\").rstrip("\\").lower()
    if sys_root:
        win_prefixes.append(sys_root)
    candidates = [str(path)]
    try:
        candidates.append(str(path.resolve(strict=False)))
    except (OSError, ValueError, RuntimeError):
        return True
    for raw in candidates:
        posix = raw.replace("\\", "/").lower()
        if posix == "/" or any(posix == pref or posix.startswith(pref + "/") for pref in _POSIX_SYSTEM_PREFIXES):
            return True
        win_s = raw.replace("/", "\\").lower()
        if any(win_s == wp or win_s.startswith(wp + "\\") for wp in win_prefixes):
            return True
    return False


def _is_chmod_sensitive_name(name: str) -> bool:
    """True for non-public .env, *.env, *.key, *.pem, mcp*.json, or DLP-sensitive names."""
    low = name.lower().strip()
    if not low or low.endswith(".pub"):
        return False
    if low == ".env" or low.endswith(".env"):
        return True
    if low.startswith(".env.") and not low.endswith((".example", ".sample", ".template", ".dist")):
        return True
    if low.endswith((".key", ".pem")):
        return True
    if low.startswith("mcp") and low.endswith(".json"):
        return True
    return _is_sensitive_filename(name)[0]


def _is_safe_chmod_target(path: Path | str, cfg: dict[str, Any]) -> bool:
    """Non-destructive guard for chmod 0o600: regular user-owned sensitive file inside project roots or ~/.gemini."""
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        return False
    try:
        p = Path(raw).expanduser()
        if p.is_symlink() or not p.is_file() or not _is_chmod_sensitive_name(p.name):
            return False
        resolved = p.resolve(strict=False)
        if _is_system_dir_path(p) or _is_system_dir_path(resolved):
            return False
        low_parts = [part.lower() for part in resolved.parts]
        if any(part in {".git", ".context-mode", ".ssh", ".gnupg"} or "mesa_shader_cache" in part or part.startswith("rclone") for part in low_parts):
            return False
        allowed_roots: list[Path] = [
            (Path.home() / ".gemini").resolve(strict=False),
            (HOME / ".gemini").resolve(strict=False),
        ]
        for root_raw in [*(cfg.get("project_roots") or []), *(cfg.get("extra_projects") or [])]:
            rs = str(root_raw).strip()
            if not rs:
                continue
            r_res = Path(rs).expanduser().resolve(strict=False)
            if not _is_system_dir_path(r_res):
                allowed_roots.append(r_res)
        if not any(resolved.is_relative_to(root) and resolved != root for root in allowed_roots):
            return False
        if not IS_WINDOWS:
            st = p.lstat()
            if not stat.S_ISREG(st.st_mode) or not is_owned_by_current_user(p):
                return False
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _is_safe_sqlite_maintain_target(path: Path | str, excludes: list[str] | None = None) -> bool:
    """Non-destructive guard for PRAGMA wal_checkpoint/optimize on unlocked project SQLite DBs."""
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        return False
    try:
        p = Path(raw).expanduser()
        if p.is_symlink() or not p.is_file() or p.suffix.lower() not in SQLITE_EXTS:
            return False
        low_name = p.name.lower()
        if low_name in SENSITIVE_BASENAMES or low_name in _BROWSER_SQLITE_BASENAMES:
            return False
        resolved = p.resolve(strict=False)
        if _is_system_dir_path(p) or _is_system_dir_path(resolved):
            return False
        low_parts = [part.lower() for part in resolved.parts]
        if any(part in _SQLITE_BLOCKED_PARTS or "mesa_shader_cache" in part or part.startswith("rclone") for part in low_parts):
            return False
        if "microsoft" in low_parts and "edge" in low_parts:
            return False
        if len(low_parts) >= 3 and low_parts[1] == "run" and low_parts[2] == "user":
            return False
        if "target" in low_parts and "debug" in low_parts and "deps" in low_parts:
            return False
        if excludes:
            for ex in excludes:
                ex_s = str(ex).strip()
                if ex_s and resolved.is_relative_to(Path(ex_s).expanduser().resolve(strict=False)):
                    return False
        if not IS_WINDOWS:
            st = p.lstat()
            if not stat.S_ISREG(st.st_mode) or not is_owned_by_current_user(p):
                return False
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _load_report_projects() -> list[dict[str, Any]]:
    try:
        data = json.loads(REPORT_JSON.read_text(encoding="utf-8"))
        return [p for p in (data.get("projects") or []) if isinstance(p, dict)] if isinstance(data, dict) else []
    except (OSError, json.JSONDecodeError, ValueError):
        return []


def _is_hard_sanctuary_mcp_exempt(path: Path, excludes: list[str]) -> bool:
    """Allow atomic MCP JSON edits inside ~/.gemini/** only, never other sanctuary trees."""
    if path.is_symlink() or path.suffix.lower() != ".json":
        return False
    low_parts = [p.lower() for p in path.parts]
    if any("mesa_shader_cache" in p or p.startswith("rclone") or ".context-mode" == p for p in low_parts):
        return False
    if len(low_parts) >= 3 and low_parts[1] == "run" and low_parts[2] == "user":
        return False
    if len(low_parts) >= 3 and "target" in low_parts and "debug" in low_parts and "deps" in low_parts:
        return False
    if ".gemini" not in low_parts:
        return not is_sanctuary_path(path, excludes)
    try:
        gemini_root = (Path.home() / ".gemini").resolve(strict=False)
        return path.resolve(strict=False).is_relative_to(gemini_root) and is_owned_by_current_user(path)
    except (OSError, ValueError):
        return False


def _backup_with_retention(path: Path, cfg: dict[str, Any], dry_run: bool) -> Path | None:
    if not bool(cfg.get("remediation_auto_backup", True)) or not path.is_file():
        return None
    bak = atomic_backup_file(path, dry_run=dry_run)
    if dry_run or bak is None:
        return bak
    try:
        keep = max(1, min(50, int(cfg.get("remediation_max_backups_keep", 5))))
    except (TypeError, ValueError):
        keep = 5
    prefix = f"{path.name}.bak."
    try:
        siblings = sorted(
            (p for p in path.parent.iterdir() if p.name.startswith(prefix) and p.is_file() and not p.is_symlink()),
            key=lambda p: p.name,
            reverse=True,
        )
        for old in siblings[keep:]:
            old.unlink(missing_ok=True)
    except OSError:
        pass
    return bak


def _result(
    action_kind: str, status: str, target: str, message: str, *,
    ok: bool | None = None, dry_run: bool = True, verified: bool = False,
    backup_path: Path | None = None, details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    is_ok = (status in {"ok", "dry_run", "noop", "guidance"}) if ok is None else ok
    payload = {
        "ok": is_ok, "kind": action_kind, "status": status, "dry_run": bool(dry_run),
        "verified": bool(verified), "target": redact_secrets(target),
        "backup_path": str(backup_path) if backup_path else None,
        "message": redact_secrets(message), "details": details or {},
    }
    lvl = "ERROR" if not is_ok else ("WARN" if status in {"skipped", "guidance", "lock_busy"} else "INFO")
    record_audit_event(
        lvl, "remediator", message,
        detail=json.dumps({"kind": action_kind, "status": status, "dry_run": dry_run, "verified": verified}),
        code=f"REM_{action_kind.upper()}",
    )
    return payload


def _item(
    kind: str, severity: str, target: str, title: str, description: str,
    preview_cmd: str, safe_auto: bool, params: dict[str, Any], *, id_key: str | None = None,
) -> dict[str, Any]:
    return {
        "id": _stable_id(kind, id_key or target), "kind": kind, "severity": severity,
        "target": target, "title": title, "description": description,
        "preview_cmd": preview_cmd, "safe_auto": safe_auto, "params": params,
    }


def list_available_remediations(report: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Inspect a report dict and return actionable remediation items."""
    items: list[dict[str, Any]] = []
    if not isinstance(report, dict):
        return items
    excludes = _exclude_paths(cfg)
    projects = [p for p in (report.get("projects") or []) if isinstance(p, dict)]
    toolchain = report.get("toolchain") if isinstance(report.get("toolchain"), dict) else {}
    mcp = toolchain.get("mcp_audit") if isinstance(toolchain.get("mcp_audit"), dict) else (report.get("mcp_audit") or {})
    imp_dirs = toolchain.get("important_dirs") if isinstance(toolchain.get("important_dirs"), list) else (report.get("important_dirs") or [])

    # 1. Deduplicated DLP weak_file_perms + MCP config weak permissions
    seen_perm_paths: set[str] = set()
    for wp in deduplicate_workspace_dlp_findings(projects).get("weak_permissions") or []:
        canon = str(wp.get("canonical_path") or wp.get("file") or "")
        if canon:
            try:
                seen_perm_paths.add(str(Path(canon).expanduser().resolve(strict=False)))
            except (OSError, ValueError):
                seen_perm_paths.add(canon)
            items.append(_item(
                "fix_weak_file_perms", "high", canon, f"Tighten permissions on {Path(canon).name}",
                f"Current mode {wp.get('mode', '?')} exposes sensitive file beyond 0o600.",
                f"chmod 0600 {canon}", not IS_WINDOWS, {"path": canon},
            ))

    for raw_wp in [*(mcp.get("weak_file_perms") or []), *(mcp.get("weak_permissions") or [])]:
        if isinstance(raw_wp, dict):
            c_str = str(raw_wp.get("canonical_path") or raw_wp.get("path") or raw_wp.get("file") or "").strip()
            mode_str = str(raw_wp.get("mode") or "?")
        else:
            c_str, mode_str = str(raw_wp or "").strip(), "?"
        if not c_str:
            continue
        c_path = Path(c_str).expanduser()
        try:
            key = str(c_path.resolve(strict=False))
        except (OSError, ValueError):
            key = c_str
        if key in seen_perm_paths:
            continue
        if not IS_WINDOWS and c_path.is_file() and not c_path.is_symlink():
            try:
                cur_m = stat.S_IMODE(c_path.lstat().st_mode)
                if (cur_m & 0o077) == 0:
                    continue
                mode_str = oct(cur_m)
            except OSError:
                pass
        seen_perm_paths.add(key)
        items.append(_item(
            "fix_weak_file_perms", "high", c_str, f"Tighten permissions on {c_path.name}",
            f"MCP config {c_path.name} is group/other-readable ({mode_str}); tighten to 0o600.",
            f"chmod 0600 {c_str}", not IS_WINDOWS, {"path": c_str},
        ))

    mcp_warns_low = [str(w).lower() for w in (mcp.get("warnings") or [])]
    mcp_servers = [s for s in (mcp.get("servers") or []) if isinstance(s, dict)]
    for mc_cfg in mcp.get("configs") or []:
        if not isinstance(mc_cfg, dict):
            continue
        c_str = str(mc_cfg.get("path") or "").strip()
        if not c_str:
            continue
        c_path = Path(c_str).expanduser()
        try:
            key = str(c_path.resolve(strict=False))
        except (OSError, ValueError):
            key = c_str
        if key in seen_perm_paths:
            continue
        mode_raw = str(mc_cfg.get("mode") or "").strip()
        mode_weak = False
        if mode_raw:
            try:
                mode_weak = (int(mode_raw, 8) & 0o077) != 0
            except ValueError:
                mode_weak = False
        name_low = c_path.name.lower()
        warn_weak = any(
            name_low in wl and any(tok in wl for tok in ("weak_file_perms", "lisible groupe/autres", "group", "chmod 0600"))
            for wl in mcp_warns_low
        )
        live_mode_str = mode_raw or "?"
        live_weak = False
        if not IS_WINDOWS and c_path.is_file() and not c_path.is_symlink():
            try:
                cur_m = stat.S_IMODE(c_path.lstat().st_mode)
                if (cur_m & 0o077) == 0:
                    continue
                live_mode_str = oct(cur_m)
                live_weak = any(
                    tok in wl for wl in mcp_warns_low for tok in ("lisible groupe/autres", "weak_file_perms")
                ) or any(str(s.get("config") or "") == c_str and bool(s.get("has_env")) for s in mcp_servers)
            except OSError:
                pass
        if bool(mc_cfg.get("weak_file_perms")) or mode_weak or warn_weak or live_weak:
            seen_perm_paths.add(key)
            items.append(_item(
                "fix_weak_file_perms", "high", c_str, f"Tighten permissions on {c_path.name}",
                f"MCP config {c_path.name} is group/other-readable ({live_mode_str}); tighten to 0o600.",
                f"chmod 0600 {c_str}", not IS_WINDOWS, {"path": c_str},
            ))

    # 2. Malformed/empty MCP JSON configs
    for cfg_path in dict.fromkeys([*(mcp.get("empty_configs") or []), *(mcp.get("invalid_configs") or [])]):
        cp_s = str(cfg_path)
        items.append(_item(
            "fix_mcp_json", "critical", cp_s, f"Repair malformed MCP JSON ({Path(cp_s).name})",
            "Backup and reset empty or invalid MCP config to valid JSON object.",
            f"backup & reset {cp_s} -> {{\"mcpServers\": {{}}}}", False, {"paths": [cp_s]},
        ))

    # 3. Missing MCP server commands/scripts
    for mc in mcp.get("missing_commands") or []:
        if not isinstance(mc, dict):
            continue
        cfg_s, srv = str(mc.get("config") or ""), str(mc.get("server") or "")
        if not cfg_s or not srv:
            continue
        opt = bool(mc.get("optional_sdk", False))
        items.append(_item(
            "fix_mcp_disable_server", "medium" if opt else "high", f"{cfg_s}#{srv}",
            f"Disable missing MCP server '{srv}'",
            f"Server '{srv}' failed check ({mc.get('reason', 'missing')}); set disabled=true.",
            f"set mcpServers.{srv}.disabled = true in {cfg_s}", opt,
            {"config_path": cfg_s, "server": srv},
        ))

    # 4. Dead symlinks in important_dirs outside Hard Sanctuary
    dead_links: list[str] = []
    for d in imp_dirs:
        if isinstance(d, dict):
            for bl in d.get("broken_links") or []:
                bp = str((bl or {}).get("path") or "") if isinstance(bl, dict) else str(bl or "")
                if bp and not is_sanctuary_path(bp, excludes):
                    dead_links.append(bp)
    for bp in dict.fromkeys(dead_links):
        items.append(_item(
            "fix_broken_symlinks", "medium", bp, f"Remove broken symlink ({Path(bp).name})",
            "Dead symlink outside Hard Sanctuary.", f"unlink {bp}", True, {"paths": [bp]},
        ))

    # 5-7. Per-project items: SQLite maintenance, doc drift refs, missing workflow
    for proj in projects:
        ppath = str(proj.get("path") or "")
        pname = str(proj.get("name") or Path(ppath).name)
        if not ppath:
            continue
        if int(proj.get("dbs_count", 0) or 0) > int(proj.get("dbs_maintained", 0) or 0):
            items.append(_item(
                "fix_sqlite_maintain", "low", ppath, f"Maintain SQLite DBs in {pname}",
                "Run PRAGMA wal_checkpoint(PASSIVE) + PRAGMA optimize on unlocked DBs.",
                f"sqlite wal_checkpoint+optimize {ppath}", True, {"project_path": ppath},
            ))
        for sug in proj.get("doc_drift_suggestions") or []:
            if not isinstance(sug, dict):
                continue
            doc, missing, target_ref = str(sug.get("doc") or ""), str(sug.get("missing") or ""), str(sug.get("suggestion") or "")
            if doc and missing and target_ref and missing != target_ref:
                items.append(_item(
                    "fix_doc_drift_ref", "low", f"{ppath}/.agent/{doc}", f"Fix doc-drift ref in {pname}/{doc}",
                    f"Replace broken `{missing}` with `{target_ref}`.",
                    f"replace `{missing}` -> `{target_ref}` in .agent/{doc}", True,
                    {"project_path": ppath, "doc": doc, "missing": missing, "suggestion": target_ref},
                    id_key=f"{ppath}:{doc}:{missing}",
                ))
        wf_path = Path(ppath) / ".agent" / "agy-fast-workflow.md"
        if Path(ppath).is_dir() and not wf_path.is_file():
            items.append(_item(
                "fix_agent_workflow", "low", str(wf_path), f"Create .agent/agy-fast-workflow.md in {pname}",
                "Create default workflow doc and sync required git exclude entries.",
                f"create {wf_path} + sync excludes", True, {"project_path": ppath}, id_key=ppath,
            ))
    return items


def _fix_weak_file_perms(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    raw_path = str(params.get("path") or "").strip()
    if not raw_path:
        return _result("fix_weak_file_perms", "error", "", "Missing path parameter", ok=False, dry_run=dry_run)
    p = Path(raw_path).expanduser()
    if p.is_symlink() or not p.is_file():
        return _result("fix_weak_file_perms", "skipped", raw_path, "Target is missing or a symlink", ok=False, dry_run=dry_run)
    if not _is_chmod_sensitive_name(p.name):
        return _result("fix_weak_file_perms", "skipped", raw_path, "Target is not a sensitive .env/key/mcp file", ok=False, dry_run=dry_run)
    if not _is_safe_chmod_target(p, cfg):
        return _result("fix_weak_file_perms", "skipped", raw_path, "Target is outside allowed roots or blocked by chmod guard", ok=False, dry_run=dry_run)
    if IS_WINDOWS:
        msg = f"Windows NTFS guidance: run icacls \"{p}\" /inheritance:r /grant:r \"%USERNAME%:F\""
        return _result("fix_weak_file_perms", "guidance", str(p), msg, dry_run=dry_run)
    if dry_run:
        cur_mode = oct(stat.S_IMODE(p.lstat().st_mode))
        return _result("fix_weak_file_perms", "dry_run", str(p), f"Would chmod 0o600 (current {cur_mode})", dry_run=True)
    os.chmod(p, 0o600)
    new_mode = stat.S_IMODE(p.lstat().st_mode)
    ok = (new_mode & 0o077) == 0
    return _result(
        "fix_weak_file_perms",
        "ok" if ok else "error",
        str(p),
        f"chmod 0o600 verified ({oct(new_mode)})" if ok else f"Mode verification failed ({oct(new_mode)})",
        ok=ok,
        dry_run=False,
        verified=ok,
        details={"mode": oct(new_mode)},
    )


def _fix_mcp_disable_server(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    raw_cfg = str(params.get("config_path") or "").strip()
    server = str(params.get("server") or "").strip()
    if not raw_cfg or not server:
        return _result("fix_mcp_disable_server", "error", raw_cfg, "Missing config_path or server", ok=False, dry_run=dry_run)
    cfg_path = Path(raw_cfg).expanduser()
    if not _is_hard_sanctuary_mcp_exempt(cfg_path, _exclude_paths(cfg)) or not cfg_path.is_file():
        return _result("fix_mcp_disable_server", "skipped", raw_cfg, "Refused: path outside allowed MCP config scope", ok=False, dry_run=dry_run)
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _result("fix_mcp_disable_server", "error", str(cfg_path), f"Failed to parse MCP JSON: {exc}", ok=False, dry_run=dry_run)
    if not isinstance(data, dict):
        return _result("fix_mcp_disable_server", "error", str(cfg_path), "MCP JSON root is not an object", ok=False, dry_run=dry_run)
    container_key = "mcpServers" if isinstance(data.get("mcpServers"), dict) else ("servers" if isinstance(data.get("servers"), dict) else "")
    if not container_key or server not in data[container_key] or not isinstance(data[container_key][server], dict):
        return _result("fix_mcp_disable_server", "skipped", str(cfg_path), f"Server '{server}' not found in {cfg_path.name}", ok=False, dry_run=dry_run)
    if data[container_key][server].get("disabled") is True:
        return _result("fix_mcp_disable_server", "noop", str(cfg_path), f"Server '{server}' already disabled", dry_run=dry_run, verified=True)
    if dry_run:
        return _result("fix_mcp_disable_server", "dry_run", str(cfg_path), f"Would set {container_key}.{server}.disabled = true", dry_run=True)
    bak = _backup_with_retention(cfg_path, cfg, dry_run=False)
    data[container_key][server]["disabled"] = True
    atomic_write(cfg_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", dry_run=False, private=True)
    verify = json.loads(cfg_path.read_text(encoding="utf-8"))
    ok = verify.get(container_key, {}).get(server, {}).get("disabled") is True
    return _result(
        "fix_mcp_disable_server",
        "ok" if ok else "error",
        str(cfg_path),
        f"Disabled MCP server '{server}'" if ok else f"Verification failed for '{server}'",
        ok=ok,
        dry_run=False,
        verified=ok,
        backup_path=bak,
        details={"server": server, "container": container_key},
    )


def _fix_mcp_json(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    raw_paths = params.get("paths")
    candidates: list[str] = []
    if isinstance(raw_paths, list) and raw_paths:
        candidates = [str(p).strip() for p in raw_paths if isinstance(p, str) and p.strip()]
    else:
        audit = audit_mcp_configs()
        candidates = list(dict.fromkeys([*(audit.get("empty_configs") or []), *(audit.get("invalid_configs") or [])]))
    if not candidates:
        return _result("fix_mcp_json", "noop", "", "All MCP JSON files are valid", dry_run=dry_run, verified=True, details={"repaired": 0})
    excludes = _exclude_paths(cfg)
    to_repair = [Path(c).expanduser() for c in candidates if _is_hard_sanctuary_mcp_exempt(Path(c).expanduser(), excludes) and Path(c).expanduser().is_file()]
    if dry_run:
        return _result("fix_mcp_json", "dry_run", ", ".join(str(p) for p in to_repair), f"Would repair {len(to_repair)} MCP JSON file(s)", dry_run=True, details={"repaired": 0, "targets": [str(p) for p in to_repair]})
    repaired: list[str] = []
    last_bak: Path | None = None
    for fp in to_repair:
        last_bak = _backup_with_retention(fp, cfg, dry_run=False)
        atomic_write(fp, '{\n  "mcpServers": {}\n}\n', dry_run=False, private=True)
        parsed = json.loads(fp.read_text(encoding="utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("mcpServers"), dict):
            repaired.append(str(fp))
    ok = len(repaired) == len(to_repair)
    return _result(
        "fix_mcp_json",
        "ok" if ok else "error",
        ", ".join(repaired),
        f"Repaired {len(repaired)}/{len(to_repair)} MCP JSON file(s)",
        ok=ok,
        dry_run=False,
        verified=ok,
        backup_path=last_bak,
        details={"repaired": len(repaired), "files": repaired},
    )


def _fix_broken_symlinks(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    raw_paths = params.get("paths")
    targets = [Path(str(p)).expanduser() for p in raw_paths if isinstance(p, str) and p.strip()] if isinstance(raw_paths, list) else []
    excludes = _exclude_paths(cfg)
    dead = [p for p in targets if p.is_symlink() and not p.exists() and not is_sanctuary_path(p, excludes) and is_owned_by_current_user(p)]
    if not dead:
        return _result("fix_broken_symlinks", "noop", "", "No removable broken symlinks found", dry_run=dry_run, verified=True, details={"removed": 0})
    if dry_run:
        return _result("fix_broken_symlinks", "dry_run", ", ".join(str(p) for p in dead), f"Would remove {len(dead)} broken symlink(s)", dry_run=True, details={"targets": [str(p) for p in dead]})
    removed: list[str] = []
    for p in dead:
        p.unlink(missing_ok=True)
        if not p.is_symlink():
            removed.append(str(p))
    ok = len(removed) == len(dead)
    return _result(
        "fix_broken_symlinks",
        "ok" if ok else "error",
        ", ".join(removed),
        f"Removed {len(removed)}/{len(dead)} broken symlink(s)",
        ok=ok,
        dry_run=False,
        verified=ok,
        details={"removed": len(removed), "files": removed},
    )


def _collect_project_sqlite_dbs(proj: Path, excludes: list[str]) -> list[Path]:
    found: list[Path] = []
    if not proj.is_dir():
        return found
    for root, dirs, files in os.walk(proj):
        dirs[:] = [d for d in dirs if d not in {".git", ".context-mode", "node_modules", ".venv", "venv", "target", "__pycache__"}]
        for name in files:
            low = name.lower()
            if Path(low).suffix not in SQLITE_EXTS or low in SENSITIVE_BASENAMES:
                continue
            p = Path(root) / name
            if not _is_safe_sqlite_maintain_target(p, excludes):
                continue
            found.append(p)
    return found


def _extract_report_db_paths(proj_entry: dict[str, Any]) -> list[Path]:
    out: list[Path] = []
    for item in proj_entry.get("dbs") or []:
        raw = item.get("path") if isinstance(item, dict) else item
        s = str(raw or "").strip()
        if s:
            out.append(Path(s).expanduser())
    return out


def _fix_sqlite_maintain(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    excludes = _exclude_paths(cfg)
    raw_dbs = params.get("db_paths")
    raw_single = str(params.get("path") or "").strip()
    proj_s = str(params.get("project_path") or "").strip()
    candidates: list[Path] = []
    target = proj_s or raw_single

    if isinstance(raw_dbs, list) and raw_dbs:
        candidates.extend(Path(str(p)).expanduser() for p in raw_dbs if isinstance(p, str) and p.strip())
    if raw_single:
        candidates.append(Path(raw_single).expanduser())

    if proj_s:
        proj_res = Path(proj_s).expanduser().resolve(strict=False)
        for rp in _load_report_projects():
            rp_path = str(rp.get("path") or "").strip()
            if rp_path and Path(rp_path).expanduser().resolve(strict=False) == proj_res:
                candidates.extend(_extract_report_db_paths(rp))
        candidates.extend(_collect_project_sqlite_dbs(Path(proj_s).expanduser(), excludes))
    elif not candidates:
        report_projects = _load_report_projects()
        if not report_projects:
            return _result("fix_sqlite_maintain", "error", "", "Missing project_path or db_paths", ok=False, dry_run=dry_run)
        target = "last_report.json"
        for rp in report_projects:
            rp_dbs = _extract_report_db_paths(rp)
            candidates.extend(rp_dbs)
            rp_path = str(rp.get("path") or "").strip()
            need_scan = not rp_dbs or int(rp.get("dbs_count", 0) or 0) > int(rp.get("dbs_maintained", 0) or 0)
            if rp_path and need_scan:
                candidates.extend(_collect_project_sqlite_dbs(Path(rp_path).expanduser(), excludes))

    dbs: list[Path] = []
    seen_dbs: set[str] = set()
    for cand in candidates:
        if not _is_safe_sqlite_maintain_target(cand, excludes):
            continue
        try:
            key = str(cand.resolve(strict=False))
        except (OSError, ValueError):
            continue
        if key in seen_dbs:
            continue
        seen_dbs.add(key)
        dbs.append(cand)
    if not target and dbs:
        target = str(dbs[0])
    if not dbs:
        return _result("fix_sqlite_maintain", "noop", target, "No eligible SQLite DBs found", dry_run=dry_run, verified=True, details={"maintained": 0})
    if dry_run:
        return _result("fix_sqlite_maintain", "dry_run", target, f"Would maintain {len(dbs)} SQLite DB(s)", dry_run=True, details={"db_count": len(dbs)})
    maintained, skipped_busy, freed_bytes = 0, 0, 0
    errors: list[str] = []
    for db in dbs:
        if is_file_in_use(db):
            skipped_busy += 1
            continue
        wal = Path(f"{db}-wal")
        before = wal.lstat().st_size if wal.is_file() and not wal.is_symlink() else 0
        try:
            conn = sqlite3.connect(str(db), timeout=3.0)
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                conn.execute("PRAGMA optimize;")
                conn.commit()
                maintained += 1
            finally:
                conn.close()
            after = wal.lstat().st_size if wal.is_file() and not wal.is_symlink() else 0
            freed_bytes += max(0, before - after)
        except sqlite3.Error as exc:
            errors.append(f"{db.name}: {exc}")
    ok = not (errors and maintained == 0)
    return _result(
        "fix_sqlite_maintain",
        "ok" if ok else "error",
        target,
        f"Maintained {maintained} DB(s), skipped_busy={skipped_busy}, freed={freed_bytes}B",
        ok=ok,
        dry_run=False,
        verified=ok,
        details={"maintained": maintained, "skipped_busy": skipped_busy, "freed_bytes": freed_bytes, "errors": errors[:5]},
    )


def _fix_doc_drift_ref(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    proj_s = str(params.get("project_path") or "").strip()
    doc_name = str(params.get("doc") or "").strip()
    missing = str(params.get("missing") or "").strip()
    suggestion = str(params.get("suggestion") or "").strip()
    if not (proj_s and doc_name and missing and suggestion):
        return _result("fix_doc_drift_ref", "error", proj_s, "Missing project_path/doc/missing/suggestion", ok=False, dry_run=dry_run)
    proj = Path(proj_s).expanduser().resolve(strict=False)
    agent_dir = (proj / ".agent").resolve(strict=False)
    doc_path = (agent_dir / doc_name).resolve(strict=False)
    if doc_path.parent != agent_dir or doc_path.suffix.lower() != ".md" or not doc_path.is_file() or doc_path.is_symlink():
        return _result("fix_doc_drift_ref", "skipped", str(doc_path), "Doc path must be a regular .md file directly under .agent/", ok=False, dry_run=dry_run)
    if (proj / missing).exists():
        return _result("fix_doc_drift_ref", "noop", str(doc_path), f"Ref `{missing}` already exists", dry_run=dry_run, verified=True)
    sug_abs = (proj / suggestion).resolve(strict=False)
    if not sug_abs.is_relative_to(proj) or not sug_abs.exists():
        return _result("fix_doc_drift_ref", "skipped", str(doc_path), f"Suggested target `{suggestion}` not found inside project", ok=False, dry_run=dry_run)
    miss_parts = [p.lower() for p in Path(missing).parts]
    sug_parts = [p.lower() for p in Path(suggestion).parts]
    _test_dirs = {"test", "tests", "spec", "specs", "__tests__"}
    _src_dirs = {"src", "lib", "app", "pkg", "internal"}
    miss_in_test = any(p in _test_dirs for p in miss_parts[:-1])
    sug_in_test = any(p in _test_dirs for p in sug_parts[:-1])
    miss_in_src = any(p in _src_dirs for p in miss_parts[:-1])
    sug_in_src = any(p in _src_dirs for p in sug_parts[:-1])
    if (miss_in_src and sug_in_test) or (miss_in_test and sug_in_src):
        return _result(
            "fix_doc_drift_ref", "manual_review", str(doc_path),
            f"Refusing cross-boundary replacement `{missing}` -> `{suggestion}` (src/ vs test/)",
            ok=False, dry_run=dry_run,
        )
    miss_name = Path(missing).name
    sug_name = Path(suggestion).name
    miss_is_test_file = bool(miss_name.startswith(("Test", "test_")) or miss_name.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js", "Test.java", "Test.kt")))
    sug_is_test_file = bool(sug_name.startswith(("Test", "test_")) or sug_name.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js", "Test.java", "Test.kt")))
    if miss_is_test_file != sug_is_test_file:
        return _result(
            "fix_doc_drift_ref", "manual_review", str(doc_path),
            f"Refusing test/impl basename swap `{missing}` -> `{suggestion}`",
            ok=False, dry_run=dry_run,
        )
    old_tok, new_tok = f"`{missing}`", f"`{suggestion}`"
    content = doc_path.read_text(encoding="utf-8", errors="replace")
    if old_tok not in content:
        return _result("fix_doc_drift_ref", "noop", str(doc_path), f"Token {old_tok} not present in {doc_name}", dry_run=dry_run, verified=True)
    if dry_run:
        return _result("fix_doc_drift_ref", "dry_run", str(doc_path), f"Would replace {old_tok} -> {new_tok}", dry_run=True)
    bak = _backup_with_retention(doc_path, cfg, dry_run=False)
    atomic_write(doc_path, content.replace(old_tok, new_tok), dry_run=False)
    ok = new_tok in doc_path.read_text(encoding="utf-8", errors="replace")
    return _result(
        "fix_doc_drift_ref",
        "ok" if ok else "error",
        str(doc_path),
        f"Replaced {old_tok} -> {new_tok} in {doc_name}" if ok else "Post-write verification failed",
        ok=ok,
        dry_run=False,
        verified=ok,
        backup_path=bak,
    )


def _fix_agent_workflow(params: dict[str, Any], cfg: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    proj_s = str(params.get("project_path") or "").strip()
    if not proj_s:
        return _result("fix_agent_workflow", "error", "", "Missing project_path", ok=False, dry_run=dry_run)
    proj = Path(proj_s).expanduser().resolve(strict=False)
    if not proj.is_dir() or is_sanctuary_path(proj, _exclude_paths(cfg)):
        return _result("fix_agent_workflow", "skipped", str(proj), "Project path missing or protected", ok=False, dry_run=dry_run)
    wf_path = proj / ".agent" / "agy-fast-workflow.md"
    required_excl = ["graphify-out/", ".agent/HANDOFF.md", ".agent/.agy_sync_state.json"]
    if is_self_project(proj):
        required_excl.append("*.bak*")
    excl_path = (proj / ".git" / "info" / "exclude") if (proj / ".git").is_dir() else (proj / ".gitignore")
    existing = excl_path.read_text(encoding="utf-8", errors="replace").splitlines() if excl_path.is_file() else []
    missing_excl = [x for x in required_excl if x not in existing]
    need_wf = not wf_path.is_file()
    if not need_wf and not missing_excl:
        return _result("fix_agent_workflow", "noop", str(wf_path), "Workflow & exclude entries already present", dry_run=dry_run, verified=True)
    if dry_run:
        return _result("fix_agent_workflow", "dry_run", str(wf_path), f"Would create workflow={need_wf}, add {len(missing_excl)} exclude(s)", dry_run=True, details={"missing_excludes": missing_excl})
    bak: Path | None = None
    if need_wf:
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(wf_path, DEFAULT_WORKFLOW_MD, dry_run=False)
    if missing_excl:
        bak = _backup_with_retention(excl_path, cfg, dry_run=False) if excl_path.is_file() else None
        new_txt = ("\n".join(existing).rstrip("\n") + "\n" if existing else "") + "\n".join(missing_excl) + "\n"
        atomic_write(excl_path, new_txt, dry_run=False)
    ok = wf_path.is_file() and excl_path.is_file()
    return _result(
        "fix_agent_workflow",
        "ok" if ok else "error",
        str(wf_path),
        f"Workflow synced; added {len(missing_excl)} exclude(s)",
        ok=ok,
        dry_run=False,
        verified=ok,
        backup_path=bak,
        details={"workflow_created": need_wf, "excludes_added": missing_excl},
    )


_HANDLERS = {
    "fix_weak_file_perms": _fix_weak_file_perms,
    "fix_mcp_disable_server": _fix_mcp_disable_server,
    "fix_mcp_json": _fix_mcp_json,
    "fix_broken_symlinks": _fix_broken_symlinks,
    "fix_sqlite_maintain": _fix_sqlite_maintain,
    "fix_doc_drift_ref": _fix_doc_drift_ref,
    "fix_agent_workflow": _fix_agent_workflow,
}


def execute_remediation(
    action_kind: str,
    params: dict[str, Any],
    cfg: dict[str, Any],
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Execute one strictly allowlisted internal remediation under WorkspaceLock."""
    if action_kind not in ALLOWED_REMEDIATION_KINDS or not isinstance(params, dict):
        return _result(str(action_kind), "error", "", f"Unsupported remediation kind or invalid params: {action_kind}", ok=False, dry_run=dry_run)
    handler = _HANDLERS[action_kind]
    if dry_run:
        try:
            return handler(params, cfg, True)
        except OSError as exc:
            return _result(action_kind, "error", "", str(exc), ok=False, dry_run=True)
    with WorkspaceLock("agy-workspace-sync") as lock:
        if not lock.acquired:
            return _result(action_kind, "lock_busy", "", "WorkspaceLock busy", ok=False, dry_run=False)
        try:
            return handler(params, cfg, False)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return _result(action_kind, "error", "", str(exc), ok=False, dry_run=False)


__all__ = [
    "ALLOWED_REMEDIATION_KINDS",
    "execute_remediation",
    "list_available_remediations",
]
