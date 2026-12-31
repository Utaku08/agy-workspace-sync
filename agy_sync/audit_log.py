"""agy_sync.audit_log — Internal redacted JSONL audit log, query engine & LLM-safe exporter."""
from __future__ import annotations

import json
import os
import platform
import re
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import (
    APP_AUDIT_LOG_PATH,
    CLEANUP_LOG_PATH,
    CONFIG_PATH,
    SCHEMA_VERSION,
    UPDATER_LOG_PATH,
    VERSION,
    WorkspaceLock,
    atomic_write,
)
from .platform_compat import safe_open_append_private
from .security import redact_secrets

_AUDIT_LOCK = threading.Lock()
_VALID_LEVELS = ("DEBUG", "INFO", "WARN", "ERROR")
_LEVEL_ALIASES = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "CRITICAL": "ERROR",
    "FATAL": "ERROR",
}
_LEGACY_TAIL_LINES = 200
_MAX_AUDIT_READ_LINES = 5000

_RE_HOME_POSIX = re.compile(r"/home/[A-Za-z0-9._-]+")
_RE_HOME_MACOS = re.compile(r"/Users/[A-Za-z0-9._-]+")
_RE_HOME_WIN = re.compile(r"[A-Za-z]:[\\/]Users[\\/][^\\/\s\"'<>|,;:)]+", re.IGNORECASE)
_RE_LAN_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_PHONE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,18}\d)(?!\w)")
_RE_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?$")
_RE_UPDATER_RUN_HEADER = re.compile(
    r"^===.*?\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\b.*?===$"
)
_RE_UPDATER_LINE = re.compile(r"^\[([A-Z_]+)\]\s+([^\s(]+)(?:\s+\(([^)]+)\))?:\s*(.*)$")
_RE_CLEANUP_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+tier=(\S+)\s+status=(\S+)\s+id=(\S+)\s+freed=(\d+)\s*(.*)$"
)


def _normalize_level(level: str | None) -> str:
    return _LEVEL_ALIASES.get(str(level or "INFO").strip().upper(), "INFO")


def _read_log_settings() -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "log_level": "INFO",
        "log_verbose": False,
        "log_max_file_mb": 5,
        "llm_export_anonymize": True,
        "llm_export_max_lines": 120,
        "llm_target_model_hint": "Neon High + Helium Med",
    }
    if not CONFIG_PATH.is_file() or CONFIG_PATH.is_symlink():
        return defaults
    try:
        raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return defaults
    except (OSError, ValueError):
        return defaults
    lvl = _normalize_level(raw.get("log_level", "INFO"))
    defaults["log_level"] = lvl
    defaults["log_verbose"] = bool(raw.get("log_verbose", False))
    try:
        defaults["log_max_file_mb"] = max(1, min(100, int(raw.get("log_max_file_mb", 5))))
    except (TypeError, ValueError):
        pass
    defaults["llm_export_anonymize"] = bool(raw.get("llm_export_anonymize", True))
    try:
        defaults["llm_export_max_lines"] = max(20, min(2000, int(raw.get("llm_export_max_lines", 120))))
    except (TypeError, ValueError):
        pass
    hint = raw.get("llm_target_model_hint")
    if isinstance(hint, str) and hint.strip():
        defaults["llm_target_model_hint"] = hint.strip()[:120]
    return defaults


def _rotate_if_needed(path: Path, max_mb: int) -> None:
    if not path.exists() or path.is_symlink():
        return
    try:
        limit_bytes = max(1, int(max_mb)) * 1024 * 1024
        if path.lstat().st_size < limit_bytes:
            return
        rotated = path.with_name(f"{path.name}.1")
        if rotated.is_symlink():
            return
        os.replace(path, rotated)
    except OSError:
        pass


def record_audit_event(
    level: str,
    module: str,
    message: str,
    *,
    detail: str = "",
    project: str = "",
    code: str = "",
    exc: BaseException | None = None,
    verbose_only: bool = False,
) -> dict[str, Any] | None:
    """Append one redacted JSONL audit event to APP_AUDIT_LOG_PATH (0o600, O_NOFOLLOW)."""
    settings = _read_log_settings()
    norm_level = _normalize_level(level)
    if verbose_only and not (settings["log_verbose"] or settings["log_level"] == "DEBUG"):
        return None

    detail_s = str(detail or "")
    if exc is not None:
        exc_txt = f"{type(exc).__name__}: {exc}"
        detail_s = f"{detail_s} | {exc_txt}" if detail_s else exc_txt

    entry: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "level": norm_level,
        "module": redact_secrets(str(module or "core"))[:64],
        "code": redact_secrets(str(code or ""))[:64],
        "project": redact_secrets(str(project or ""))[:128],
        "message": redact_secrets(str(message or "")).replace("\n", " ").strip()[:500],
        "detail": redact_secrets(detail_s).strip()[:2000],
    }
    if verbose_only:
        entry["verbose"] = True

    line = json.dumps(entry, ensure_ascii=False) + "\n"
    try:
        with _AUDIT_LOCK:
            _rotate_if_needed(APP_AUDIT_LOG_PATH, int(settings["log_max_file_mb"]))
            with safe_open_append_private(APP_AUDIT_LOG_PATH) as fh:
                fh.write(line)
    except OSError:
        return None
    return entry


def _read_tail_lines(path: Path, max_lines: int) -> list[str]:
    if not path.is_file() or path.is_symlink():
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    return lines[-max_lines:] if len(lines) > max_lines else lines


def _parse_legacy_updater_lines() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    current_ts = ""
    for raw in _read_tail_lines(UPDATER_LOG_PATH, _LEGACY_TAIL_LINES):
        line = raw.strip()
        if not line:
            continue
        hdr = _RE_UPDATER_RUN_HEADER.match(line)
        if hdr:
            current_ts = hdr.group(1)
            continue
        m = _RE_UPDATER_LINE.match(line)
        if m:
            raw_status, tool, method, detail = m.groups()
            status_u = raw_status.upper()
            lvl = "ERROR" if status_u in {"FAILED", "ERROR"} else ("WARN" if "HOLD" in status_u or "SKIP" in status_u else "INFO")
            out.append(
                {
                    "ts": current_ts,
                    "level": lvl,
                    "module": "updater",
                    "code": status_u,
                    "project": "",
                    "message": redact_secrets(f"{tool} ({method or 'update'})"),
                    "detail": redact_secrets(detail),
                    "source": "updates.log",
                }
            )
        else:
            out.append(
                {
                    "ts": current_ts,
                    "level": "INFO",
                    "module": "updater",
                    "code": "LEGACY",
                    "project": "",
                    "message": redact_secrets(line[:240]),
                    "detail": "",
                    "source": "updates.log",
                }
            )
    return out


def _parse_legacy_cleanup_lines() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in _read_tail_lines(CLEANUP_LOG_PATH, _LEGACY_TAIL_LINES):
        line = raw.strip()
        if not line:
            continue
        m = _RE_CLEANUP_LINE.match(line)
        if m:
            ts, tier, status, item_id, _freed, rest = m.groups()
            if tier == "T2" and item_id == "cmd-sanctuary":
                continue
            st_low = status.lower()
            lvl = "ERROR" if st_low == "error" else ("WARN" if st_low.startswith("skipped") else "INFO")
            out.append(
                {
                    "ts": ts,
                    "level": lvl,
                    "module": "cleaner",
                    "code": status.upper(),
                    "project": "",
                    "message": redact_secrets(f"{tier}:{item_id}"),
                    "detail": redact_secrets(rest.strip()),
                    "source": "cleanup.log",
                }
            )
    return out


def _normalize_level_filter(levels: Iterable[str] | str | None) -> set[str]:
    if not levels:
        return set()
    items = levels.split(",") if isinstance(levels, str) else list(levels)
    return {_normalize_level(x) for x in items if str(x).strip()}


def query_audit_logs(
    *,
    levels: Iterable[str] | str | None = None,
    module: str = "",
    search: str = "",
    verbose: bool = False,
    include_legacy_logs: bool = True,
    limit: int = 300,
) -> dict[str, Any]:
    """Query redacted audit entries plus optional legacy updates.log / cleanup.log tails."""
    collected: list[dict[str, Any]] = []
    for raw in _read_tail_lines(APP_AUDIT_LOG_PATH, _MAX_AUDIT_READ_LINES):
        s = raw.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        collected.append(
            {
                "ts": str(obj.get("ts") or ""),
                "level": _normalize_level(obj.get("level")),
                "module": redact_secrets(str(obj.get("module") or "core")),
                "code": redact_secrets(str(obj.get("code") or "")),
                "project": redact_secrets(str(obj.get("project") or "")),
                "message": redact_secrets(str(obj.get("message") or "")),
                "detail": redact_secrets(str(obj.get("detail") or "")),
                "verbose": bool(obj.get("verbose", False)),
                "source": "app_audit.jsonl",
            }
        )

    if include_legacy_logs:
        collected.extend(_parse_legacy_updater_lines())
        collected.extend(_parse_legacy_cleanup_lines())

    counts_by_level = {lvl: 0 for lvl in _VALID_LEVELS}
    modules_set: set[str] = set()
    for e in collected:
        counts_by_level[e["level"]] = counts_by_level.get(e["level"], 0) + 1
        if e["module"]:
            modules_set.add(e["module"])

    lvl_filter = _normalize_level_filter(levels)
    mod_filter = str(module or "").strip().lower()
    needle = str(search or "").strip().lower()
    include_debug = bool(verbose) or ("DEBUG" in lvl_filter)

    filtered: list[dict[str, Any]] = []
    for e in collected:
        if not include_debug and (e["level"] == "DEBUG" or e.get("verbose")):
            continue
        if lvl_filter and e["level"] not in lvl_filter:
            continue
        if mod_filter and e["module"].lower() != mod_filter:
            continue
        if needle:
            hay = " ".join((e["module"], e["code"], e["project"], e["message"], e["detail"])).lower()
            if needle not in hay:
                continue
        filtered.append(e)

    filtered.sort(key=lambda x: x.get("ts") or "", reverse=True)
    total = len(filtered)
    eff_limit = max(1, min(int(limit or 300), _MAX_AUDIT_READ_LINES))
    return {
        "entries": filtered[:eff_limit],
        "counts_by_level": counts_by_level,
        "modules": sorted(modules_set),
        "total": total,
        "verbose": bool(verbose),
    }


def _mask_phone_match(m: re.Match[str]) -> str:
    raw = m.group(0)
    if _RE_ISO_DATE.match(raw.strip()):
        return raw
    digits = sum(1 for ch in raw if ch.isdigit())
    if 9 <= digits <= 15 and not raw.strip().startswith(("202", "199", "198")):
        return "<PHONE>"
    return raw


def anonymize_for_llm(text: str) -> str:
    """Redact secrets and anonymize home paths, hostname, LAN IPs, emails & phone numbers."""
    out = redact_secrets(str(text or ""))
    try:
        home_str = str(Path.home())
        if len(home_str) > 3:
            out = out.replace(home_str, r"C:\Users\<USER>" if "\\" in home_str else "/home/<USER>")
    except OSError:
        pass
    out = _RE_HOME_WIN.sub(lambda _m: r"C:\Users\<USER>", out)
    out = _RE_HOME_POSIX.sub("/home/<USER>", out)
    out = _RE_HOME_MACOS.sub("/Users/<USER>", out)
    try:
        host = socket.gethostname().strip()
        if len(host) >= 3 and host.lower() not in {"localhost", "local"}:
            out = re.sub(rf"\b{re.escape(host)}\b", "<HOST>", out)
    except OSError:
        pass
    out = _RE_LAN_IP.sub("<LAN_IP>", out)
    out = _RE_EMAIL.sub("<EMAIL>", out)
    out = _RE_PHONE.sub(_mask_phone_match, out)
    return out


def _sanitize_value(val: str, anonymize: bool) -> str:
    return anonymize_for_llm(val) if anonymize else redact_secrets(val)


def _sanitize_entry(entry: dict[str, Any], anonymize: bool) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for k, v in entry.items():
        clean[str(k)] = _sanitize_value(v, anonymize) if isinstance(v, str) else v
    return clean


def export_audit_logs(
    entries: list[dict[str, Any]],
    *,
    fmt: str = "md",
    anonymize: bool = True,
    verbose: bool = False,
    meta: dict[str, Any] | None = None,
) -> tuple[str, str, str]:
    """Export audit log entries in md, llm, json, jsonl, or txt format.

    Returns (content, mime_type, filename).
    """
    settings = _read_log_settings()
    norm_fmt = str(fmt or "md").strip().lower()
    if norm_fmt not in {"md", "llm", "json", "jsonl", "txt"}:
        norm_fmt = "md"
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_entries = [_sanitize_entry(e, anonymize) for e in entries if isinstance(e, dict)]
    safe_meta = {
        str(k): _sanitize_value(str(v), anonymize)
        for k, v in (meta or {}).items()
    }

    if norm_fmt == "json":
        payload = {
            "app": "agy-workspace-sync",
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "anonymized": bool(anonymize),
            "verbose": bool(verbose),
            "meta": safe_meta,
            "count": len(safe_entries),
            "entries": safe_entries,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n", "application/json; charset=utf-8", f"agy-audit-{ts_slug}.json"

    if norm_fmt == "jsonl":
        body = "\n".join(json.dumps(e, ensure_ascii=False) for e in safe_entries)
        return (body + "\n" if body else ""), "application/x-ndjson; charset=utf-8", f"agy-audit-{ts_slug}.jsonl"

    if norm_fmt == "txt":
        lines = [
            f"{e.get('ts', '-')} [{e.get('level', 'INFO')}] {e.get('module', 'core')}"
            + (f"/{e.get('code')}" if e.get("code") else "")
            + (f" [{str(e['project']).strip()}]" if str(e.get("project") or "").strip() else "")
            + f": {e.get('message', '')}"
            + (f" | {e.get('detail')}" if verbose and e.get("detail") else "")
            for e in safe_entries
        ]
        return ("\n".join(lines) + "\n" if lines else ""), "text/plain; charset=utf-8", f"agy-audit-{ts_slug}.txt"

    max_lines = int(settings["llm_export_max_lines"])
    header = [
        f"# [DEBUG-FORENSIC] agy-workspace-sync v{VERSION}",
        f"- Schema: `{SCHEMA_VERSION}` | OS: `{platform.system()}` | Python: `{platform.python_version()}`",
        f"- Model hint: `{_sanitize_value(settings['llm_target_model_hint'], anonymize)}` | Anonymized: `{bool(anonymize)}` | Verbose: `{bool(verbose)}`",
    ]
    for mk, mv in sorted(safe_meta.items()):
        header.append(f"- {mk}: {mv}")
    header.append(f"- Entries: {len(safe_entries)}")
    header.append("")

    if norm_fmt == "llm":
        rows = [
            f"- `{e.get('ts', '-')}` **{e.get('level', 'INFO')}** `{e.get('module', 'core')}`"
            + (f"/`{e.get('code')}`" if e.get("code") else "")
            + (f" [{str(e['project']).strip()}]" if str(e.get("project") or "").strip() else "")
            + f": {e.get('message', '')}"
            + (f" ({e.get('detail')[:160]})" if e.get("detail") else "")
            for e in safe_entries
        ]
        combined = [*header, *rows]
        if len(combined) > max_lines:
            combined = combined[: max_lines - 1] + [f"- ... truncated to {max_lines} lines"]
        return "\n".join(combined) + "\n", "text/markdown; charset=utf-8", f"agy-debug-llm-{ts_slug}.md"

    md_lines = [*header, "## Events", ""]
    if not safe_entries:
        md_lines.append("_No matching audit entries._")
    else:
        for e in safe_entries:
            proj = str(e.get("project") or "").strip()
            proj_tag = f" [{proj}]" if proj else ""
            code_tag = f"/`{e['code']}`" if e.get("code") else ""
            md_lines.append(
                f"- `{e.get('ts', '-')}` **[{e.get('level', 'INFO')}]** `{e.get('module', 'core')}`{code_tag}{proj_tag}: {e.get('message', '')}"
            )
            if e.get("detail") and (verbose or e.get("level") in {"WARN", "ERROR"}):
                md_lines.append(f"  - detail: `{e['detail'][:400]}`")
    return "\n".join(md_lines) + "\n", "text/markdown; charset=utf-8", f"agy-debug-forensic-{ts_slug}.md"


def clear_audit_logs() -> int:
    """Atomically truncate APP_AUDIT_LOG_PATH under WorkspaceLock and return removed entry count."""
    with WorkspaceLock("agy-workspace-sync") as lock:
        if not lock.acquired:
            raise RuntimeError("WorkspaceLock busy")
        with _AUDIT_LOCK:
            count = 0
            if APP_AUDIT_LOG_PATH.is_file() and not APP_AUDIT_LOG_PATH.is_symlink():
                try:
                    count = sum(
                        1
                        for ln in APP_AUDIT_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
                        if ln.strip()
                    )
                except OSError:
                    count = 0
            atomic_write(APP_AUDIT_LOG_PATH, "", dry_run=False, private=True)
            rotated = APP_AUDIT_LOG_PATH.with_name(f"{APP_AUDIT_LOG_PATH.name}.1")
            if rotated.is_file() and not rotated.is_symlink():
                try:
                    rotated.unlink(missing_ok=True)
                except OSError:
                    pass
            return count


__all__ = [
    "anonymize_for_llm",
    "clear_audit_logs",
    "export_audit_logs",
    "query_audit_logs",
    "record_audit_event",
]
