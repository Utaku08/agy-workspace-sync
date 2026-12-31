"""agy_sync.telemetry_agy — Read-only Antigravity, AGY-Context & Context-Mode telemetry engine."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .config import CONFIG_MOD as _cfg
from .platform_compat import IS_MACOS, IS_WINDOWS
from .security import redact_secrets

_SQLITE_TIMEOUT_S = 0.5
_HOT_DOCS = ("AGENTS.md", "RULES.md", "CONCEPT.md", "ACTIVE_PLAN.md", "HANDOFF.md")
_HOT_MAX_LINES = 190
_MCP_WARN_TOKENS = 12000
_SKILL_BLOAT_THRESHOLD = 40
_PLUGIN_BLOAT_THRESHOLD = 8
_QUOTA_WARN_PCT = 30.0
_DEFAULT_CONTEXT_LIMIT = 200000
_CODE_EXEMPT_TOKENS = ("source", "src/", "src\\", ".py", ".ts", ".js", ".rs", ".go", "code")

_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_HOME_POSIX = re.compile(r"/home/[A-Za-z0-9._-]+")
_RE_SECRET_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|sk|AIza)_[A-Za-z0-9_-]{8,}\b")
_RE_LAST_MODEL = re.compile(r"last_selected_agent_model\s*:\s*\"?([A-Za-z0-9._/\- ]+)\"?")
_RE_MODEL_PLACEHOLDER = re.compile(r"^MODEL_PLACEHOLDER_[A-Z0-9_]+$", re.IGNORECASE)


def _format_model_label(raw_model: str, detected_model: str = "") -> str:
    cand = _sanitize_text(detected_model, 64)
    if cand and not _RE_MODEL_PLACEHOLDER.fullmatch(cand):
        return cand
    raw = _sanitize_text(raw_model, 64)
    if not raw:
        return ""
    if _RE_MODEL_PLACEHOLDER.fullmatch(raw) or raw.upper().startswith("MODEL_PLACEHOLDER"):
        return "Antigravity Model"
    return raw


def _sanitize_text(val: Any, max_len: int = 160) -> str:
    txt = str(val or "").strip()
    if not txt:
        return ""
    txt = redact_secrets(txt)
    txt = _RE_SECRET_TOKEN.sub("<redacted-token>", txt)
    txt = _RE_EMAIL.sub("<redacted-email>", txt)
    txt = _RE_HOME_POSIX.sub("~", txt)
    return txt[:max_len]


def _norm_path(raw: str | Path) -> str:
    try:
        return os.path.normcase(str(Path(raw).expanduser().resolve(strict=False)))
    except OSError:
        return os.path.normcase(str(raw))


def _uri_to_path(uri: str) -> str:
    s = str(uri or "").strip()
    if not s:
        return ""
    if s.startswith("file://"):
        parsed = urlsplit(s)
        path_s = unquote(parsed.path or "")
        if IS_WINDOWS and len(path_s) >= 3 and path_s[0] == "/" and path_s[2] == ":":
            path_s = path_s[1:]
        return path_s
    return s


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection | None:
    if not db_path.is_file() or db_path.is_symlink():
        return None
    try:
        resolved = db_path.resolve(strict=True).as_posix()
        return sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=_SQLITE_TIMEOUT_S)
    except (sqlite3.Error, OSError):
        return None


def _table_names(conn: sqlite3.Connection) -> set[str]:
    try:
        return {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    except sqlite3.Error:
        return set()


def _antigravity_app_data_dir() -> Path:
    home = _cfg.HOME
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        return Path(appdata) / "Antigravity" if appdata else home / "AppData" / "Roaming" / "Antigravity"
    if IS_MACOS:
        return home / "Library" / "Application Support" / "Antigravity"
    return home / ".config" / "Antigravity"


def _inspect_debug_port() -> dict[str, Any]:
    port_file = _antigravity_app_data_dir() / "DevToolsActivePort"
    if not port_file.is_file() or port_file.is_symlink():
        return {"enabled": False, "status": "missing_port_file", "port": None}
    try:
        lines = port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return {"enabled": False, "status": "unreadable", "port": None}
    if lines and lines[0].strip().isdigit():
        port = int(lines[0].strip())
        if 1 <= port <= 65535:
            return {"enabled": True, "status": "active", "port": port}
    return {"enabled": False, "status": "invalid_port_file", "port": None}


def _read_agy_context_store(ag_dir: Path) -> dict[str, Any]:
    quotas: dict[str, dict[str, Any]] = {
        "gemini_7d": {"remaining_pct": None, "reset_at_ms": None, "updated_at_ms": None},
        "gemini_5h": {"remaining_pct": None, "reset_at_ms": None, "updated_at_ms": None},
        "claude_gpt_7d": {"remaining_pct": None, "reset_at_ms": None, "updated_at_ms": None},
        "claude_gpt_5h": {"remaining_pct": None, "reset_at_ms": None, "updated_at_ms": None},
    }
    pool_map = {
        ("shared_gemini_main", "weekly"): "gemini_7d",
        ("shared_gemini_main", "5h"): "gemini_5h",
        ("shared_3p_pool", "weekly"): "claude_gpt_7d",
        ("shared_3p_pool", "5h"): "claude_gpt_5h",
    }
    plan_info: dict[str, Any] = {"available": False, "label": "", "context_scope_mode": "", "updated_at": ""}
    calls_by_cascade: dict[str, dict[str, Any]] = {}
    detected_model = ""
    totals = {"input_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "cache_saved_usd": 0.0, "calls": 0}
    sqlite_path = ag_dir / "pricing_ledger_v1.sqlite"
    available = False

    custom_plan_path = ag_dir / "custom_plan_v1.json"
    if custom_plan_path.is_file() and not custom_plan_path.is_symlink():
        try:
            data = json.loads(custom_plan_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                plan_info["available"] = True
                plan_info["context_scope_mode"] = _sanitize_text(data.get("contextScopeMode"), 40)
                plan_info["updated_at"] = _sanitize_text(data.get("updatedAt"), 40)
                raw_label = data.get("planLabel") or data.get("tier") or ""
                plan_info["label"] = _sanitize_text(raw_label, 48)
        except (OSError, ValueError):
            pass

    conn = _open_ro_sqlite(sqlite_path)
    if conn is not None:
        try:
            tables = _table_names(conn)
            if "quota_ledger_cursors" in tables:
                available = True
                rows = conn.execute(
                    "SELECT pool_key, window_key, last_fraction, last_reset_at_ms, last_ts_ms "
                    "FROM quota_ledger_cursors"
                ).fetchall()
                for pool_key, win_key, frac, reset_ms, ts_ms in rows:
                    slot = pool_map.get((str(pool_key or ""), str(win_key or "")))
                    if not slot:
                        continue
                    rem_pct = round(max(0.0, min(100.0, float(frac) * 100.0)), 1) if isinstance(frac, (int, float)) else None
                    quotas[slot] = {
                        "remaining_pct": rem_pct,
                        "reset_at_ms": int(reset_ms) if isinstance(reset_ms, (int, float)) else None,
                        "updated_at_ms": int(ts_ms) if isinstance(ts_ms, (int, float)) else None,
                    }
            if "calls" in tables:
                rows = conn.execute(
                    "SELECT cascade_id_lower, COUNT(*), COALESCE(SUM(input_tokens),0), "
                    "COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), "
                    "COALESCE(SUM(output_tokens),0), COALESCE(SUM(cost_usd),0.0), "
                    "COALESCE(SUM(cache_saved_usd),0.0) FROM calls GROUP BY cascade_id_lower"
                ).fetchall()
                for cid, cnt, in_t, cr_t, cw_t, out_t, cost, saved in rows:
                    cid_s = str(cid or "").strip().lower()
                    if not cid_s:
                        continue
                    calls_by_cascade[cid_s] = {
                        "calls": int(cnt or 0),
                        "input_tokens": int(in_t or 0),
                        "cache_read_tokens": int(cr_t or 0),
                        "cache_write_tokens": int(cw_t or 0),
                        "output_tokens": int(out_t or 0),
                        "cost_usd": round(float(cost or 0.0), 4),
                        "cache_saved_usd": round(float(saved or 0.0), 4),
                    }
                    totals["calls"] += int(cnt or 0)
                    totals["input_tokens"] += int(in_t or 0)
                    totals["cache_read_tokens"] += int(cr_t or 0)
                    totals["cache_write_tokens"] += int(cw_t or 0)
                    totals["output_tokens"] += int(out_t or 0)
                    totals["cost_usd"] += float(cost or 0.0)
                    totals["cache_saved_usd"] += float(saved or 0.0)
                try:
                    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(calls)").fetchall()}
                    model_col = next((c for c in ("model_name", "model_id", "model") if c in cols), None)
                    if model_col:
                        row = conn.execute(
                            f"SELECT {model_col} FROM calls WHERE {model_col} IS NOT NULL AND TRIM({model_col}) != '' "
                            "ORDER BY rowid DESC LIMIT 1"
                        ).fetchone()
                        if row and row[0]:
                            cand = _sanitize_text(row[0], 64)
                            if cand and not _RE_MODEL_PLACEHOLDER.fullmatch(cand):
                                detected_model = cand
                except sqlite3.Error:
                    pass
        except sqlite3.Error:
            pass
        finally:
            conn.close()

    totals["cost_usd"] = round(totals["cost_usd"], 4)
    totals["cache_saved_usd"] = round(totals["cache_saved_usd"], 4)
    debug_port = _inspect_debug_port()
    return {
        "available": available or plan_info["available"],
        "source": "pricing_ledger_v1.sqlite" if available else ("custom_plan_v1.json" if plan_info["available"] else "unavailable"),
        "debug_port": debug_port,
        "plan": plan_info,
        "quotas": quotas,
        "calls_totals": totals,
        "calls_by_cascade": calls_by_cascade,
        "detected_model": detected_model,
    }


def _read_context_mode_store(cm_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {
        "available": False,
        "saved_tokens": 0,
        "raw_bytes": 0,
        "filtered_bytes": 0,
        "saved_pct": 0.0,
        "indexed_sources": 0,
        "cutoff_kb": 8.0,
        "exemptions": [],
        "db_size_mb": 0.0,
        "max_db_size_mb": 500,
        "by_worktree": {},
        "by_session": {},
        "events_count": 0,
    }
    cfg_path = cm_dir / "context-mode.json"
    if cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                raw_cut = data.get("maxReadBytes")
                if isinstance(raw_cut, (int, float)) and raw_cut > 0:
                    out["cutoff_kb"] = round(float(raw_cut) / 1024.0, 1)
                raw_ex = data.get("exemptPaths")
                if isinstance(raw_ex, list):
                    out["exemptions"] = [_sanitize_text(x, 80) for x in raw_ex[:40] if isinstance(x, str) and x.strip()]
                raw_max_mb = data.get("maxDatabaseSizeMB")
                if isinstance(raw_max_mb, (int, float)) and raw_max_mb > 0:
                    out["max_db_size_mb"] = int(raw_max_mb)
        except (OSError, ValueError):
            pass

    db_path = cm_dir / "context.db"
    if db_path.is_file() and not db_path.is_symlink():
        try:
            wal_path = cm_dir / "context.db-wal"
            size_b = db_path.stat().st_size + (wal_path.stat().st_size if wal_path.is_file() else 0)
            out["db_size_mb"] = round(size_b / (1024.0 * 1024.0), 2)
        except OSError:
            pass

    conn = _open_ro_sqlite(db_path)
    if conn is None:
        return out
    try:
        tables = _table_names(conn)
        if "events" in tables:
            out["available"] = True
            rows = conn.execute(
                "SELECT worktree, session_id, COUNT(*), COALESCE(SUM(sandbox_bytes),0), "
                "COALESCE(SUM(returned_bytes),0), COALESCE(SUM(bytes),0) "
                "FROM events GROUP BY worktree, session_id"
            ).fetchall()
            for wt, sid, cnt, sbytes, rbytes, b_tot in rows:
                raw_b = int(sbytes or 0) or int(b_tot or 0)
                ret_b = int(rbytes or 0)
                saved_b = max(0, raw_b - ret_b)
                out["raw_bytes"] += raw_b
                out["filtered_bytes"] += ret_b
                out["events_count"] += int(cnt or 0)
                wt_key = _norm_path(str(wt)) if wt else ""
                if wt_key:
                    bucket = out["by_worktree"].setdefault(wt_key, {"raw_bytes": 0, "filtered_bytes": 0, "saved_bytes": 0, "events": 0, "sources": 0})
                    bucket["raw_bytes"] += raw_b
                    bucket["filtered_bytes"] += ret_b
                    bucket["saved_bytes"] += saved_b
                    bucket["events"] += int(cnt or 0)
                sid_s = str(sid or "").strip().lower()
                if sid_s:
                    sb = out["by_session"].setdefault(sid_s, {"raw_bytes": 0, "filtered_bytes": 0, "saved_bytes": 0, "events": 0, "worktree": wt_key})
                    sb["raw_bytes"] += raw_b
                    sb["filtered_bytes"] += ret_b
                    sb["saved_bytes"] += saved_b
                    sb["events"] += int(cnt or 0)
        if "sources" in tables:
            out["available"] = True
            out["indexed_sources"] = int(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0] or 0)
            for wt, scnt in conn.execute("SELECT worktree, COUNT(*) FROM sources GROUP BY worktree").fetchall():
                wt_key = _norm_path(str(wt)) if wt else ""
                if wt_key:
                    bucket = out["by_worktree"].setdefault(wt_key, {"raw_bytes": 0, "filtered_bytes": 0, "saved_bytes": 0, "events": 0, "sources": 0})
                    bucket["sources"] += int(scnt or 0)
    except sqlite3.Error:
        pass
    finally:
        conn.close()

    saved_total = max(0, out["raw_bytes"] - out["filtered_bytes"])
    out["saved_tokens"] = saved_total // 4
    out["saved_pct"] = round((saved_total / out["raw_bytes"]) * 100.0, 1) if out["raw_bytes"] > 0 else 0.0
    return out


def _read_conversations_index(ag_dir: Path) -> dict[str, dict[str, Any]]:
    conv_map: dict[str, dict[str, Any]] = {}
    conn = _open_ro_sqlite(ag_dir / "conversation_summaries.db")
    if conn is None:
        return conv_map
    try:
        if "conversation_summaries" not in _table_names(conn):
            return conv_map
        rows = conn.execute(
            "SELECT conversation_id, workspace_uris, step_count, last_modified_time "
            "FROM conversation_summaries"
        ).fetchall()
        for cid, uris_raw, steps, mtime in rows:
            cid_s = str(cid or "").strip().lower()
            if not cid_s:
                continue
            ws_keys: list[str] = []
            if isinstance(uris_raw, str) and uris_raw.strip():
                try:
                    parsed = json.loads(uris_raw)
                    if isinstance(parsed, list):
                        for item in parsed:
                            p_str = _uri_to_path(str(item))
                            if p_str:
                                ws_keys.append(_norm_path(p_str))
                except ValueError:
                    pass
            conv_map[cid_s] = {
                "workspace_keys": ws_keys,
                "step_count": int(steps or 0),
                "last_modified_time": _sanitize_text(mtime, 40),
            }
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return conv_map


def _measure_static_load(ag_dir: Path, cfg_dir: Path) -> dict[str, Any]:
    mcp_servers: dict[str, int] = {}
    mcp_dir = ag_dir / "mcp"
    if mcp_dir.is_dir():
        try:
            for srv in sorted(mcp_dir.iterdir(), key=lambda p: p.name.lower()):
                if not srv.is_dir():
                    continue
                b = sum(f.stat().st_size for f in srv.iterdir() if f.is_file() and not f.is_symlink())
                mcp_servers[srv.name] = b // 4
        except OSError:
            pass

    skills_count, skills_bytes = 0, 0
    s_dir = cfg_dir / "skills"
    if s_dir.is_dir():
        try:
            for item in s_dir.iterdir():
                sm = item / "SKILL.md"
                if item.is_dir() and sm.is_file() and not sm.is_symlink():
                    skills_count += 1
                    skills_bytes += sm.stat().st_size
        except OSError:
            pass

    plugins_count, plugin_skills_count, plugin_skills_bytes, rules_bytes = 0, 0, 0, 0
    p_dir = cfg_dir / "plugins"
    if p_dir.is_dir():
        try:
            for p_item in p_dir.iterdir():
                if not p_item.is_dir() or p_item.name.startswith("."):
                    continue
                plugins_count += 1
                for sm in p_item.glob("skills/**/SKILL.md"):
                    if sm.is_file() and not sm.is_symlink():
                        plugin_skills_count += 1
                        plugin_skills_bytes += sm.stat().st_size
                for rf in p_item.glob("rules/*.md"):
                    if rf.is_file() and not rf.is_symlink():
                        rules_bytes += rf.stat().st_size
        except OSError:
            pass

    last_model = ""
    state_file = ag_dir / "antigravity_state.pbtxt"
    if state_file.is_file() and not state_file.is_symlink():
        try:
            m = _RE_LAST_MODEL.search(state_file.read_text(encoding="utf-8", errors="ignore"))
            if m:
                last_model = _sanitize_text(m.group(1), 64)
        except OSError:
            pass

    # System prompt overhead: always-on rules + compact skill index (~2% of full SKILL.md bodies)
    rules_tokens = rules_bytes // 4
    skill_index_tokens = (skills_bytes + plugin_skills_bytes) // 200
    mcp_total_tokens = sum(mcp_servers.values())
    return {
        "last_model": last_model,
        "mcp_servers": mcp_servers,
        "mcp_tokens": mcp_total_tokens,
        "skills_count": skills_count,
        "active_skills": skills_count,
        "total_skills": skills_count + plugin_skills_count,
        "plugin_skills_count": plugin_skills_count,
        "plugins_count": plugins_count,
        "rules_tokens": rules_tokens,
        "system_prompt_tokens": rules_tokens + skill_index_tokens,
        "skills_raw_tokens": (skills_bytes + plugin_skills_bytes) // 4,
    }


def _scan_project_hot_and_traces(proj_path: Path) -> dict[str, Any]:
    hot_lines, hot_bytes = 0, 0
    agent_dir = proj_path / ".agent"
    if agent_dir.is_dir():
        for name in _HOT_DOCS:
            f = agent_dir / name
            if f.is_file() and not f.is_symlink():
                try:
                    raw = f.read_bytes()
                    hot_bytes += len(raw)
                    hot_lines += raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
                except OSError:
                    continue

    tools_used, skills_used, plugins_used = 0, 0, 0
    trace_file = agent_dir / "traces" / "skill_usage.jsonl"
    if trace_file.is_file() and not trace_file.is_symlink():
        try:
            for line in trace_file.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]:
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if not isinstance(obj, dict):
                    continue
                if obj.get("tool") or obj.get("tools"):
                    tools_used += 1
                if obj.get("skill") or obj.get("skills"):
                    skills_used += 1
                if obj.get("plugin") or obj.get("plugins"):
                    plugins_used += 1
        except (OSError, ValueError):
            pass

    return {
        "hot_lines": hot_lines,
        "hot_tokens": hot_bytes // 4,
        "hot_budget_ok": hot_lines <= _HOT_MAX_LINES,
        "tools_used": tools_used,
        "skills_used": skills_used,
        "plugins_used": plugins_used,
    }


def _build_anomalies(
    agy_ctx: dict[str, Any],
    cm: dict[str, Any],
    static_load: dict[str, Any],
    mcp_audit: dict[str, Any] | None,
    by_project: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    if not agy_ctx["debug_port"]["enabled"]:
        anomalies.append({
            "id": "debug_port_disabled",
            "severity": "warn",
            "title": "Port de debug Antigravity désactivé",
            "detail": "DevToolsActivePort absent — AGY-Context ne peut pas collecter les appels live ni la ventilation exacte.",
            "metric": agy_ctx["debug_port"]["status"],
            "fix_hint": "Relancer Antigravity avec --remote-debugging-port=0 (ou via le lanceur AGY-Context).",
        })

    sc = static_load["skills_count"]
    pc = static_load["plugins_count"]
    if sc > _SKILL_BLOAT_THRESHOLD or pc > _PLUGIN_BLOAT_THRESHOLD:
        anomalies.append({
            "id": "skill_plugin_bloat",
            "severity": "warn",
            "title": "Surcharge skills / plugins détectée",
            "detail": f"{sc} skills utilisateur et {pc} plugins gonflent l'index du prompt système.",
            "metric": f"{sc} skills / {pc} plugins",
            "fix_hint": "Désactiver les skills/plugins inutilisés pour alléger le prompt système.",
        })

    broken_mcp = len((mcp_audit or {}).get("broken") or []) + len((mcp_audit or {}).get("missing_commands") or [])
    if static_load["mcp_tokens"] > _MCP_WARN_TOKENS or broken_mcp > 0:
        anomalies.append({
            "id": "mcp_tax_or_broken",
            "severity": "error" if broken_mcp > 0 else "warn",
            "title": "Taxe MCP élevée ou serveurs cassés",
            "detail": f"Schémas MCP estimés à {static_load['mcp_tokens']} tokens ({broken_mcp} erreur(s) d'audit).",
            "metric": f"{static_load['mcp_tokens']} tok / {broken_mcp} broken",
            "fix_hint": "Désactiver les serveurs MCP inactifs ou lancer la réparation MCP.",
        })

    g7 = agy_ctx["quotas"]["gemini_7d"]["remaining_pct"]
    if isinstance(g7, (int, float)) and g7 <= _QUOTA_WARN_PCT:
        anomalies.append({
            "id": "quota_gemini_7d_low",
            "severity": "warn" if g7 > 10.0 else "error",
            "title": "Quota hebdomadaire Gemini bas",
            "detail": f"Gemini 7d à {g7:.1f}% — basculer les tâches d'exécution vers Direct Helium.",
            "metric": f"{g7:.1f}%",
            "fix_hint": "Utiliser Direct Helium pour les tâches mécaniques afin de préserver le quota.",
        })

    exempt_low = [e.lower() for e in cm.get("exemptions") or []]
    src_exempt = any(tok in ex for ex in exempt_low for tok in _CODE_EXEMPT_TOKENS)
    if not cm["available"]:
        anomalies.append({
            "id": "context_mode_inactive",
            "severity": "info",
            "title": "Context-Mode inactif ou introuvable",
            "detail": "Aucune donnée lisible dans ~/.context-mode/context.db.",
            "metric": "0 events",
            "fix_hint": "Vérifier l'installation du plugin context-mode.",
        })
    elif src_exempt:
        anomalies.append({
            "id": "context_mode_source_exempt",
            "severity": "warn",
            "title": "Code source potentiellement exempté de Context-Mode",
            "detail": "exemptPaths contient une règle qui pourrait court-circuiter la compression sur du code source.",
            "metric": f"{len(exempt_low)} exemptions",
            "fix_hint": "Retirer les dossiers de code source de exemptPaths dans context-mode.json.",
        })
    elif cm["db_size_mb"] > cm["max_db_size_mb"]:
        anomalies.append({
            "id": "context_mode_db_bloat",
            "severity": "warn",
            "title": "Base context.db volumineuse",
            "detail": f"{cm['db_size_mb']:.1f} Mo dépasse le seuil de {cm['max_db_size_mb']} Mo.",
            "metric": f"{cm['db_size_mb']:.1f} Mo",
            "fix_hint": "Lancer ctx_purge ou nettoyer les anciennes entrées via l'onglet Nettoyage.",
        })

    for proj in by_project:
        if proj["project"] != "_global_unattributed" and not proj["hot_budget_ok"]:
            anomalies.append({
                "id": f"hot_budget_{proj['project']}",
                "severity": "warn",
                "title": f"Budget HOT dépassé ({proj['project']})",
                "detail": f"{proj['hot_lines']}L dans .agent/ (seuil {_HOT_MAX_LINES}L, {proj['hot_tokens']} tok).",
                "metric": f"{proj['hot_lines']}L",
                "fix_hint": "Compacter HANDOFF.md / ACTIVE_PLAN.md sous 190 lignes totales.",
            })

    return anomalies


def collect_antigravity_telemetry(
    projects: list[dict[str, Any]],
    agents_info: dict[str, Any] | None,
    mcp_audit: dict[str, Any] | None,
    cfg: dict[str, Any] | None,
) -> dict[str, Any]:
    """Aggregate read-only AGY-Context, Context-Mode & static local telemetry."""
    if isinstance(cfg, dict) and not cfg.get("telemetry_enabled", True):
        return {
            "enabled": False,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "context_window": {"total": 0, "limit": _DEFAULT_CONTEXT_LIMIT, "pct": 0.0, "segments": {"system_prompt": 0, "mcp": 0, "tools": 0, "messages": 0}},
            "quotas": {},
            "debug_port": {"enabled": False, "status": "disabled", "port": None},
            "context_mode": {"available": False, "saved_tokens": 0},
            "by_project": [],
            "anomalies": [],
            "sources": [],
        }

    gemini_dir = _cfg.HOME / ".gemini"
    ag_dir = gemini_dir / "antigravity"
    cfg_dir = gemini_dir / "config"
    cm_dir = _cfg.HOME / ".context-mode"

    agy_ctx = _read_agy_context_store(ag_dir)
    cm = _read_context_mode_store(cm_dir)
    conv_idx = _read_conversations_index(ag_dir)
    static_load = _measure_static_load(ag_dir, cfg_dir)

    proj_by_key: dict[str, dict[str, Any]] = {}
    by_project: list[dict[str, Any]] = []
    for p in projects or []:
        if not isinstance(p, dict):
            continue
        p_path_s = str(p.get("path") or "").strip()
        p_name = str(p.get("name") or Path(p_path_s).name or "project")
        if not p_path_s:
            continue
        pk = _norm_path(p_path_s)
        ht = _scan_project_hot_and_traces(Path(p_path_s))
        cm_b = cm["by_worktree"].get(pk, {})
        entry = {
            "project": p_name,
            "path": _sanitize_text(p_path_s, 240),
            "total_tokens": ht["hot_tokens"],
            "segments": {
                "system_prompt": ht["hot_tokens"],
                "mcp": 0,
                "tools": 0,
                "messages": 0,
            },
            "saved_tokens_cm": int(cm_b.get("saved_bytes", 0)) // 4,
            "hot_lines": ht["hot_lines"],
            "hot_tokens": ht["hot_tokens"],
            "hot_budget_ok": ht["hot_budget_ok"],
            "sessions_count": 0,
            "tools_used": ht["tools_used"],
            "skills_used": ht["skills_used"],
            "plugins_used": ht["plugins_used"],
            "source_kind": "static",
        }
        proj_by_key[pk] = entry
        by_project.append(entry)

    unattr_messages, unattr_sessions = 0, 0
    for cid, meta in conv_idx.items():
        call_info = agy_ctx["calls_by_cascade"].get(cid)
        msg_tok = (call_info["input_tokens"] + call_info["output_tokens"]) if call_info else (meta["step_count"] * 120)
        matched = next((proj_by_key[wk] for wk in meta["workspace_keys"] if wk in proj_by_key), None)
        if matched is not None:
            matched["sessions_count"] += 1
            matched["segments"]["messages"] += msg_tok
            matched["total_tokens"] += msg_tok
            matched["source_kind"] = "live+static" if call_info else "index+static"
        else:
            unattr_sessions += 1
            unattr_messages += msg_tok

    unattr_saved_b = sum(
        b.get("saved_bytes", 0) for wk, b in cm["by_worktree"].items() if wk not in proj_by_key
    )
    by_project.append({
        "project": "_global_unattributed",
        "path": "",
        "total_tokens": static_load["system_prompt_tokens"] + static_load["mcp_tokens"] + unattr_messages,
        "segments": {
            "system_prompt": static_load["system_prompt_tokens"],
            "mcp": static_load["mcp_tokens"],
            "tools": 0,
            "messages": unattr_messages,
        },
        "saved_tokens_cm": unattr_saved_b // 4,
        "hot_lines": 0,
        "hot_tokens": 0,
        "hot_budget_ok": True,
        "sessions_count": unattr_sessions,
        "tools_used": 0,
        "skills_used": 0,
        "plugins_used": 0,
        "source_kind": "global_baseline",
    })

    seg_totals = {
        "system_prompt": sum(e["segments"]["system_prompt"] for e in by_project),
        "mcp": static_load["mcp_tokens"],
        "tools": agy_ctx["calls_totals"]["cache_read_tokens"] // 10 if agy_ctx["calls_totals"]["calls"] else 0,
        "messages": agy_ctx["calls_totals"]["input_tokens"] + agy_ctx["calls_totals"]["output_tokens"],
    }
    ctx_total = sum(seg_totals.values())
    ctx_pct = round(min(100.0, (ctx_total / _DEFAULT_CONTEXT_LIMIT) * 100.0), 1)

    anomalies = _build_anomalies(agy_ctx, cm, static_load, mcp_audit, by_project)
    # Unify skill counts with agent_discovery when provided
    active_skills = int(static_load.get("active_skills", static_load["skills_count"]))
    total_skills = int(static_load.get("total_skills", active_skills + static_load["plugin_skills_count"]))
    if isinstance(agents_info, dict):
        disc_skills = agents_info.get("active_skills")
        if disc_skills is None:
            disc_skills = agents_info.get("skills_count")
        if disc_skills is None and isinstance(agents_info.get("skills"), list):
            disc_skills = len(agents_info["skills"])
        if isinstance(disc_skills, int) and disc_skills >= 0:
            active_skills = disc_skills
        disc_total = agents_info.get("total_skills")
        if isinstance(disc_total, int) and disc_total >= active_skills:
            total_skills = disc_total
        else:
            total_skills = max(total_skills, active_skills)
    static_load["skills_count"] = active_skills
    static_load["active_skills"] = active_skills
    static_load["total_skills"] = total_skills

    active_sources: list[str] = []
    if agy_ctx["available"]:
        active_sources.append("AGY-Context")
    if cm["available"]:
        active_sources.append("Context Mode")
    if conv_idx:
        active_sources.append("Conversations")
    if any(
        e.get("hot_lines", 0) > 0 or e.get("tools_used", 0) > 0 or e.get("skills_used", 0) > 0
        for e in by_project
        if e.get("project") != "_global_unattributed"
    ):
        active_sources.append(".agent/ HOT")
    if not active_sources:
        active_sources.append("Estimation statique")

    display_model = _format_model_label(static_load["last_model"], agy_ctx.get("detected_model", ""))

    return {
        "enabled": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources": active_sources,
        "model": display_model,
        "active_skills": active_skills,
        "total_skills": total_skills,
        "debug_port": agy_ctx["debug_port"],
        "plan": agy_ctx["plan"],
        "quotas": agy_ctx["quotas"],
        "context_window": {
            "total": ctx_total,
            "limit": _DEFAULT_CONTEXT_LIMIT,
            "pct": ctx_pct,
            "segments": seg_totals,
            "live_calls": agy_ctx["calls_totals"]["calls"],
        },
        "context_mode": {
            "available": cm["available"],
            "saved_tokens": cm["saved_tokens"],
            "raw_bytes": cm["raw_bytes"],
            "filtered_bytes": cm["filtered_bytes"],
            "saved_pct": cm["saved_pct"],
            "indexed_sources": cm["indexed_sources"],
            "cutoff_kb": cm["cutoff_kb"],
            "exemptions": cm["exemptions"],
            "db_size_mb": cm["db_size_mb"],
            "events_count": cm["events_count"],
        },
        "static_load": static_load,
        "agents_detected": len((agents_info or {}).get("agents") or []) if isinstance(agents_info, dict) else 0,
        "by_project": by_project,
        "anomalies": anomalies,
    }


__all__ = ["collect_antigravity_telemetry"]
