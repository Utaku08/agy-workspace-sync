"""agy_sync.menu — Interactive --menu control center & sync/toolchain coordinators."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
try:
    import select
except ImportError:  # pragma: no cover
    select = None  # type: ignore[assignment]
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .platform_compat import IS_WINDOWS, enable_console_utf8_and_vt

if IS_WINDOWS:
    try:
        import msvcrt
    except ImportError:  # pragma: no cover
        msvcrt = None  # type: ignore[assignment]
    termios = None  # type: ignore[assignment]
    tty = None  # type: ignore[assignment]
else:
    msvcrt = None  # type: ignore[assignment]
    try:
        import termios
        import tty
    except ImportError:  # pragma: no cover
        termios = None  # type: ignore[assignment]
        tty = None  # type: ignore[assignment]

from .audit_log import record_audit_event
from .config import (
    APP_AUDIT_LOG_PATH,
    CACHE_DIR,
    CONFIG_PATH,
    GITHUB_CACHE_PATH,
    HOME,
    REPORT_JSON,
    UPDATER_LOG_PATH,
    UPDATER_STATUS_PATH,
    VERSION,
    WorkspaceLock,
    atomic_write,
    c,
    load_or_init_config,
)
from .forensics import (
    advise_project_optimization,
    find_unslop_detector,
    get_installed_skill_names_fast,
    inspect_git_forensics,
    inspect_sqlite_db,
    recommend_skills_for_project,
    run_unslop_detector,
)
from .menu_views import (
    _build_antigravity_prompt,
    _load_project_graph_snapshot,
    _make_base_ns,
    _menu_deep_cleaner,
    _menu_diagnostic_and_repair,
    _menu_github_radar,
    _menu_graphify_global,
    _menu_graphify_global_hub,
    _menu_history_delta,
    _menu_single_project,
    _menu_skills_manager,
    _print_cleaner_table,
)
from .radar import discover_github_recommendations, extract_workspace_profile
from .reports import (
    DASHBOARD_HTML,
    PREV_REPORT_JSON,
    _ANSI_RE,
    _active_bg_outcomes,
    _char_width,
    _pad_cell,
    _truncate_ellipsis,
    _visible_len,
    compute_run_delta,
    compute_workspace_health_score,
    format_delta_badge,
    load_report_json,
    print_summary,
    write_global_report,
    write_html_dashboard,
    write_repo_and_forensic_maps,
)
from .scanner import (
    _extract_file_hash_map,
    audit_agent_docs_and_hygiene,
    discover_linked_home_paths,
    discover_projects,
    run_graphify_step,
    scan_source_tree,
)
from .security import (
    audit_mcp_configs,
    audit_storage_breakdown,
    build_repair_plan,
    deduplicate_workspace_dlp_findings,
)
from .telemetry_agy import collect_antigravity_telemetry
from .toolchain import audit_important_directories, build_telemetry_summary, check_global_toolchain


_RESIZE_SENTINEL = "__RESIZE__"


def _term_width() -> int:
    return max(60, min(shutil.get_terminal_size((108, 30)).columns, 240))


def _fit_ansi(styled: str, width: int) -> str:
    """Truncate and pad styled text to exact visible width without breaking ANSI escapes."""
    if width <= 0:
        return ""
    vis = _visible_len(styled)
    if vis <= width:
        return styled + (" " * (width - vis))
    if width == 1:
        return "…"
    out: list[str] = []
    used = 0
    limit = width - 1
    pos = 0
    has_ansi = False
    for m in _ANSI_RE.finditer(styled):
        seg = styled[pos : m.start()]
        for ch in seg:
            cw = _char_width(ch)
            if used + cw > limit:
                out.append("…" + ("\x1b[0m" if has_ansi else ""))
                return "".join(out) + (" " * max(0, width - used - 1))
            out.append(ch)
            used += cw
        out.append(m.group(0))
        has_ansi = True
        pos = m.end()
    for ch in styled[pos:]:
        cw = _char_width(ch)
        if used + cw > limit:
            break
        out.append(ch)
        used += cw
    out.append("…" + ("\x1b[0m" if has_ansi else ""))
    return "".join(out) + (" " * max(0, width - used - 1))


def _is_interactive_tty() -> bool:
    if IS_WINDOWS:
        if msvcrt is None:
            return False
    elif termios is None or tty is None or select is None:
        return False
    if getattr(input, "__module__", "") != "builtins":
        return False
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def _read_key_instant(prompt: str, *, default: str = "", esc_value: str = "") -> str:
    """Read a single key immediately (cbreak on POSIX, msvcrt on Windows); fall back to input() on pipes/tests."""
    if not _is_interactive_tty():
        raw = input(prompt).strip().lower()
        return raw if raw else default

    print(prompt, end="", flush=True)
    if IS_WINDOWS and msvcrt is not None:
        last_size = shutil.get_terminal_size((108, 30))
        resize_deadline: float | None = None
        while True:
            cur_size = shutil.get_terminal_size((108, 30))
            if cur_size != last_size:
                last_size = cur_size
                resize_deadline = time.monotonic() + 0.10
            if resize_deadline is not None and time.monotonic() >= resize_deadline:
                return _RESIZE_SENTINEL
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch == "\x04":
                    raise EOFError
                if ch == "\x03":
                    raise KeyboardInterrupt
                if ch in ("\r", "\n"):
                    print(default or "")
                    return default
                if ch == "\x1b":
                    if esc_value:
                        print(esc_value)
                        return esc_value
                    continue
                if ch in ("\x00", "\xe0"):
                    if msvcrt.kbhit():
                        msvcrt.getwch()
                    continue
                norm = ch.strip().lower()
                if norm:
                    print(norm)
                    return norm
            time.sleep(0.04)

    resized = False
    prev_handler = None
    winch_installed = False

    def _on_winch(_signum: int, _frame: Any) -> None:
        nonlocal resized
        resized = True

    if hasattr(signal, "SIGWINCH"):
        try:
            prev_handler = signal.getsignal(signal.SIGWINCH)
            signal.signal(signal.SIGWINCH, _on_winch)
            winch_installed = True
        except (ValueError, OSError):
            winch_installed = False

    fd = sys.stdin.fileno()
    old_attrs = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        while True:
            rlist, _, _ = select.select([fd], [], [], 0.15)
            if resized:
                # Coalesce rapid drag-resize SIGWINCH bursts (100ms quiet window)
                deadline = time.monotonic() + 0.10
                while True:
                    resized = False
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    select.select([fd], [], [], remaining)
                    if resized:
                        deadline = time.monotonic() + 0.10
                        continue
                    break
                return _RESIZE_SENTINEL
            if not rlist:
                continue
            raw_b = os.read(fd, 1)
            if not raw_b or raw_b == b"\x04":
                raise EOFError
            if raw_b == b"\x03":
                raise KeyboardInterrupt
            if raw_b in (b"\r", b"\n"):
                print(default or "")
                return default
            if raw_b == b"\x1b":
                has_seq = False
                while select.select([fd], [], [], 0.01)[0]:
                    os.read(fd, 1)
                    has_seq = True
                if not has_seq and esc_value:
                    print(esc_value)
                    return esc_value
                continue
            buf = raw_b
            if buf[0] >= 0x80:
                for _ in range(3):
                    if not select.select([fd], [], [], 0.005)[0]:
                        break
                    buf += os.read(fd, 1)
            ch = buf.decode("utf-8", errors="ignore").strip().lower()
            if ch:
                print(ch)
                return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
        if winch_installed:
            try:
                signal.signal(signal.SIGWINCH, prev_handler)
            except (ValueError, OSError):
                pass


def _is_bg_worker_active() -> bool:
    """Non-blocking probe whether the detached updater worker currently holds its lock."""
    lock = WorkspaceLock("updater", CACHE_DIR)
    if lock.acquire():
        lock.release()
        return False
    return True


def process_project(
    proj: Path,
    cfg: dict[str, Any],
    args: argparse.Namespace,
    installed_skills: set[str] | None = None,
    unslop_detector: Path | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    state_path = proj / ".agent" / ".agy_sync_state.json"
    prev_state: dict[str, Any] = {}
    if state_path.is_file():
        try:
            prev_state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            prev_state = {}

    prev_files_cache = prev_state.get("files_cache", {}) if isinstance(prev_state, dict) else {}
    forensic_enabled = not args.fast
    deep_hash = bool(args.deep_hash or args.forensic)

    run_sec = bool(getattr(args, "security_audit", False) or deep_hash)
    tree = scan_source_tree(
        proj,
        cfg,
        prev_files_cache=prev_files_cache,
        forensic=forensic_enabled,
        deep_hash=deep_hash,
        security_audit=run_sec,
        cancel_event=cancel_event,
    )
    git_info = inspect_git_forensics(proj)
    links = discover_linked_home_paths(proj, cfg)
    graph = run_graphify_step(
        proj=proj,
        tree=tree,
        prev_state=prev_state,
        force=args.force,
        sync_global=args.sync_global,
        dry_run=args.dry_run,
        major_min=int(cfg.get("major_change_min_files", 5)),
    )

    all_sqlites = sorted(set(tree["sqlite_files"]) | set(links["extra_sqlites"]))
    dbs = [
        inspect_sqlite_db(
            db_p,
            maintain=args.sqlite_maintain,
            wal_bloat_mb=int(cfg.get("wal_bloat_mb_threshold", 32)),
            dry_run=args.dry_run,
        )
        for db_p in all_sqlites
    ]
    agent_audit = audit_agent_docs_and_hygiene(
        proj,
        sync_workflows=args.sync_workflows,
        dry_run=args.dry_run,
        files_meta=tree["files_meta"],
    )
    skills_set = installed_skills if installed_skills is not None else get_installed_skill_names_fast()
    detector = unslop_detector if unslop_detector is not None else find_unslop_detector()
    has_ui = tree["ui_totals"]["files"] > 0
    run_unslop = bool(has_ui and (getattr(args, "unslop", False) or deep_hash))
    if run_unslop:
        unslop_res = run_unslop_detector(proj, detector_path=detector)
    else:
        unslop_res = {"ran": False, "available": detector is not None, "findings_count": 0, "sample": [], "error": None}
    sec_res = tree.get("security") if run_sec else None
    recommended_skills = recommend_skills_for_project(
        tree, graph, agent_audit, skills_set, unslop_res, security_res=sec_res
    )
    advisor = advise_project_optimization(
        proj.name,
        tree,
        graph=graph,
        agent_audit=agent_audit,
        security_res=sec_res,
        handoff_lines=agent_audit.get("handoff_lines"),
    )
    write_repo_and_forensic_maps(
        proj,
        tree,
        graph,
        git_info,
        dbs,
        links,
        agent_audit,
        recommended_skills,
        unslop_res,
        dry_run=args.dry_run,
        security_res=sec_res,
        advisor=advisor,
    )

    caches_cleaned = 0
    if args.clean_caches and not args.dry_run:
        for cdir in tree["cache_dirs"]:
            try:
                shutil.rmtree(cdir)
                caches_cleaned += 1
            except OSError:
                pass

    if not args.dry_run:
        cur_hashes = {k: str(v["h"]) for k, v in tree["files_meta"].items()}
        if graph["baseline_updated"]:
            new_graph_baseline = cur_hashes
        else:
            existing_base = _extract_file_hash_map(prev_state.get("graph_baseline_hashes"))
            new_graph_baseline = existing_base or _extract_file_hash_map(prev_state.get("files_meta")) or cur_hashes

        new_state: dict[str, Any] = {
            "version": VERSION,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "fingerprint": tree["fingerprint"],
            "code_file_count": tree["code_file_count"],
            "files_cache": tree["files_meta"],
            "graph_baseline_hashes": new_graph_baseline,
        }
        if graph.get("graph_sig"):
            new_state["graph_metrics_cache"] = {
                "sig": graph["graph_sig"],
                "nodes": graph["nodes"],
                "edges": graph["edges"],
                "communities": graph["communities"],
                "god_nodes": [list(x) for x in graph["god_nodes"]],
                "cycles": graph["cycles"],
            }
        atomic_write(state_path, json.dumps(new_state, separators=(",", ":")), dry_run=False, private=True)

    warnings: list[str] = []
    if graph["warning"]:
        warnings.append(f"graphify: {graph['warning']}")
    if tree["stealth_modified"]:
        warnings.append(f"FORENSIC ALERT: {len(tree['stealth_modified'])} mutation(s) furtive(s) SHA-256")
    warnings.extend(agent_audit["warnings"])
    for db in dbs:
        for w in db["warnings"]:
            warnings.append(f"sqlite({Path(db['path']).name}): {w}")
    if graph["cycles"]:
        warnings.append(f"{len(graph['cycles'])} cycle(s) d'import")

    return {
        "name": proj.name,
        "path": str(proj),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "code_files": tree["code_file_count"],
        "lang_counts": tree["lang_counts"],
        "top_deps": [d[0] for d in tree["top_deps"][:10]],
        "cache_hits": tree["cache_hits"],
        "forensic": forensic_enabled,
        "deep_hash": deep_hash,
        "stealth_modified_count": len(tree["stealth_modified"]),
        "todos": tree["code_stats"]["todos"],
        "routes": tree["code_stats"]["routes"],
        "internal_edges": tree["internal_edges_count"],
        "ui_files": tree["ui_totals"]["files"],
        "ui_score": tree["ui_score"],
        "ui_frameworks": tree["ui_frameworks"],
        "unslop_findings": unslop_res.get("findings_count", 0) if unslop_res.get("ran") else None,
        "ponytail_debt": tree["code_stats"].get("ponytail_debt", 0),
        "recommended_skills": [s for s, _ in recommended_skills],
        "git": git_info,
        "graph": {
            "action": graph["action"],
            "reason": graph["reason"],
            "nodes": graph["nodes"],
            "edges": graph["edges"],
            "cycles": len(graph["cycles"]),
            "cycle_details": list(graph["cycles"][:8]),
            "god_nodes": [list(x) for x in graph["god_nodes"][:8]],
            "cached": graph["graph_cached"],
            "reflected": graph["reflected"],
            "global_synced": graph["global_synced"],
        },
        "monoliths_split": len(tree["monoliths_split"]),
        "monoliths_warn": len(tree["monoliths_warn"]),
        "dbs_count": len(dbs),
        "dbs_maintained": sum(1 for d in dbs if d["maintained"]),
        "linked_dirs_count": len(links["linked_dirs"]),
        "desktop_count": len(links["desktop_entries"]),
        "doc_drift_count": len(agent_audit["doc_drift_missing"]),
        "doc_drift_missing": agent_audit["doc_drift_missing"],
        "doc_drift_suggestions": agent_audit.get("doc_drift_suggestions", []),
        "caches_cleaned": caches_cleaned,
        "security": sec_res,
        "advisor": advisor,
        "warnings": warnings,
    }


def _proj_merge_key(item: dict[str, Any]) -> str:
    raw_p = str(item.get("path") or "").strip()
    if raw_p:
        try:
            return os.path.normcase(str(Path(raw_p).expanduser().resolve(strict=False)))
        except OSError:
            return os.path.normcase(raw_p)
    return str(item.get("name") or "").strip().lower()


def _merge_filtered_projects(prev_projects: Any, scanned: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {}
    if isinstance(prev_projects, list):
        for it in prev_projects:
            if isinstance(it, dict):
                k = _proj_merge_key(it)
                if k:
                    by_key[k] = it
    for it in scanned:
        k = _proj_merge_key(it)
        if k:
            by_key[k] = it
    return sorted(by_key.values(), key=lambda r: str(r.get("name") or "").lower())


def _build_last_run_synthesis(
    args: argparse.Namespace,
    results: list[dict[str, Any]],
    toolchain: dict[str, Any],
    prev_report: dict[str, Any],
    health_score: int,
    started_at: str,
    finished_at: str,
    elapsed_s: float,
) -> dict[str, Any]:
    mode = "force" if getattr(args, "force", False) else ("forensic" if getattr(args, "forensic", False) else "quick")
    cur_snap = {"generated_at": finished_at, "health_score": health_score, "toolchain": toolchain, "projects": results}
    delta = compute_run_delta(prev_report, cur_snap) if prev_report else {}
    files_scanned = sum(int(r.get("code_files") or 0) for r in results)
    cache_hits = sum(int(r.get("cache_hits") or 0) for r in results)
    projects_updated = sum(
        1 for r in results if str((r.get("graph") or {}).get("action") or "") not in {"", "unchanged", "skipped", "cached"}
    )
    agents_disc = toolchain.get("agents_discovery") if isinstance(toolchain.get("agents_discovery"), dict) else {}
    parity = toolchain.get("install_parity") if isinstance(toolchain.get("install_parity"), dict) else {}
    sec_sum = toolchain.get("security_summary") if isinstance(toolchain.get("security_summary"), dict) else {}
    ag_tel = toolchain.get("antigravity_telemetry") if isinstance(toolchain.get("antigravity_telemetry"), dict) else {}
    tel_anomalies = ag_tel.get("anomalies") if isinstance(ag_tel.get("anomalies"), list) else []
    cm_tel = ag_tel.get("context_mode") if isinstance(ag_tel.get("context_mode"), dict) else {}
    outdated = parity.get("outdated_targets") if isinstance(parity.get("outdated_targets"), list) else []
    dlp_total = int(sec_sum.get("dlp_findings_total") or 0)
    dlp_crit = int(sec_sum.get("dlp_critical_total") or 0)
    clean_mb = float(sec_sum.get("cleanable_cache_mb") or 0.0)
    cycles = sum(int((r.get("graph") or {}).get("cycles") or 0) for r in results)
    drift_cur = sum(int(r.get("doc_drift_count") or 0) for r in results)
    top_actions: list[dict[str, str]] = []
    if outdated:
        top_actions.append({"id": "parity_sync", "label": f"Synchroniser {len(outdated)} cible(s) obsolète(s)", "severity": "warn", "action": "parity_sync"})
    if dlp_total > 0:
        top_actions.append({"id": "security_dlp", "label": f"{dlp_total} alerte(s) DLP ({dlp_crit} critique(s))", "severity": "critical" if dlp_crit else "warn", "action": "open_security"})
    if clean_mb >= 100.0:
        top_actions.append({"id": "cleaner", "label": f"{clean_mb:.0f} Mo de caches nettoyables", "severity": "info", "action": "open_cleaner"})
    if cycles > 0:
        top_actions.append({"id": "cycles", "label": f"{cycles} cycle(s) d'import détecté(s)", "severity": "warn", "action": "open_projects"})
    if drift_cur > 0:
        top_actions.append({"id": "doc_drift", "label": f"{drift_cur} référence(s) doc en dérive", "severity": "info", "action": "open_projects"})
    return {
        "mode": mode,
        "started_at": started_at,
        "finished_at": finished_at,
        "elapsed_s": round(elapsed_s, 2),
        "projects_total": len(results),
        "projects_updated": projects_updated,
        "files_scanned": files_scanned,
        "cache_hits": cache_hits,
        "cache_misses": max(0, files_scanned - cache_hits),
        "health_before": delta.get("health_prev"),
        "health_after": health_score,
        "health_delta": delta.get("health_delta"),
        "drift_delta": delta.get("drift_delta"),
        "warn_delta": delta.get("warnings_delta"),
        "new_warnings": list((delta.get("warnings_new") or [])[:15]),
        "resolved_warnings": list((delta.get("warnings_resolved") or [])[:15]),
        "agents_detected_count": int(agents_disc.get("detected_count") or 0),
        "plugins_count": int(agents_disc.get("plugins_count") or 0),
        "skills_count": int(agents_disc.get("skills_count") or toolchain.get("skills_count") or 0),
        "telemetry_anomalies_count": len(tel_anomalies),
        "tokens_saved_cm": int(cm_tel.get("saved_tokens") or 0),
        "top_actions": top_actions[:5],
    }


def execute_sync_run(
    args: argparse.Namespace,
    *,
    progress_cb: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
    project_names: set[str] | list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], int, float]:
    t_start = time.monotonic()
    started_at_iso = datetime.now(timezone.utc).isoformat()
    prev_report_snap = load_report_json(REPORT_JSON) if REPORT_JSON.is_file() else {}
    cfg = load_or_init_config(args.root)
    projects = discover_projects(cfg, filter_name=args.project)
    if project_names:
        wanted = {str(n).strip().lower() for n in project_names if str(n).strip()}
        projects = [p for p in projects if p.name.lower() in wanted]
    is_filtered = bool(getattr(args, "project", None) or project_names)
    installed_skills = get_installed_skill_names_fast()
    unslop_detector = find_unslop_detector()

    def _est_size(p: Path) -> int:
        sp = p / ".agent" / ".agy_sync_state.json"
        if sp.is_file():
            try:
                return int(json.loads(sp.read_text(encoding="utf-8")).get("code_file_count", 0))
            except Exception:
                return 0
        return 0

    projects.sort(key=_est_size, reverse=True)

    do_check_updates = not args.no_updates
    do_auto_update = (
        False
        if (args.no_auto_update or args.no_updates)
        else (args.auto_update or bool(cfg.get("auto_update_in_background", True)))
    )
    do_auto_install = (
        False
        if (args.no_auto_install or args.no_updates)
        else bool(cfg.get("auto_install_missing_tools", True))
    )

    workers = max(2, min(int(cfg.get("max_workers", 8)), (len(projects) or 1) + 1))
    total_projs = len(projects)
    try:
        show_progress = bool(sys.stdout.isatty() and not getattr(args, "json", False))
    except Exception:
        show_progress = False

    def _progress_w() -> int:
        return max(58, min(_term_width() - 1, 118))

    def _render_progress(done_n: int, label: str) -> None:
        if progress_cb is not None:
            try:
                progress_cb(done_n, total_projs, label)
            except Exception:
                pass
        if not show_progress:
            return
        bar_w = 12
        filled = min(bar_w, int(round((done_n / total_projs) * bar_w))) if total_projs > 0 else bar_w
        bar = f"[{c('█' * filled, '1;36')}{c('░' * (bar_w - filled), '2')}]"
        line = _fit_ansi(f"  {bar} {done_n}/{total_projs} · {label}", _progress_w())
        sys.stdout.write("\r" + line)
        sys.stdout.flush()

    def _clear_progress() -> None:
        if not show_progress:
            return
        sys.stdout.write("\r" + (" " * _progress_w()) + "\r")
        sys.stdout.flush()

    results: list[dict[str, Any]] = []
    pending_names = [p.name for p in projects]
    run_radar = bool(
        (getattr(args, "radar", False) or getattr(args, "radar_refresh", False))
        and not getattr(args, "no_updates", False)
        and not getattr(args, "no_radar", False)
    )
    repair_dry_run = bool(getattr(args, "repair_dry_run", False))
    eff_dry_run = bool(args.dry_run or repair_dry_run)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            fut_tc = pool.submit(
                check_global_toolchain,
                cfg,
                args.clean_caches,
                do_check_updates,
                args.check_updates,
                do_auto_update,
                do_auto_install,
                args.dry_run,
            )
            proj_futs = {
                pool.submit(process_project, p, cfg, args, installed_skills, unslop_detector, cancel_event): p
                for p in projects
            }
            if pending_names:
                _render_progress(0, f"Scanning {pending_names[0]}…")
            done_n = 0
            for fut in concurrent.futures.as_completed(proj_futs):
                if cancel_event is not None and cancel_event.is_set():
                    for pending_fut in proj_futs:
                        pending_fut.cancel()
                    break
                results.append(fut.result())
                done_n += 1
                p_name = proj_futs[fut].name
                if p_name in pending_names:
                    pending_names.remove(p_name)
                next_lbl = f"Scanning {pending_names[0]}…" if pending_names else "Toolchain & Rapport…"
                _render_progress(done_n, next_lbl)
            toolchain = fut_tc.result()

        results.sort(key=lambda r: r["name"].lower())
        dlp_dedup = deduplicate_workspace_dlp_findings(results)
        if dlp_dedup.get("duplicates_removed", 0) > 0:
            def _by_proj(items: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
                grouped: dict[str, list[dict[str, Any]]] = {}
                for it in items:
                    grouped.setdefault(str(it.get("project") or ""), []).append(it)
                return grouped

            gt_map = _by_proj(dlp_dedup.get("git_tracked_secrets") or [])
            hc_map = _by_proj(dlp_dedup.get("hardcoded_secrets") or [])
            wp_map = _by_proj(dlp_dedup.get("weak_permissions") or [])
            fx_map = _by_proj(dlp_dedup.get("test_fixture_findings") or [])
            for r in results:
                sec = r.get("security")
                if not isinstance(sec, dict) or not sec.get("scanned"):
                    continue
                pname = str(r.get("name") or "")
                gt_p, hc_p, wp_p, fx_p = gt_map.get(pname, []), hc_map.get(pname, []), wp_map.get(pname, []), fx_map.get(pname, [])
                actionable_p = [*gt_p, *hc_p, *wp_p]
                sec["git_tracked_secrets"] = gt_p
                sec["hardcoded_secrets"] = hc_p
                sec["weak_permissions"] = wp_p
                sec["test_fixture_findings"] = fx_p
                sec["findings"] = [*actionable_p, *fx_p]
                sec["findings_count"] = len(actionable_p)
                sec["critical_count"] = sum(1 for f in actionable_p if f.get("severity") == "critical")
                sec["high_count"] = sum(1 for f in actionable_p if f.get("severity") == "high")
                sec["test_fixture_count"] = len(fx_p)
        dlp_total = int(dlp_dedup.get("dlp_findings_total", 0))
        dlp_critical = int(dlp_dedup.get("dlp_critical_total", 0))
        dlp_high = int(dlp_dedup.get("dlp_high_total", 0))
        for r in results:
            sec = r.get("security")
            if isinstance(sec, dict) and sec.get("scanned") and sec.get("findings_count", 0) > 0:
                r["warnings"].append(
                    f"DLP: {sec['findings_count']} finding(s) ({sec['critical_count']} critical)"
                )
            for w in r.get("warnings") or []:
                try:
                    record_audit_event("WARN", "scanner", str(w), project=str(r["name"]), code="PROJECT_WARN")
                except Exception:
                    pass
        storage = toolchain.get("storage_breakdown") or {}
        cleanable_mb = round(
            sum(float((v or {}).get("cleanable_total_mb", 0.0)) for v in storage.values() if isinstance(v, dict)),
            1,
        )
        toolchain["security_summary"] = {
            "dlp_findings_total": dlp_total,
            "dlp_critical_total": dlp_critical,
            "dlp_high_total": dlp_high,
            "mcp_status": (toolchain.get("mcp_audit") or {}).get("status", "UNKNOWN"),
            "cleanable_cache_mb": cleanable_mb,
        }
        mcp_audit = toolchain.get("mcp_audit") or {}
        for mw in mcp_audit.get("warnings") or []:
            try:
                record_audit_event("WARN", "toolchain", str(mw), code="MCP_WARN")
            except Exception:
                pass
        if repair_dry_run:
            toolchain["repair_plan"] = build_repair_plan(results, toolchain)

        if run_radar and not (cancel_event is not None and cancel_event.is_set()):
            _render_progress(total_projs, "Radar GitHub…")
            radar_profile = extract_workspace_profile(results, toolchain, cfg=cfg)
            toolchain["radar"] = discover_github_recommendations(
                radar_profile,
                cfg,
                force_refresh=bool(getattr(args, "radar_refresh", False)),
                dry_run=eff_dry_run,
            )
    except Exception as exc:
        try:
            record_audit_event("ERROR", "menu", "execute_sync_run failed", code="SYNC_EXCEPTION", exc=exc)
        except Exception:
            pass
        raise
    finally:
        _clear_progress()

    toolchain.setdefault("agents_discovery", {})
    toolchain.setdefault("install_parity", {})
    report_projects = _merge_filtered_projects(prev_report_snap.get("projects"), results) if is_filtered else results
    try:
        ag_telemetry = collect_antigravity_telemetry(
            report_projects,
            toolchain.get("agents_discovery"),
            toolchain.get("mcp_audit"),
            cfg,
        )
    except Exception:
        ag_telemetry = {"enabled": False, "anomalies": [], "context_mode": {"available": False, "saved_tokens": 0}}
    toolchain["antigravity_telemetry"] = ag_telemetry
    toolchain["telemetry_summary"] = build_telemetry_summary(toolchain, cfg, telemetry=ag_telemetry)
    health_score = compute_workspace_health_score(report_projects, toolchain)
    total_s = time.monotonic() - t_start
    finished_at_iso = datetime.now(timezone.utc).isoformat()
    synthesis = _build_last_run_synthesis(
        args, report_projects, toolchain, prev_report_snap, health_score, started_at_iso, finished_at_iso, total_s
    )
    toolchain["last_run_synthesis"] = synthesis
    write_global_report(report_projects, toolchain, health_score, dry_run=eff_dry_run)
    if not eff_dry_run and REPORT_JSON.is_file():
        try:
            rep = json.loads(REPORT_JSON.read_text(encoding="utf-8"))
            if isinstance(rep, dict):
                rep["last_run_synthesis"] = synthesis
                rep["antigravity_telemetry"] = ag_telemetry
                atomic_write(REPORT_JSON, json.dumps(rep, indent=2, ensure_ascii=False) + "\n", dry_run=False, private=True)
        except Exception:
            pass

    export_html = getattr(args, "export_html", None)
    if export_html:
        out_path = write_html_dashboard(
            report_projects,
            toolchain,
            health_score,
            out_path=Path(str(export_html)).expanduser(),
            dry_run=eff_dry_run,
        )
        toolchain["html_report_path"] = str(out_path)

    return results, toolchain, health_score, total_s


def execute_toolchain_only_run(
    cfg: dict[str, Any],
    *,
    check_updates: bool = True,
    force_update_refresh: bool = True,
    auto_update: bool = True,
    auto_install_missing: bool = True,
    clean_caches: bool = False,
    dry_run: bool = False,
) -> tuple[dict[str, Any], float]:
    """Run toolchain/update check only without touching project maps or last_report.*."""
    t_start = time.monotonic()
    toolchain = check_global_toolchain(
        cfg,
        clean_caches=clean_caches,
        check_updates=check_updates,
        force_update_refresh=force_update_refresh,
        auto_update=auto_update,
        auto_install_missing=auto_install_missing,
        dry_run=dry_run,
    )
    return toolchain, time.monotonic() - t_start


def _clear_screen() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[J", end="", flush=True)


def _wait_enter() -> None:
    try:
        if not _is_interactive_tty():
            input(c("\nAppuyez sur Entree pour revenir au menu...", "36"))
            return
        while True:
            key = _read_key_instant(c("\nAppuyez sur une touche pour revenir au menu...", "36"), default="")
            if key != _RESIZE_SENTINEL:
                return
    except (EOFError, KeyboardInterrupt):
        pass


def _run_menu_sync(ns: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, Any], int, float] | None:
    with WorkspaceLock("agy-workspace-sync") as lock:
        if not lock.acquired:
            print(c("\n[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", "33"))
            return None
        return execute_sync_run(ns)


def _run_menu_toolchain_update(
    cfg: dict[str, Any],
    *,
    check_updates: bool = True,
    force_update_refresh: bool = True,
    auto_update: bool = True,
    auto_install_missing: bool = True,
    dry_run: bool = False,
) -> tuple[dict[str, Any], float] | None:
    with WorkspaceLock("agy-workspace-sync") as lock:
        if not lock.acquired:
            print(c("\n[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", "33"))
            return None
        return execute_toolchain_only_run(
            cfg,
            check_updates=check_updates,
            force_update_refresh=force_update_refresh,
            auto_update=auto_update,
            auto_install_missing=auto_install_missing,
            dry_run=dry_run,
        )


def _menu_box_metrics() -> tuple[int, int, int, str]:
    cols = _term_width()
    inner_w = max(58, min(cols - 2, 118))
    content_w = inner_w - 2
    mode = "compact" if cols < 84 else ("wide" if cols >= 116 else "standard")
    return cols, inner_w, content_w, mode


def _box_frame(inner_w: int) -> tuple[str, str, str, Callable[[str], str]]:
    content_w = inner_w - 2
    box_top = c("╔" + "═" * inner_w + "╗", "1;36")
    box_mid = c("╟" + "─" * inner_w + "╢", "36")
    box_bot = c("╚" + "═" * inner_w + "╝", "1;36")

    def _box_line(styled: str) -> str:
        return c("║", "36") + " " + _fit_ansi(styled, content_w) + " " + c("║", "36")

    return box_top, box_mid, box_bot, _box_line


def _fmt_menu_cell(
    key: str,
    key_col: str,
    label: str,
    hint: str,
    width: int,
    *,
    show_hint: bool = True,
) -> str:
    prefix = " " + c(f"[{key}]", key_col) + " "
    if not show_hint or not hint:
        return _fit_ansi(prefix + label, width)
    avail = max(0, width - 5)
    lbl_w = max(18, min(32, avail - 22))
    hint_w = max(0, avail - lbl_w - 2)
    if hint_w <= 6:
        return _fit_ansi(prefix + label, width)
    lbl = _pad_cell(_truncate_ellipsis(label, lbl_w), lbl_w)
    tail = "  " + c(_truncate_ellipsis(hint, hint_w), "37")
    return _fit_ansi(prefix + lbl + tail, width)


def _menu_more_options() -> str:
    items = [
        ("3", "1;33", "Force Graphify", "update . --force"),
        ("5", "1;36", "Audit Binaires", "~/.gemini, ~/.local/bin, MAJ"),
        ("G", "1;36", "Graphify Global", "--sync-global ou requete"),
        ("H", "1;36", "Historique/Delta", "prev vs last report"),
        ("T", "36", "Selftest", "Auto-test integrite (--selftest)"),
    ]
    while True:
        _clear_screen()
        _, inner_w, content_w, mode = _menu_box_metrics()
        box_top, box_mid, box_bot, _box_line = _box_frame(inner_w)
        show_hint = mode != "compact"
        print(box_top)
        title = f"AGY-WORKSPACE-SYNC v{VERSION} · Plus d'options (acces direct)"
        print(c("║", "1;36") + " " + c(_fit_ansi(title, content_w), "1;36") + " " + c("║", "1;36"))
        print(box_mid)
        for key, key_col, label, hint in items:
            print(_box_line(_fmt_menu_cell(key, key_col, label, hint, content_w, show_hint=show_hint)))
        print(box_mid)
        print(_box_line(_fmt_menu_cell("0", "37", "Retour", "Menu principal", content_w, show_hint=show_hint)))
        print(box_bot)
        try:
            sub = _read_key_instant(
                c("\n Options avancees [3, 5, G, H, T, 0=Retour] > ", "1;36"),
                default="0",
                esc_value="0",
            )
        except (EOFError, KeyboardInterrupt):
            return ""
        if sub == _RESIZE_SENTINEL:
            continue
        if sub in {"0", "q", "b", "back"}:
            return ""
        if sub in {"3", "5", "g", "h", "t"}:
            return sub
        print(c("Choix invalide.", "31"))
        time.sleep(0.5)


def run_interactive_menu(selftest_fn: Callable[[], int] | None = None) -> int:
    enable_console_utf8_and_vt()
    cfg = load_or_init_config([])
    use_alt_screen = _is_interactive_tty()
    if use_alt_screen:
        print("\033[?1049h\033[?25h", end="", flush=True)
    try:
        while True:
            _clear_screen()
            _, inner_w, content_w, mode = _menu_box_metrics()
            box_top, box_mid, box_bot, _box_line = _box_frame(inner_w)
            show_hint = mode != "compact"

            def _pill(state: str) -> str:
                up = state.upper()
                if up == "OK":
                    return c("OK", "1;32")
                if up == "WARN":
                    return c("WARN", "1;33")
                if up in {"ERR", "ERROR", "MISSING"}:
                    return c("ERR", "1;31")
                return c(up if up else "N/A", "36")

            def _section_hdr(title: str) -> str:
                return c(_truncate_ellipsis(title, content_w), "1;36")

            title = (
                f"AGY v{VERSION} · Centre de Controle"
                if mode == "compact"
                else f"AGY-WORKSPACE-SYNC v{VERSION} · Centre de Controle (0-Token)"
            )
            print(box_top)
            print(c("║", "1;36") + " " + c(_fit_ansi(title, content_w), "1;36") + " " + c("║", "1;36"))
            print(box_mid)

            last_tc: dict[str, Any] = {}
            last_report: dict[str, Any] = {}
            bg_pill = _pill("OK") if _is_bg_worker_active() else c("idle", "36")
            if REPORT_JSON.is_file():
                try:
                    last_report = json.loads(REPORT_JSON.read_text(encoding="utf-8"))
                    gen = str(last_report.get("generated_at", ""))[:19].replace("T", " ")
                    raw_hs = last_report.get("health_score")
                    hs_valid = isinstance(raw_hs, int) and not isinstance(raw_hs, bool)
                    hs_str = f"{raw_hs}/100" if hs_valid else "N/A"
                    hs_pill = _pill("OK" if (hs_valid and raw_hs >= 85) else ("WARN" if hs_valid else "N/A"))
                    p_list = last_report.get("projects") or []
                    last_tc = last_report.get("toolchain") or {}
                    imp_dirs = last_tc.get("important_dirs") or []
                    d_total = len(imp_dirs)
                    d_ok = sum(1 for d in imp_dirs if d.get("status") == "OK")
                    d_warns = d_total - d_ok
                    d_pill = _pill("WARN" if d_warns else ("OK" if d_total else "N/A"))
                    d_disp = f"{d_ok}/{d_total} {d_pill}" if d_total else d_pill
                    sec_sum = last_tc.get("security_summary") or {}
                    dlp_cnt = sec_sum.get("dlp_findings_total")
                    if dlp_cnt is None:
                        dlp_cnt = sum(int((r.get("security") or {}).get("findings_count", 0)) for r in p_list)
                    dlp_fix = sec_sum.get("test_fixture_total")
                    if dlp_fix is None:
                        dlp_fix = sum(int((r.get("security") or {}).get("test_fixture_count", 0)) for r in p_list)
                    dlp_pill = _pill("ERR" if dlp_cnt else "OK")
                    mcp_st = str((last_tc.get("mcp_audit") or {}).get("status") or "N/A")
                    mcp_pill = _pill(mcp_st)
                    gem_mb = ((last_tc.get("storage_breakdown") or {}).get("gemini") or {}).get("total_mb")
                    gem_str = f"{gem_mb} MiB" if gem_mb is not None else "N/A"
                    cm_info = last_tc.get("context_mode") or {}
                    cm_ver = cm_info.get("plugin_version")
                    cm_str = str(cm_ver) if cm_ver else ("OK" if cm_info.get("plugin_installed") else "N/A")
                    cm_col = "32" if cm_info.get("plugin_installed") else "33"
                    adb_info = last_tc.get("adb_info") or {}
                    adb_ok = bool(adb_info.get("installed") or adb_info.get("path") or adb_info.get("version"))
                    adb_str = str(adb_info.get("version") or "OK") if adb_ok else "N/A"
                    adb_col = "32" if adb_ok else "33"
                    if mode == "compact":
                        print(_box_line(f"Scan {c(gen[:16], '36')} · {len(p_list)} proj · Sante {hs_str} {hs_pill}"))
                        print(_box_line(f"Dossiers {d_disp} · DLP {dlp_cnt}({dlp_fix}f) {dlp_pill} · MCP {mcp_pill}"))
                        print(
                            _box_line(
                                f"ctx {c(cm_str, cm_col)} · adb {c(adb_str, adb_col)} · "
                                f".gemini {c(gem_str, '36')} · BG {bg_pill}"
                            )
                        )
                    else:
                        print(
                            _box_line(
                                f"Scan {c(gen, '36')} · Projets {len(p_list)} · "
                                f"Sante {hs_str} {hs_pill} · Dossiers {d_disp}"
                            )
                        )
                        print(
                            _box_line(
                                f"DLP {dlp_cnt}({dlp_fix}f) {dlp_pill} · MCP {mcp_pill} · "
                                f"ctx {c(cm_str, cm_col)} · adb {c(adb_str, adb_col)} · "
                                f"~/.gemini {c(gem_str, '36')} · BG {bg_pill}"
                            )
                        )
                    prev_report = load_report_json(PREV_REPORT_JSON)
                    if prev_report:
                        d_badge = format_delta_badge(compute_run_delta(prev_report, last_report))
                        if d_badge:
                            print(_box_line(f"Delta: {c(_truncate_ellipsis(d_badge, max(10, content_w - 7)), '1;36')}"))
                except Exception:
                    print(_box_line(f"BG-Worker: {bg_pill}"))
            else:
                print(_box_line(f"Aucun scan en cache · BG-Worker: {bg_pill}"))

            if UPDATER_STATUS_PATH.is_file():
                try:
                    lbu = json.loads(UPDATER_STATUS_PATH.read_text(encoding="utf-8"))
                    active_outs = _active_bg_outcomes({**last_tc, "last_bg_update": lbu})
                    if active_outs:
                        outs = ", ".join(f"{o['tool']}:{o['status']}" for o in active_outs)
                        print(_box_line(f"MAJ BG: {c(_truncate_ellipsis(outs, max(10, content_w - 8)), '36')}"))
                except Exception:
                    pass

            if mode == "wide":
                essentiel = [
                    ("1", "1;32", "Sync Rapide", "SQLite + AST (~2s)"),
                    ("2", "1;36", "Audit Forensique", "SHA-256 + Binaires"),
                    ("4", "1;35", "Cibler 1 Projet", "Drift + Cycles + UI"),
                    ("D", "1;34", "Dashboard HTML", "offline HTML5"),
                    ("W", "1;36", "App Web M3 (Live)", "127.0.0.1 + SSE"),
                ]
                maintenance = [
                    ("6", "1;32", "MAJ Outils", "BG-worker auto"),
                    ("7", "1;33", "Nettoyage PC", "Caches + WAL"),
                    ("8", "1;31", "Diagnostic", "Symlinks + MCP"),
                ]
                decouverte = [
                    ("R", "1;36", "Radar GitHub", "Auto-Install · 24h"),
                    ("9", "1;35", "Packs Skills", "36 skills + detect"),
                    ("M", "36", "Plus d'options", "3, 5, G, H, T"),
                ]
            else:
                essentiel = [
                    ("1", "1;32", "Sync Rapide (Entree)" if mode != "compact" else "Sync Rapide", "SQLite + Graphify (~2s)"),
                    ("2", "1;36", "Audit Forensique Complet" if mode != "compact" else "Audit Forensique", "SHA-256 + Dossiers + Binaires"),
                    ("4", "1;35", "Cibler 1 Projet", "Drift, Cycles, Prompt, UI/UX"),
                    ("D", "1;34", "Dashboard HTML", "offline HTML5"),
                    ("W", "1;36", "App Web M3 (Live)", "127.0.0.1 + SSE"),
                ]
                maintenance = [
                    ("6", "1;32", "MAJ Outils & Skills", "BG-worker outils + binaires"),
                    ("7", "1;33", "Nettoyage PC/Dev", "Caches dev, SQLite WAL"),
                    ("8", "1;31", "Diagnostic & Reparation", "Symlinks, JSON/MCP .bak"),
                ]
                decouverte = [
                    ("R", "1;36", "Radar GitHub (+ Auto-Install)" if mode != "compact" else "Radar GitHub", "0-token, cache 24h"),
                    ("9", "1;35", "Packs Skills", "Skills, MAJ, detect.js"),
                    ("M", "36", "Plus d'options", "3, 5, G, H, T (acces direct)"),
                ]

            if mode == "wide":
                col_w = (content_w - 3) // 2
                sep_c = c(" │ ", "36")
                print(box_mid)
                print(_box_line(_fit_ansi(c("ESSENTIEL", "1;36"), col_w) + sep_c + _fit_ansi(c("MAINTENANCE", "1;36"), col_w)))
                for i in range(len(essentiel)):
                    ek, ec, el, eh = essentiel[i]
                    left = _fmt_menu_cell(ek, ec, el, eh, col_w, show_hint=True)
                    if i < len(maintenance):
                        mk, mc, ml, mh = maintenance[i]
                        right = _fmt_menu_cell(mk, mc, ml, mh, col_w, show_hint=True)
                    elif i == len(maintenance):
                        right = _fit_ansi(c("  Directs : 3, 5, G, H, T", "37"), col_w)
                    else:
                        right = _fit_ansi("", col_w)
                    print(_box_line(left + sep_c + right))
                print(box_mid)
                print(_box_line(_section_hdr("DECOUVERTE & AVANCE")))
                rk, rc_, rl, rh = decouverte[0]
                sk, sc_, sl, sh = decouverte[1]
                pk, pc_, pl, ph = decouverte[2]
                print(
                    _box_line(
                        _fmt_menu_cell(rk, rc_, rl, rh, col_w, show_hint=True)
                        + sep_c
                        + _fmt_menu_cell(sk, sc_, sl, sh, col_w, show_hint=True)
                    )
                )
                print(
                    _box_line(
                        _fmt_menu_cell(pk, pc_, pl, ph, col_w, show_hint=True)
                        + sep_c
                        + _fmt_menu_cell("0", "37", "Quitter", "Entree = [1]", col_w, show_hint=True)
                    )
                )
                print(box_bot)
            else:
                print(box_mid)
                print(_box_line(_section_hdr("ESSENTIEL")))
                for k, kc, lbl, hnt in essentiel:
                    print(_box_line(_fmt_menu_cell(k, kc, lbl, hnt, content_w, show_hint=show_hint)))

                print(box_mid)
                print(_box_line(_section_hdr("MAINTENANCE")))
                for k, kc, lbl, hnt in maintenance:
                    print(_box_line(_fmt_menu_cell(k, kc, lbl, hnt, content_w, show_hint=show_hint)))

                print(box_mid)
                print(_box_line(_section_hdr("DECOUVERTE & AVANCE")))
                for k, kc, lbl, hnt in decouverte:
                    print(_box_line(_fmt_menu_cell(k, kc, lbl, hnt, content_w, show_hint=show_hint)))

                print(box_mid)
                print(_box_line(_fmt_menu_cell("0", "37", "Quitter", "Entree = [1] Sync Rapide", content_w, show_hint=show_hint)))
                print(box_bot)

            try:
                choice = _read_key_instant(
                    c("\n Choix [Entree=1 · 1,2,4,D,W · 6-8 · R,9,M · 0] > ", "1;36"),
                    default="1",
                )
            except (EOFError, KeyboardInterrupt):
                print()
                return 0

            if choice == _RESIZE_SENTINEL:
                continue
            if choice == "m":
                sub = _menu_more_options()
                if not sub:
                    continue
                choice = sub

            if choice in {"0", "q", "quit", "exit"}:
                return 0
            if choice == "1":
                out = _run_menu_sync(_make_base_ns(sync_workflows=True, sqlite_maintain=True))
                if out is not None:
                    print_summary(*out, False, True, False, False)
                _wait_enter()
            elif choice == "2":
                out = _run_menu_sync(
                    _make_base_ns(
                        forensic=True,
                        unslop=True,
                        audit_tools=True,
                        check_updates=True,
                        sync_workflows=True,
                        sqlite_maintain=True,
                    )
                )
                if out is not None:
                    print_summary(*out, False, True, True, True)
                _wait_enter()
            elif choice == "3":
                out = _run_menu_sync(_make_base_ns(force=True, sync_workflows=True, no_updates=True))
                if out is not None:
                    print_summary(*out, False, True, False, False)
                _wait_enter()
            elif choice == "4":
                _menu_single_project(cfg)
                _wait_enter()
            elif choice == "5":
                out = _run_menu_sync(_make_base_ns(audit_tools=True, check_updates=True, no_auto_update=True, no_auto_install=True))
                if out is not None:
                    print_summary(*out, False, True, False, True)
                _wait_enter()
            elif choice == "6":
                out = _run_menu_toolchain_update(
                    cfg,
                    check_updates=True,
                    force_update_refresh=True,
                    auto_update=True,
                    auto_install_missing=True,
                )
                if out is not None:
                    tc, ts = out
                    print_summary([], tc, None, ts, False, False, False, True, toolchain_only=True)
                _wait_enter()
            elif choice == "7":
                _menu_deep_cleaner(cfg)
                _wait_enter()
            elif choice == "8":
                _menu_diagnostic_and_repair(cfg)
                _wait_enter()
            elif choice in {"9", "s"}:
                _menu_skills_manager(cfg)
                _wait_enter()
            elif choice == "d":
                if not last_report:
                    print(c("\n[INFO] Aucun rapport en cache — lancez [1] d'abord.", "33"))
                else:
                    with WorkspaceLock("agy-workspace-sync") as lock:
                        if not lock.acquired:
                            print(c("\n[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", "33"))
                        else:
                            raw_d_hs = last_report.get("health_score")
                            safe_d_hs = raw_d_hs if (isinstance(raw_d_hs, int) and not isinstance(raw_d_hs, bool)) else None
                            out_p = write_html_dashboard(
                                list(last_report.get("projects") or []),
                                dict(last_report.get("toolchain") or {}),
                                safe_d_hs,
                                out_path=DASHBOARD_HTML,
                                dry_run=False,
                            )
                            print(c(f"\n[DASHBOARD] Exporte : {out_p}", "1;32"))
                            try:
                                if webbrowser.open(out_p.as_uri()):
                                    print(c("  -> Ouvert dans le navigateur par defaut.", "36"))
                            except Exception:
                                pass
                _wait_enter()
            elif choice == "w":
                if use_alt_screen:
                    print("\033[?1049l\033[?25h", end="", flush=True)
                try:
                    import importlib

                    web_mod = importlib.import_module("agy_sync.web_app")
                    web_mod.run_web_app(open_browser=True)
                finally:
                    if use_alt_screen:
                        print("\033[?1049h\033[?25h", end="", flush=True)
            elif choice == "r":
                _menu_github_radar(cfg, last_report)
            elif choice == "g":
                _menu_graphify_global_hub(cfg)
                _wait_enter()
            elif choice == "h":
                _menu_history_delta()
                _wait_enter()
            elif choice == "t":
                print()
                if selftest_fn is not None:
                    selftest_fn()
                else:
                    print(c("[WARN] selftest indisponible.", "33"))
                _wait_enter()
            else:
                print(c("Choix invalide.", "31"))
                time.sleep(0.8)
    finally:
        if use_alt_screen:
            print("\033[?1049l\033[?25h", end="", flush=True)


__all__ = [
    "_clear_screen",
    "_fit_ansi",
    "_make_base_ns",
    "_menu_deep_cleaner",
    "_menu_diagnostic_and_repair",
    "_menu_github_radar",
    "_menu_graphify_global",
    "_menu_graphify_global_hub",
    "_menu_history_delta",
    "_menu_more_options",
    "_menu_single_project",
    "_menu_skills_manager",
    "_print_cleaner_table",
    "_read_key_instant",
    "_run_menu_sync",
    "_run_menu_toolchain_update",
    "_term_width",
    "_wait_enter",
    "execute_sync_run",
    "execute_toolchain_only_run",
    "process_project",
    "run_interactive_menu",
]
