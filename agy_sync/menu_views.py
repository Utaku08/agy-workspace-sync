"""agy_sync.menu_views — Secondary interactive sub-views for agy_sync.menu."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import textwrap
from pathlib import Path
from typing import Any

from .cleaner import (
    TIER_REVIEW,
    TIER_SAFE,
    TIER_SYSTEM_RO,
    CleanupItem,
    _format_bytes,
    build_system_ro_command,
    execute_cleanup,
    is_sanctuary_path,
    scan_cleanup_targets,
)
from .config import (
    CONFIG_PATH,
    DEFAULT_SKILL_PACKS,
    GITHUB_CACHE_PATH,
    HOME,
    REPORT_JSON,
    UPDATER_LOG_PATH,
    WorkspaceLock,
    atomic_write,
    c,
    run_cmd,
)
from .forensics import (
    advise_project_optimization,
    run_project_security_audit,
    run_unslop_detector,
)
from .platform_compat import open_external_target
from .radar import discover_github_recommendations, extract_workspace_profile
from .radar_installer import inspect_radar_install_plan, install_radar_tool
from .reports import (
    PREV_REPORT_JSON,
    _pad_cell,
    _truncate_ellipsis,
    build_antigravity_prompt,
    compute_run_delta,
    format_delta_badge,
    load_report_json,
    print_summary,
)
from .scanner import audit_agent_docs_and_hygiene, discover_projects
from .security import (
    atomic_backup_file,
    audit_mcp_configs,
    audit_storage_breakdown,
    redact_secrets,
)
from .toolchain import audit_important_directories, check_global_toolchain
from .updater import _sync_skill_pack_from_github

_PATCHABLE_NAMES = (
    "HOME",
    "CONFIG_PATH",
    "GITHUB_CACHE_PATH",
    "PREV_REPORT_JSON",
    "REPORT_JSON",
    "UPDATER_LOG_PATH",
    "WorkspaceLock",
    "audit_important_directories",
    "audit_mcp_configs",
    "audit_storage_breakdown",
)
_ORIG_BINDINGS: dict[str, Any] = {}


def _rt(name: str) -> Any:
    """Resolve runtime binding, honoring monkeypatches/conftest overrides on agy_sync.menu."""
    val = globals()[name]
    mod = sys.modules.get("agy_sync.menu")
    if mod is not None:
        mod_val = getattr(mod, name, val)
        if mod_val is not _ORIG_BINDINGS.get(name):
            return mod_val
    return val


def _local_term_width() -> int:
    return max(60, min(shutil.get_terminal_size((108, 30)).columns, 240))


def _local_clear_screen() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[J", end="", flush=True)


def _local_wait_enter() -> None:
    try:
        input(c("\nAppuyez sur Entree pour revenir au menu...", "36"))
    except (EOFError, KeyboardInterrupt):
        pass


def _menu_fn(name: str, fallback: Any = None) -> Any:
    mod = sys.modules.get("agy_sync.menu")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    if fallback is not None:
        return fallback
    raise RuntimeError(f"agy_sync.menu.{name} unavailable")


def _make_base_ns(**overrides: Any) -> argparse.Namespace:
    base = {
        "root": [],
        "project": None,
        "force": False,
        "forensic": False,
        "deep_hash": False,
        "fast": False,
        "sqlite_maintain": True,
        "sync_workflows": True,
        "sync_global": False,
        "clean_caches": False,
        "check_updates": False,
        "no_updates": False,
        "auto_update": False,
        "no_auto_update": False,
        "no_auto_install": False,
        "audit_tools": False,
        "dry_run": False,
        "json": False,
        "pause": False,
        "unslop": False,
        "sync_skills": False,
        "radar": False,
        "radar_refresh": False,
        "no_radar": False,
        "menu": False,
        "selftest": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _menu_diagnostic_and_repair(cfg: dict[str, Any]) -> None:
    print(c("\n=== DIAGNOSTIC DOSSIERS CRITIQUES, SYMLINKS, JSON, MCP & STOCKAGE ===", "1;36"))
    home = _rt("HOME")
    lock_cls = _rt("WorkspaceLock")
    updater_log_path = _rt("UPDATER_LOG_PATH")
    dirs = _rt("audit_important_directories")(cfg)
    mcp_res = _rt("audit_mcp_configs")()
    storage = _rt("audit_storage_breakdown")([("gemini", home / ".gemini"), ("cargo", home / ".cargo")], top_n=5)
    broken_all: list[dict[str, str]] = []
    invalid_map: dict[str, str] = {}
    jsonc_all: list[str] = []

    for d in dirs:
        broken_all.extend(d.get("broken_links") or [])
        for ij in d.get("invalid_json") or []:
            invalid_map[str(ij["path"])] = str(ij.get("error", "invalid JSON"))
        jsonc_all.extend(d.get("jsonc_files") or [])

    for cfg_item in mcp_res.get("configs") or []:
        if cfg_item.get("status") in {"empty_0byte", "invalid_json"}:
            invalid_map[str(cfg_item["path"])] = str(cfg_item.get("error") or cfg_item["status"])
    for ec in mcp_res.get("empty_configs") or []:
        invalid_map.setdefault(str(ec), "empty_0byte")

    print(c("\n1. Symlinks casses :", "1;33"))
    if not broken_all:
        print(c("   Aucun symlink casse detecte.", "32"))
    else:
        for idx, bl in enumerate(broken_all, 1):
            print(f"   [{idx}] {c(bl['path'], '31')} -> cible morte : {bl['target']}")
        try:
            rep = input(c("\n   Supprimer ces symlinks casses maintenant ? [o/N] : ", "33")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            rep = "n"
        if rep in {"o", "oui", "y", "yes"}:
            with lock_cls("agy-workspace-sync") as lock:
                if not lock.acquired:
                    print(c("   [WARN] Verrou actif — suppression annulee.", "33"))
                else:
                    removed = 0
                    for bl in broken_all:
                        p = Path(bl["path"])
                        if is_sanctuary_path(p):
                            print(c(f"   [SANCTUARY REFUSE] {p}", "33"))
                            continue
                        try:
                            if p.is_symlink() and not p.exists():
                                p.unlink()
                                removed += 1
                                print(c(f"   [SUPPRIME] {p}", "32"))
                        except OSError as exc:
                            print(c(f"   [ERREUR] {p}: {exc}", "31"))
                    print(c(f"   -> {removed} symlink(s) casse(s) nettoye(s).", "32"))

    print(c("\n2. Fichiers JSON vides / corrompus (incl. mcp_config.json) :", "1;33"))
    if not invalid_map:
        print(c("   Aucun JSON vide ou corrompu detecte.", "32"))
    else:
        for fpath_str, err_msg in sorted(invalid_map.items()):
            fp = Path(fpath_str)
            try:
                sz = fp.stat().st_size if fp.is_file() else 0
                raw_preview = fp.read_text(encoding="utf-8", errors="replace")[:160] if (fp.is_file() and sz > 0) else ""
                preview = redact_secrets(raw_preview).replace("\n", " ").strip()
            except OSError:
                sz, preview = -1, "(illisible)"
            print(f"   - {c(fpath_str, '31')} [{sz} octets] ({err_msg})")
            if preview:
                print(c(f"     apercu : {preview}", "36"))
            else:
                print(c("     apercu : (fichier vide — 0 octet)", "36"))
            init_payload = '{\n  "mcpServers": {}\n}\n' if fp.name.lower().startswith("mcp") else "{}\n"
            try:
                fix = input(
                    c(f"     Sauvegarder (.bak.<ts>) et reinitialiser {fp.name} avec JSON valide ? [o/N] : ", "33")
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                fix = "n"
            if fix in {"o", "oui", "y", "yes"}:
                with lock_cls("agy-workspace-sync") as lock:
                    if not lock.acquired:
                        print(c("     [WARN] Verrou actif — reparation annulee.", "33"))
                    else:
                        try:
                            bak = atomic_backup_file(fp, dry_run=False)
                            atomic_write(fp, init_payload, dry_run=False, private=True)
                            print(c(f"     [REPARE] backup={bak} -> {fp} initialise.", "32"))
                        except OSError as exc:
                            print(c(f"     [ERREUR] {fp}: {exc}", "31"))
    if jsonc_all:
        print(c(f"   i {len(jsonc_all)} fichier(s) JSONC avec commentaires ignores (normal pour IDE).", "36"))

    gem = storage.get("gemini") or {}
    print(c(f"\n3. Stockage ~/.gemini ({gem.get('total_mb', 0.0)} MiB · cleanable {gem.get('cleanable_total_mb', 0.0)} MiB) — Top 5 :", "1;33"))
    for idx, sub in enumerate((gem.get("top_subdirs") or [])[:5], 1):
        print(f"   [{idx}] {_pad_cell(sub['name'] + '/', 28)} {sub['size_mb']} MiB")
    ag_l2 = gem.get("antigravity_l2")
    if isinstance(ag_l2, dict) and ag_l2.get("top_subdirs"):
        print(c(f"\n   L2 ~/.gemini/antigravity/ ({ag_l2.get('total_mb', 0.0)} MiB) :", "1;36"))
        for sub in (ag_l2.get("top_subdirs") or [])[:8]:
            tag = sub.get("tag", "protected")
            tag_c = c(f"[{tag}]", "32" if tag == "safe" else "36")
            print(f"     - {_pad_cell(sub['name'] + '/', 26)} {_pad_cell(str(sub['size_mb']) + ' MiB', 11)} {tag_c}")

    offload_root = Path("/data/antigravity-data")
    offloaded_links = [
        k for k in ("gemini", "cargo") if str((storage.get(k) or {}).get("resolved") or "").startswith(str(offload_root))
    ]
    if offloaded_links or offload_root.exists():
        print(c("\n   Offload /data/antigravity-data :", "1;36"))
        if not offload_root.exists():
            print(c(f"     [ERREUR] Point de montage absent ({offload_root}) pour {', '.join(offloaded_links) or 'offload'}", "31"))
        else:
            mounted = os.path.ismount(offload_root) or os.path.ismount(offload_root.parent)
            du = shutil.disk_usage(offload_root)
            free_gb = du.free / (1024**3)
            tot_gb = du.total / (1024**3)
            m_lbl = c("MOUNT OK", "32") if mounted else c("NON MONTE (disque local)", "33")
            f_col = "32" if free_gb >= 10 else ("33" if free_gb >= 3 else "31")
            linked_s = ", ".join(f"~/.{k}" for k in offloaded_links) if offloaded_links else "aucun symlink actif"
            print(f"     Statut : {m_lbl} · Libre : {c(f'{free_gb:.1f} / {tot_gb:.1f} GiB', f_col)} · Liens : {linked_s}")

    mcp_servers = mcp_res.get("servers") or []
    print(c(f"\n4. Serveurs MCP ({len(mcp_servers)} entree(s), statut={mcp_res.get('status', 'N/A')}) :", "1;33"))
    if not mcp_servers:
        print(c("   Aucun serveur MCP declare.", "36"))
    else:
        n_stdio = sum(1 for s in mcp_servers if s.get("transport") == "stdio")
        n_url = sum(1 for s in mcp_servers if s.get("transport") in {"http", "sse"})
        n_dis = sum(1 for s in mcp_servers if s.get("disabled"))
        print(f"   Resume : stdio={n_stdio} · url={n_url} · disabled={n_dis}")
        for srv in mcp_servers:
            st = str(srv.get("status") or ("DISABLED" if srv.get("disabled") else "OK"))
            st_c = c(st, "32" if st == "OK" else ("33" if st == "WARN" else ("36" if st == "DISABLED" else "31")))
            tr = str(srv.get("transport") or "stdio")
            tgt = str(srv.get("url") or srv.get("command") or "-")
            print(
                f"   - {_pad_cell(_truncate_ellipsis(str(srv.get('name', '?')), 24), 25)}"
                + _pad_cell(tr, 7)
                + _pad_cell(st_c, 10)
                + _truncate_ellipsis(tgt, 48)
            )

    print(c("\n5. Dernieres mises a jour (updates.log) :", "1;33"))
    if updater_log_path.is_file():
        tail = [redact_secrets(ln) for ln in updater_log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-15:]]
        for line in tail:
            col = "32" if "[OK]" in line else ("31" if ("[FAILED]" in line or "[SECURITY_HOLD]" in line) else "36")
            print("   " + c(line, col))
        holds = [ln for ln in tail if "security check failed" in ln.lower() or "security_hold" in ln.lower()]
        if holds:
            print(c(f"\n   [NOTE SECURITE] {len(holds)} entree(s) security_hold active(s) :", "1;33"))
            for hline in holds[-3:]:
                print(f"     - {_truncate_ellipsis(hline, 100)}")
            print("   Verifiez la release amont avant toute reinstallation manuelle.")
    else:
        print("   Aucun log de mise a jour pour l'instant.")


def _load_project_graph_snapshot(proj: Path) -> tuple[int, int, list[Any], list[list[Any]]]:
    """Read cached graph metrics from .agy_sync_state.json or graph.json (zero rebuild)."""
    state_p = proj / ".agent" / ".agy_sync_state.json"
    if state_p.is_file():
        try:
            st = json.loads(state_p.read_text(encoding="utf-8"))
            mc = st.get("graph_metrics_cache")
            if isinstance(mc, dict):
                return (
                    int(mc.get("nodes", 0)),
                    int(mc.get("edges", 0)),
                    list(mc.get("cycles") or []),
                    list(mc.get("god_nodes") or []),
                )
        except Exception:
            pass
    gp = proj / "graphify-out" / "graph.json"
    if gp.is_file():
        try:
            gd = json.loads(gp.read_text(encoding="utf-8"))
            nodes = gd.get("nodes") or []
            edges = gd.get("links") or gd.get("edges") or []
            return len(nodes), len(edges), [], []
        except Exception:
            pass
    return 0, 0, [], []


def _build_antigravity_prompt(proj: Path) -> str:
    """Build a ready-to-paste GRAPHIFY-FIRST + agy-fast prompt via shared reports helper."""
    audit = audit_agent_docs_and_hygiene(proj, sync_workflows=False, dry_run=True)
    sec = run_project_security_audit(proj)
    nodes, edges, cycles, god_nodes = _load_project_graph_snapshot(proj)
    code_files = 0
    st_p = proj / ".agent" / ".agy_sync_state.json"
    if st_p.is_file():
        try:
            code_files = int(json.loads(st_p.read_text(encoding="utf-8")).get("code_file_count", 0))
        except Exception:
            pass
    adv = advise_project_optimization(
        proj.name,
        {"code_files": code_files, "warnings": audit.get("warnings") or []},
        graph={"nodes": nodes, "edges": edges, "cycles": cycles},
        agent_audit=audit,
        security_res=sec,
        handoff_lines=audit.get("handoff_lines"),
    )
    return build_antigravity_prompt(
        proj.name,
        str(proj),
        code_files=code_files,
        nodes=nodes,
        edges=edges,
        cycles_cnt=len(cycles),
        drift_cnt=len(audit["doc_drift_missing"]),
        warnings_cnt=len(audit.get("warnings") or []),
        dlp_cnt=int(sec.get("findings_count", 0)),
        routing=str(adv.get("model_routing") or "-"),
        routing_reason=str(adv.get("routing_reason") or ""),
        god_nodes=list(god_nodes),
        priority_actions=list(adv.get("priority_actions") or []),
    )


def _menu_history_delta() -> None:
    """Display run-to-run delta comparing prev_report.json and last_report.json."""
    print(c("\n=== HISTORIQUE & DELTA VS DERNIER SCAN ===", "1;36"))
    prev_r = load_report_json(_rt("PREV_REPORT_JSON"))
    cur_r = load_report_json(_rt("REPORT_JSON"))
    if not cur_r:
        print(c("  [INFO] Aucun rapport courant (last_report.json). Lancez [1] d'abord.", "33"))
        return
    if not prev_r:
        print(c("  [INFO] Aucun snapshot precedent (prev_report.json). Relancez un scan pour activer le diff.", "33"))
        return
    d = compute_run_delta(prev_r, cur_r)
    print(f"  Precedent : {c(str(d.get('prev_generated_at') or '?')[:19].replace('T', ' '), '36')}")
    print(f"  Courant   : {c(str(d.get('cur_generated_at') or '?')[:19].replace('T', ' '), '36')}")
    print(f"  Resume    : {format_delta_badge(d) or 'aucun changement'}")
    print(
        f"  Graphify  : Nodes {d['nodes_prev']} -> {d['nodes_cur']} ({d['nodes_delta']:+d}) · "
        f"Edges {d['edges_prev']} -> {d['edges_cur']} ({d['edges_delta']:+d})"
    )
    if d.get("gemini_mb_delta") is not None:
        print(f"  ~/.gemini : {d['gemini_mb_prev']} -> {d['gemini_mb_cur']} MiB ({d['gemini_mb_delta']:+.1f})")
    if d.get("cargo_mb_delta") is not None:
        print(f"  ~/.cargo  : {d['cargo_mb_prev']} -> {d['cargo_mb_cur']} MiB ({d['cargo_mb_delta']:+.1f})")
    if d["projects_added"] or d["projects_removed"]:
        print(f"  Projets   : +{len(d['projects_added'])} {d['projects_added']} · -{len(d['projects_removed'])} {d['projects_removed']}")
    if d["warnings_new"]:
        print(c(f"  Nouveaux warnings ({len(d['warnings_new'])}) :", "33"))
        for w in d["warnings_new"][:8]:
            print(f"    + {w}")
    if d["warnings_resolved"]:
        print(c(f"  Warnings resolus ({len(d['warnings_resolved'])}) :", "32"))
        for w in d["warnings_resolved"][:8]:
            print(f"    - {w}")
    if d["drift_new"]:
        print(c(f"  Nouveau Doc-Drift ({len(d['drift_new'])}) :", "33"))
        for m in d["drift_new"][:8]:
            print(f"    + {m}")
    if d["drift_resolved"]:
        print(c(f"  Doc-Drift resolu ({len(d['drift_resolved'])}) :", "32"))
        for m in d["drift_resolved"][:8]:
            print(f"    - {m}")


def _menu_single_project(cfg: dict[str, Any]) -> None:
    projects = discover_projects(cfg)
    if not projects:
        print(c("Aucun projet detecte.", "31"))
        return
    print(c("\n=== CIBLER UN PROJET SPECIFIQUE ===", "1;36"))
    for idx, p in enumerate(projects, 1):
        print(f"  [{idx}] {p.name}")
    print("  [0] Retour")
    try:
        raw = input("\nNumero du projet : ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not raw.isdigit() or int(raw) == 0 or int(raw) > len(projects):
        return
    proj = projects[int(raw) - 1]
    print(c(f"\nProjet selectionne : {proj.name} ({proj})", "1;32"))
    print("  [1] Analyse Ultra-Forensique (Deep SHA-256) + MAJ Cartes")
    print("  [2] Forcer Reconstruction Graphify (graphify update . --force)")
    print("  [3] Afficher .agent/FORENSIC_REPORT.md (UI/UX, Interconnexions, Risques)")
    print("  [4] Afficher .agent/REPO_MAP.md")
    print("  [5] Executer unslop-anything detect.js (Audit UI/UX 0-LLM en direct)")
    print("  [6] Inspecter Doc-Drift exact (references cassees)")
    print("  [7] Inspecter Cycles d'Import & God Nodes (cache/graph.json)")
    print("  [8] Afficher Prompt Antigravity pre-calibre (GRAPHIFY-FIRST + agy-fast)")
    print("  [0] Retour")
    try:
        sub = input("\nAction : ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if sub == "1":
        out = _menu_fn("_run_menu_sync")(_make_base_ns(project=proj.name, forensic=True, no_updates=True))
        if out is not None:
            print_summary(*out, False, True, True, False)
    elif sub == "2":
        out = _menu_fn("_run_menu_sync")(_make_base_ns(project=proj.name, force=True, no_updates=True))
        if out is not None:
            print_summary(*out, False, True, False, False)
    elif sub == "3":
        fp = proj / ".agent" / "FORENSIC_REPORT.md"
        print("\n" + (fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else "FORENSIC_REPORT.md absent (lancez [1] d'abord)."))
    elif sub == "4":
        rp = proj / ".agent" / "REPO_MAP.md"
        print("\n" + (rp.read_text(encoding="utf-8", errors="replace") if rp.is_file() else "REPO_MAP.md absent."))
    elif sub == "5":
        ures = run_unslop_detector(proj, timeout_s=20.0)
        if not ures["available"]:
            print(c("\n[WARN] unslop-anything/scripts/detect.js ou node introuvable.", "33"))
        elif ures["error"]:
            print(c(f"\n[ERREUR] {ures['error']}", "31"))
        else:
            print(c(f"\n=== unslop-anything detect.js ({proj.name}) : {ures['findings_count']} finding(s) ===", "1;36"))
            for ln in ures["sample"]:
                print(f"  - {ln}")
            if not ures["sample"]:
                print(c("  Aucun signal AI-slop detecte !", "32"))
    elif sub == "6":
        audit = audit_agent_docs_and_hygiene(proj, sync_workflows=False, dry_run=True)
        missing = audit.get("doc_drift_missing") or []
        print(c(f"\n=== DOC-DRIFT EXACT ({proj.name}) : {len(missing)} reference(s) cassee(s) ===", "1;36"))
        if not missing:
            print(c("  Aucune reference doc-drift cassee !", "32"))
        else:
            for idx, ref in enumerate(missing, 1):
                print(f"  [{idx}] {c(ref, '33')}")
    elif sub == "7":
        nodes, edges, cycles, god_nodes = _load_project_graph_snapshot(proj)
        print(c(f"\n=== CYCLES & GOD NODES ({proj.name}) : {nodes} noeuds / {edges} aretes ===", "1;36"))
        if not cycles:
            print(c("  Cycles d'import : 0 (propre)", "32"))
        else:
            print(c(f"  Cycles d'import ({len(cycles)}) :", "33"))
            for cy in cycles[:10]:
                print(f"    - {cy}")
        if god_nodes:
            print(c("\n  Top God Nodes :", "1"))
            for gn in god_nodes[:10]:
                if isinstance(gn, (list, tuple)) and len(gn) >= 2:
                    print(f"    - {gn[0]} ({gn[1]} connexions)")
        elif nodes == 0:
            print(c("  Aucun graph.json trouve (lancez [2] pour initialiser).", "33"))
    elif sub == "8":
        print(c("\n=== PROMPT ANTIGRAVITY PRE-CALIBRE (COPIER-COLLER) ===\n", "1;36"))
        print(_build_antigravity_prompt(proj))


def _menu_skills_manager(cfg: dict[str, Any]) -> None:
    print(c("\n=== GESTIONNAIRE DES SKILLS & PACKS ANTIGRAVITY (OFFICIELS GITHUB) ===", "1;36"))
    tc = check_global_toolchain(
        cfg,
        clean_caches=False,
        check_updates=True,
        force_update_refresh=True,
        auto_update=False,
        auto_install_missing=False,
        dry_run=True,
    )
    sp_map = tc.get("skill_packs") or {}
    sa = tc.get("skills_audit") or {}
    print(f"Skills detectees : {c(str(tc['skills_count']), '1;32')} | unslop detect.js : {c('OK', '32') if tc.get('unslop_detector_ok') else c('ABSENT', '33')}")
    hr = "-" * min(_menu_fn("_term_width", _local_term_width)(), 120)
    print(hr)
    print(
        _pad_cell("PACK", 18)
        + _pad_cell("DEPOT OFFICIEL GITHUB", 32)
        + _pad_cell("SKILLS", 9)
        + _pad_cell("LOCAL -> GITHUB", 24)
        + "STATUT"
    )
    print(hr)
    for pname, pinfo in sp_map.items():
        sk_c = f"{pinfo['installed_count']}/{pinfo['expected_count']}"
        vg = f"{pinfo.get('local_version') or '?'} -> {pinfo.get('remote_version') or '?'}"
        st = str(pinfo.get("update_state", "?"))
        st_c = c(st, "32" if st in {"up_to_date", "installed", "tracked"} else "33")
        print(
            _pad_cell(_truncate_ellipsis(pname, 17), 18)
            + _pad_cell(_truncate_ellipsis(pinfo["repo"], 31), 32)
            + _pad_cell(sk_c, 9)
            + _pad_cell(_truncate_ellipsis(vg, 23), 24)
            + st_c
        )
    if tc.get("untracked_skills"):
        print(c("\n  Hors packs officiels : " + ", ".join(tc["untracked_skills"]), "33"))
    if sa.get("broken_symlinks"):
        print(c(f"  ! {len(sa['broken_symlinks'])} symlink(s) skill casse(s)", "31"))
    if sa.get("invalid_frontmatter"):
        print(c(f"  ! {len(sa['invalid_frontmatter'])} SKILL.md frontmatter invalide(s)", "33"))

    print("\nActions :")
    print("  [1] Synchroniser / Mettre a jour TOUS les packs de skills depuis GitHub (direct)")
    print("  [2] Lancer la mise a jour en arriere-plan (non bloquant)")
    print("  [0] Retour")
    try:
        act = input("\nVotre choix : ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if act == "1":
        lock_cls = _rt("WorkspaceLock")
        with lock_cls("agy-workspace-sync") as lock:
            if not lock.acquired:
                print(c("\n[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", "33"))
                return
            skill_packs_cfg = cfg.get("skill_packs") or DEFAULT_SKILL_PACKS
            for pname, pcfg in skill_packs_cfg.items():
                if pcfg.get("mode") == "tarball_skills":
                    print(c(f"  -> Sync {pname} ({pcfg['repo']})...", "36"), flush=True)
                    ok, msg, _, _ = _sync_skill_pack_from_github(
                        pname,
                        str(pcfg["repo"]),
                        subdir=str(pcfg.get("subdir", "skills")),
                        expected_skills=list(pcfg.get("skills") or []),
                    )
                    print(c(f"     [{'OK' if ok else 'ERREUR'}] {msg}", "32" if ok else "31"))
                elif pname == "graphify" and shutil.which("pipx"):
                    print(c("  -> Upgrade graphify (pipx + graphify antigravity install)...", "36"), flush=True)
                    rc, out, err = run_cmd(["pipx", "upgrade", "graphifyy"], timeout_s=180)
                    gbin = shutil.which("graphify")
                    if rc == 0 and gbin:
                        run_cmd([gbin, "antigravity", "install"], timeout_s=30)
                    msg = (out or err).strip().splitlines()[-1][:100] if (out or err).strip() else f"rc={rc}"
                    print(c(f"     [{'OK' if rc == 0 else 'ERREUR'}] {msg}", "32" if rc == 0 else "31"))
            _rt("GITHUB_CACHE_PATH").unlink(missing_ok=True)
    elif act == "2":
        out = _menu_fn("_run_menu_toolchain_update")(
            cfg,
            check_updates=True,
            force_update_refresh=True,
            auto_update=True,
            auto_install_missing=False,
        )
        if out is not None:
            tc2, ts = out
            print_summary([], tc2, None, ts, False, False, False, True, toolchain_only=True)


def _print_cleaner_table(
    grouped: dict[str, list[CleanupItem]],
    free_bytes: int,
    total_bytes: int,
) -> list[CleanupItem]:
    """Render compact responsive cleanup table and return 1-based indexed items."""
    tw = min(_menu_fn("_term_width", _local_term_width)(), 132)
    w_idx = 3
    w_tier = 9
    w_size = 10
    w_status = 15
    w_method = 14
    w_label = max(20, tw - (w_idx + w_tier + w_size + w_status + w_method + 15))
    sep = "-" * min(tw, w_idx + w_tier + w_label + w_size + w_status + w_method + 15)

    print(
        c(f"\n=== NETTOYAGE PC/DEV & MAINTENANCE SQLITE (0-TOKEN) ===", "1;33")
        + f"  Libre: {c(_format_bytes(free_bytes), '1;32')} / {_format_bytes(total_bytes)}"
    )
    print(
        f" {_pad_cell('#', w_idx)} | {_pad_cell('TIER', w_tier)} | {_pad_cell('CIBLE', w_label)} | "
        f"{_pad_cell('TAILLE', w_size)} | {_pad_cell('STATUT/RISQUE', w_status)} | {_pad_cell('METHODE', w_method)}"
    )
    print(" " + sep)

    indexed: list[CleanupItem] = []
    tier_styles = {
        TIER_SAFE: ("32", "Auto (0 risque)"),
        TIER_REVIEW: ("33", "Opt-in manuel"),
        TIER_SYSTEM_RO: ("36", "Lecture seule"),
    }
    tier_totals: dict[str, int] = {}

    for tier in (TIER_SAFE, TIER_REVIEW, TIER_SYSTEM_RO):
        items = grouped.get(tier) or []
        t_sum = 0
        t_col, default_risk = tier_styles[tier]
        for item in items:
            indexed.append(item)
            t_sum += item.size_bytes
            status_txt = item.busy_reason if item.busy and item.busy_reason else default_risk
            method_txt = "CLI natif" if item.action == "command" else item.action
            print(
                f" {_pad_cell(str(len(indexed)), w_idx)} | {c(_pad_cell(tier, w_tier), t_col)} | "
                f"{_pad_cell(_truncate_ellipsis(item.label, w_label), w_label)} | "
                f"{_pad_cell(_format_bytes(item.size_bytes), w_size)} | "
                f"{_pad_cell(_truncate_ellipsis(status_txt, w_status), w_status)} | "
                f"{_pad_cell(_truncate_ellipsis(method_txt, w_method), w_method)}"
            )
        tier_totals[tier] = t_sum

    print(" " + sep)
    reclaimable = tier_totals.get(TIER_SAFE, 0) + tier_totals.get(TIER_REVIEW, 0)
    print(
        f" Recuperable : {c(_format_bytes(reclaimable), '1;32')} "
        f"(SAFE: {_format_bytes(tier_totals.get(TIER_SAFE, 0))} · "
        f"REVIEW: {_format_bytes(tier_totals.get(TIER_REVIEW, 0))} · "
        f"SYSTEM_RO: {_format_bytes(tier_totals.get(TIER_SYSTEM_RO, 0))})"
    )
    print(c(" Sanctuaires proteges : mesa_shader_cache, rclone, ~/.gemini, graphify-out, debug/deps", "36"))
    return indexed


def _menu_deep_cleaner(cfg: dict[str, Any]) -> None:
    print(c("\n[SCAN] Analyse parallele en lecture seule (Linux Mint, caches dev, SQLite)...", "36"))
    home = _rt("HOME")
    projects = discover_projects(cfg)
    grouped = scan_cleanup_targets(cfg, projects)
    usage = shutil.disk_usage(home)
    indexed = _print_cleaner_table(grouped, usage.free, usage.total)
    sys_cmd = build_system_ro_command(grouped.get(TIER_SYSTEM_RO) or [])

    if not indexed:
        print(c("\n[OK] Aucun cache nettoyable detecte.", "1;32"))
        return

    print("\n" + c(" Actions :", "1"))
    print("  [S] Nettoyer tous les elements SAFE + Maintenance SQLite (confirmation [o/N])")
    print("  [1,3,5] Selection manuelle par numeros (SAFE + REVIEW, confirmation [o/N])")
    print("  [M] Maintenance SQLite uniquement (wal_checkpoint + optimize)")
    print("  [C] Afficher la commande Linux Mint sudo prete a copier (SYSTEM_RO)")
    print("  [D] Simulation --dry-run sur tout SAFE")
    print("  [0] Retour")

    while True:
        try:
            raw = input(c("\n Choix [S, 1,3,5, M, C, D, 0] > ", "1;33")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        low = raw.lower()
        if low in {"0", "q", ""}:
            return
        if low == "c":
            if sys_cmd:
                print(c("\n[SYSTEM_RO] Commande a copier-coller dans votre terminal (jamais executee ici) :", "1;36"))
                print(f"  {sys_cmd}")
            else:
                print(c("\n[INFO] Aucune action SYSTEM_RO detectee.", "33"))
            continue

        selected: list[CleanupItem] = []
        dry_run = False
        if low == "d":
            selected = [it for it in grouped.get(TIER_SAFE, []) if it.selected_by_default and not it.busy]
            dry_run = True
        elif low == "s":
            selected = [it for it in grouped.get(TIER_SAFE, []) if it.selected_by_default and not it.busy]
        elif low == "m":
            selected = [it for it in indexed if it.id == "safe:sqlite_maintain" and not it.busy]
        else:
            tokens = [t.strip() for t in raw.replace(";", ",").split(",") if t.strip()]
            bad = [t for t in tokens if not t.isdigit()]
            if not tokens or bad:
                print(c("Choix invalide. Utilisez S, M, C, D, 0 ou des numeros separes par virgules (ex: 1,3,5).", "31"))
                continue
            seen_ids: set[str] = set()
            has_sys = False
            for tok in tokens:
                idx = int(tok)
                if idx < 1 or idx > len(indexed):
                    print(c(f"Numero hors plage : {idx} (1..{len(indexed)}).", "31"))
                    selected = []
                    break
                item = indexed[idx - 1]
                if item.tier == TIER_SYSTEM_RO:
                    has_sys = True
                    continue
                if item.id not in seen_ids:
                    seen_ids.add(item.id)
                    selected.append(item)
            if has_sys:
                print(c("[INFO] Les elements SYSTEM_RO sont en lecture seule (utilisez [C] pour la commande sudo).", "33"))
            if not selected:
                continue

        if not selected:
            print(c("[INFO] Aucun element eligible a nettoyer.", "33"))
            continue

        est_bytes = sum(it.size_bytes for it in selected)
        if dry_run:
            res = execute_cleanup(selected, dry_run=True, cfg=cfg, acquire_lock=False)
            print(
                c(
                    f"\n[DRY-RUN] {len(selected)} cible(s) simulees · "
                    f"~{_format_bytes(res['freed_bytes'])} recuperables (0 modification).",
                    "1;36",
                )
            )
            continue

        try:
            confirm = input(
                c(
                    f" Confirmer le nettoyage de {len(selected)} cible(s) (~{_format_bytes(est_bytes)}) ? [o/N] > ",
                    "1;33",
                )
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if confirm not in {"o", "oui", "y", "yes"}:
            print(c("Annule.", "36"))
            continue

        free_before = shutil.disk_usage(home).free
        res = execute_cleanup(selected, dry_run=False, cfg=cfg, acquire_lock=True)
        free_after = shutil.disk_usage(home).free
        if not res.get("locked", True):
            print(c("\n[WARN] WorkspaceLock occupe par une autre instance — aucune action effectuee.", "33"))
            return
        print(c(f"\n[CLEAN] Libere : {_format_bytes(res['freed_bytes'])}", "1;32"))
        print(f"  Disque libre : {_format_bytes(free_before)} -> {_format_bytes(free_after)}")
        print(
            f"  Bilan        : {res['cleaned_count']} nettoye(s) · "
            f"{res['skipped_count']} ignore(s) · {res['error_count']} erreur(s)"
        )
        print(f"  Journal      : {res['log_path']}")
        if sys_cmd:
            print(c(f"  SYSTEM_RO    : {sys_cmd}", "36"))
        return


def _menu_graphify_global_hub(cfg: dict[str, Any]) -> None:
    print(c("\n=== GRAPHIFY GLOBAL HUB (0-LLM Cross-Project) ===", "1;36"))
    gbin = shutil.which("graphify")
    if not gbin:
        print(c("  [WARN] CLI `graphify` introuvable dans $PATH.", "33"))
        return
    print("  [1] Sync tous les graphes projets (--sync-global)")
    print("  [2] Lister les graphes globaux (graphify global list)")
    print("  [3] Requete cross-projets 0-LLM (graphify global query)")
    print("  [0] Retour")
    try:
        sub = input(c("\n  Action [0-3] > ", "1;36")).strip()
    except (EOFError, KeyboardInterrupt):
        return
    if sub == "1":
        out = _menu_fn("_run_menu_sync")(_make_base_ns(sync_global=True, no_updates=True))
        if out is not None:
            print_summary(*out, False, True, False, False)
    elif sub == "2":
        rc, stdout, stderr = run_cmd([gbin, "global", "list"], timeout_s=20)
        body = (stdout or stderr).strip()
        print("\n" + (body or "(aucun graphe enregistre)"))
        if rc != 0:
            print(c(f"  [WARN] code retour={rc}", "33"))
    elif sub == "3":
        try:
            query = input(c("  Terme / symbole a chercher : ", "36")).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not query:
            return
        rc, stdout, stderr = run_cmd([gbin, "global", "query", query], timeout_s=25)
        body = (stdout or stderr).strip()
        print("\n" + (body or "(aucun resultat)"))
        if rc != 0:
            print(c(f"  [WARN] code retour={rc}", "33"))


_menu_graphify_global = _menu_graphify_global_hub


def _menu_github_radar(cfg: dict[str, Any], last_report: dict[str, Any]) -> None:
    results = list(last_report.get("projects") or [])
    tc = dict(last_report.get("toolchain") or {})
    if not tc:
        tc = check_global_toolchain(
            cfg,
            clean_caches=False,
            check_updates=False,
            force_update_refresh=False,
            auto_update=False,
            auto_install_missing=False,
            dry_run=True,
        )
    profile = extract_workspace_profile(results, tc, cfg=cfg)
    force_refresh = False
    clear_screen = _menu_fn("_clear_screen", _local_clear_screen)
    term_width = _menu_fn("_term_width", _local_term_width)
    wait_enter = _menu_fn("_wait_enter", _local_wait_enter)
    while True:
        clear_screen()
        tw = min(term_width(), 120)
        hr = "─" * tw
        print(c("╔" + "═" * (tw - 2) + "╗", "1;36"))
        title = "  Radar GitHub Contextuel — Decouverte 0-Token & Auto-Install Verifie"
        print(c("║" + _pad_cell(_truncate_ellipsis(title, tw - 2), tw - 2) + "║", "1;36"))
        print(c("╚" + "═" * (tw - 2) + "╝", "1;36"))

        radar = discover_github_recommendations(profile, cfg, force_refresh=force_refresh, dry_run=False)
        force_refresh = False
        st = str(radar.get("status") or "unknown").upper()
        st_col = "32" if st in {"OK", "CACHED"} else ("33" if st in {"PARTIAL", "RATE_LIMITED"} else "31")
        langs = ", ".join(profile.get("top_languages")[:4]) or "-"
        stacks = ", ".join(profile.get("stack_keywords")[:8]) or "-"
        print(f" Profil   : Langs [{c(langs, '36')}] · Stack [{c(stacks, '36')}]")
        print(
            f" Statut   : {c(st, st_col)} · "
            f"Cache {'OUI' if radar.get('cached') else 'NON'} · "
            f"Filtres: {radar.get('filtered_count', 0)}"
        )
        if radar.get("notice"):
            print(c(f" Note     : {radar['notice']}", "33"))

        recs = list(radar.get("recommendations") or [])
        print("\n" + hr)
        desc_indent = "      "
        desc_w = max(40, tw - 6)
        if not recs:
            print(c("  (aucune recommandation correspondante — essayez [F] pour rafraichir)", "33"))
        for idx, rec in enumerate(recs, start=1):
            sc = int(rec.get("relevance_score") or 0)
            sc_badge = c(f"[{sc:>3}]", "32" if sc >= 70 else ("33" if sc >= 45 else "36"))
            cat = str(rec.get("category") or "Dev CLI")
            repo = str(rec.get("full_name") or "?")
            stars = int(rec.get("stars") or 0)
            strat = str(rec.get("install_strategy") or "manual").lower()
            is_auto = strat in {"skill", "plugin", "mcp", "cli"}
            mode_badge = c("[AUTO-INSTALL]", "1;32") if is_auto else c("[MANUEL]", "33")
            matched = ", ".join(rec.get("matched_stack") or []) or "-"
            mini_desc = str(rec.get("mini_desc") or rec.get("description") or "").strip()

            line1 = f" {idx:>2}. {sc_badge}  [{cat}]  {c(repo, '1;37')}  ★{stars}  {mode_badge}"
            print(line1)
            body = f"{mini_desc} [stack: {matched}]" if mini_desc else f"[stack: {matched}]"
            for dline in textwrap.wrap(body, width=desc_w, break_long_words=False, break_on_hyphens=False):
                print(c(f"{desc_indent}{dline}", "37"))
            if idx < len(recs):
                print("")
        print(hr)
        print(
            c(
                " Actions : [A <n>] Installer auto (verifie) · [F] Rafraichir · [C <n>] Commande safe · [I <n>] Ignorer · [O <n>] Ouvrir URL · [0] Retour",
                "36",
            )
        )
        try:
            raw = input(c(" Radar > ", "1;36")).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not raw or raw == "0" or raw.lower() in {"q", "b", "back"}:
            return
        parts = raw.split()
        cmd = parts[0].lower()
        if cmd == "f":
            force_refresh = True
            continue
        if cmd in {"a", "c", "i", "o"} and len(parts) >= 2:
            try:
                num = int(parts[1])
            except ValueError:
                print(c("  [WARN] Numero invalide.", "33"))
                wait_enter()
                continue
            if num < 1 or num > len(recs):
                print(c(f"  [WARN] Index hors plage (1-{len(recs)}).", "33"))
                wait_enter()
                continue
            target = recs[num - 1]
            slug = str(target.get("full_name") or "").strip().lower()
            url = str(target.get("html_url") or "").strip()
            if cmd == "a":
                print(c(f"\n  [AUTO-INSTALL] Inspection GitHub API : {target.get('full_name', '?')} ...", "1;36"))
                plan = inspect_radar_install_plan(target)
                print(f"  Strategie : {plan.get('strategy', 'manual_only')}")
                print(f"  Cible     : {plan.get('target_path') or '-'}")
                print(f"  Commande  : {plan.get('command_preview') or '-'}")
                if plan.get("notes"):
                    print(f"  Note      : {plan['notes']}")
                if plan.get("strategy") == "mcp_server" and plan.get("mcp_entry"):
                    print(f"  MCP JSON  : {plan.get('mcp_server_name')} -> {json.dumps(plan['mcp_entry'], ensure_ascii=False)}")
                if not plan.get("supports_auto"):
                    print(c(f"  [MANUAL-ONLY] Installation automatique impossible — inspectez : {plan.get('html_url') or url}", "33"))
                    wait_enter()
                    continue
                while True:
                    try:
                        ans = input(c("  Confirmer l'installation verifiee ? [o/N/D(ry-run)] ", "1;36")).strip().lower()
                    except (EOFError, KeyboardInterrupt):
                        ans = "n"
                    if ans == "d":
                        dres = install_radar_tool(plan, dry_run=True)
                        print(c(f"  [DRY-RUN] {dres.get('detail', '')}", "36"))
                        continue
                    break
                if ans not in {"o", "oui", "y", "yes"}:
                    print(c("  [ANNULE] Aucune modification effectuee.", "33"))
                    wait_enter()
                    continue
                if plan.get("strategy") == "mcp_server" and plan.get("mcp_entry"):
                    try:
                        ans_mcp = input("  Enregistrer automatiquement dans mcp_config.json (.bak.<ts>) ? [O/n] ").strip().lower()
                    except (EOFError, KeyboardInterrupt):
                        ans_mcp = "n"
                    plan["register_mcp"] = ans_mcp not in {"n", "non", "no"}
                ires = install_radar_tool(plan, dry_run=False)
                ist = str(ires.get("status") or "failed").upper()
                detail = str(ires.get("detail") or "")
                if ist == "OK":
                    print(c(f"  [OK] {detail}", "1;32"))
                elif "rolled back" in detail.lower():
                    print(c(f"  [ROLLBACK] {detail}", "1;31"))
                elif ist in {"LOCKED", "MANUAL_ONLY"}:
                    print(c(f"  [{ist}] {detail}", "33"))
                else:
                    print(c(f"  [ROLLBACK/{ist}] {detail}", "1;31"))
                if ires.get("verified_path"):
                    print(f"  Verified  : {ires['verified_path']}")
                if ires.get("version"):
                    print(f"  Version   : {ires['version']}")
                wait_enter()
            elif cmd == "c":
                hint = str(target.get("install_hint") or "").strip()
                if not hint:
                    hint = f"Inspect first: {url}" if url.startswith("https://github.com/") else "URL indisponible"
                print(c(f"\n  [{num}] {target.get('full_name', '?')}", "1;36"))
                print(f"  {hint}")
                wait_enter()
            elif cmd == "o":
                if not url.startswith("https://github.com/"):
                    print(c("  [WARN] URL non autorisee.", "33"))
                    wait_enter()
                    continue
                ok_open, reason = open_external_target(url)
                if ok_open:
                    print(c(f"  -> Ouverture detachee : {url}", "32"))
                else:
                    print(c(f"  [INFO] Ouverture indisponible ({reason}) : {url}", "33"))
                wait_enter()
            else:
                if not slug:
                    continue
                lock_cls = _rt("WorkspaceLock")
                cfg_path = _rt("CONFIG_PATH")
                with lock_cls("agy-workspace-sync") as lock:
                    if not lock.acquired:
                        print(c("  [WARN] Verrou actif — reessayez.", "33"))
                        wait_enter()
                        continue
                    try:
                        cur_cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else dict(cfg)
                        if not isinstance(cur_cfg, dict):
                            cur_cfg = dict(cfg)
                        ignored = cur_cfg.get("radar_ignored_repos")
                        ig_list = [str(x).strip().lower() for x in ignored if isinstance(x, str) and x.strip()] if isinstance(ignored, list) else []
                        if slug not in ig_list:
                            ig_list.append(slug)
                        cur_cfg["radar_ignored_repos"] = ig_list
                        atomic_write(cfg_path, json.dumps(cur_cfg, indent=2, ensure_ascii=False) + "\n", dry_run=False, private=True)
                        cfg["radar_ignored_repos"] = list(ig_list)
                        print(c(f"  -> Ignore de facon persistante : {slug}", "32"))
                    except OSError as exc:
                        print(c(f"  [WARN] Impossible de sauvegarder config.json : {exc}", "33"))
                wait_enter()


_ORIG_BINDINGS.update({k: globals()[k] for k in _PATCHABLE_NAMES})

__all__ = [
    "_build_antigravity_prompt",
    "_load_project_graph_snapshot",
    "_make_base_ns",
    "_menu_deep_cleaner",
    "_menu_diagnostic_and_repair",
    "_menu_github_radar",
    "_menu_graphify_global",
    "_menu_graphify_global_hub",
    "_menu_history_delta",
    "_menu_single_project",
    "_menu_skills_manager",
    "_print_cleaner_table",
]
