"""agy_sync.reports — Markdown/JSON reports, health score, ANSI/UTF-8-safe CLI summary & notifications."""
from __future__ import annotations

import json
import re
import shutil
import textwrap
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    CACHE_DIR,
    DASHBOARD_HTML,
    PREV_REPORT_JSON,
    REPORT_JSON,
    REPORT_MD,
    UPDATER_LOG_PATH,
    VERSION,
    _REDACTED_MASK,
    atomic_write,
    build_antigravity_prompt,
    c,
    compute_run_delta,
    is_version_at_least,
    load_report_json,
    notify_desktop,
)
from .dashboard import _health_breakdown_parts, write_html_dashboard
from .scanner import extract_custom_notes

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_HOLD_RE = re.compile(r"^(.+?)\s*\(([^)]+)\)\s*$")


def _char_width(ch: str) -> int:
    if unicodedata.combining(ch):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def _visible_len(text: str) -> int:
    stripped = _ANSI_RE.sub("", text)
    return sum(_char_width(ch) for ch in stripped)


def _truncate_ellipsis(text: str, max_width: int) -> str:
    if max_width <= 0:
        return ""
    if _visible_len(text) <= max_width:
        return text
    if max_width == 1:
        return "…"
    out: list[str] = []
    used = 0
    limit = max_width - 1
    for ch in _ANSI_RE.sub("", text):
        w = _char_width(ch)
        if used + w > limit:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def _pad_cell(text: str, width: int, align: str = "left") -> str:
    pad = max(0, width - _visible_len(text))
    return (" " * pad + text) if align == "right" else (text + " " * pad)


def _term_width() -> int:
    return max(60, min(shutil.get_terminal_size((108, 30)).columns, 132))


def _build_local_versions_map(toolchain: dict[str, Any]) -> dict[str, str]:
    local_map: dict[str, str] = {}
    if toolchain.get("graphify_version"):
        local_map["graphify"] = str(toolchain["graphify_version"])
    if toolchain.get("agy_fast_version"):
        local_map["agy-fast"] = str(toolchain["agy_fast_version"])
    for k, u in (toolchain.get("github_updates") or {}).items():
        if isinstance(u, dict) and u.get("local"):
            local_map[str(k)] = str(u["local"])
    for pname, pinfo in (toolchain.get("skill_packs") or {}).items():
        if isinstance(pinfo, dict) and pinfo.get("local_version"):
            local_map[str(pname)] = str(pinfo["local_version"])
    return local_map


def _is_security_hold_resolved(
    tool: str,
    target_ver: str,
    local_map: dict[str, str],
    gh_updates: dict[str, Any],
) -> bool:
    base_tool = tool.split(" ", 1)[0]
    u = gh_updates.get(tool) or gh_updates.get(base_tool)
    if isinstance(u, dict) and u.get("update_state") == "up_to_date":
        return True
    loc = local_map.get(tool) or local_map.get(base_tool)
    if not loc:
        return False
    if target_ver and is_version_at_least(loc, target_ver):
        return True
    if isinstance(u, dict) and u.get("latest") and is_version_at_least(loc, str(u["latest"])):
        return True
    return False


def _active_bg_outcomes(toolchain: dict[str, Any]) -> list[dict[str, Any]]:
    lbu = toolchain.get("last_bg_update")
    if not isinstance(lbu, dict):
        return []
    outcomes = lbu.get("outcomes")
    if not isinstance(outcomes, list):
        return []
    local_map = _build_local_versions_map(toolchain)
    gh_updates = toolchain.get("github_updates") or {}
    active: list[dict[str, Any]] = []
    for o in outcomes:
        if not isinstance(o, dict):
            continue
        if o.get("status") == "security_hold":
            tool = str(o.get("tool") or "")
            target_ver = str(o.get("target_version") or "")
            if tool and _is_security_hold_resolved(tool, target_ver, local_map, gh_updates):
                continue
        active.append(o)
    return active


def _active_security_holds(toolchain: dict[str, Any]) -> list[str]:
    holds = toolchain.get("security_holds")
    if not isinstance(holds, list) or not holds:
        return []
    local_map = _build_local_versions_map(toolchain)
    gh_updates = toolchain.get("github_updates") or {}
    active: list[str] = []
    for raw in holds:
        entry = str(raw)
        m = _HOLD_RE.match(entry)
        if m:
            tool, target_ver = m.group(1).strip(), m.group(2).strip()
        else:
            tool, target_ver = entry.strip(), ""
        if tool and _is_security_hold_resolved(tool, target_ver, local_map, gh_updates):
            continue
        active.append(entry)
    return active


def compute_workspace_health_score(results: list[dict[str, Any]], toolchain: dict[str, Any]) -> int:
    """Compute overall workspace health score /100 across toolchain, critical dirs & projects."""
    score = 100
    if not toolchain.get("graphify_ok"):
        score -= 15
    for d in toolchain.get("important_dirs") or []:
        if d.get("status") == "MISSING":
            score -= 4
        elif d.get("status") == "WARN":
            score -= 3
    for r in results:
        score -= min(6, len(r.get("warnings") or []) * 2)
        if r.get("stealth_modified_count", 0) > 0:
            score -= 10
        if r.get("doc_drift_count", 0) > 0:
            score -= 2
    return max(0, min(100, score))


def write_repo_and_forensic_maps(
    proj: Path,
    tree: dict[str, Any],
    graph: dict[str, Any],
    git_info: dict[str, Any],
    dbs: list[dict[str, Any]],
    links: dict[str, Any],
    agent_audit: dict[str, Any],
    recommended_skills: list[tuple[str, str]],
    unslop_res: dict[str, Any],
    dry_run: bool,
    security_res: dict[str, Any] | None = None,
    advisor: dict[str, Any] | None = None,
) -> None:
    agent_dir = proj / ".agent"
    repo_map_path = agent_dir / "REPO_MAP.md"
    db_map_path = agent_dir / "DB_SCHEMA_MAP.md"
    forensic_path = agent_dir / "FORENSIC_REPORT.md"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    custom_block = extract_custom_notes(repo_map_path)

    hash_label = "SHA256-deep" if tree["deep_hash"] else "SHA256-incremental"
    lines: list[str] = [
        f"# {proj.name} — REPO_MAP (v{VERSION} Ultra-Forensic 0-Token AST)",
        f"- **Updated:** {now_iso} · **Code files:** {tree['code_file_count']} · **Fingerprint:** `{tree['fingerprint']}` (`{hash_label}`)",
        f"- **Graphify AST:** {graph['nodes']} nodes · {graph['edges']} edges · {graph['communities']} communities · {len(graph['cycles'])} import cycles (`{graph['action']}`: {graph['reason']})",
    ]
    if git_info.get("is_git"):
        lines.append(
            f"- **Git:** `{git_info['branch'] or 'detached'}` · dirty=`{git_info['dirty_count']}` · untracked=`{git_info['untracked_count']}`"
            + (f" · last=`{git_info['last_commit']}`" if git_info.get("last_commit") else "")
        )
    if graph["god_nodes"]:
        lines.append("- **God Nodes:** " + ", ".join(f"`{name}` ({deg})" for name, deg in graph["god_nodes"][:8]))
    if graph["cycles"]:
        lines.append(f"- **Import Cycles (ALERT):** {len(graph['cycles'])} cycle(s) detected -> run `graphify cycles`")
    if tree["top_dirs"]:
        lines.append("- **Top Modules:** " + ", ".join(f"`{d}/` ({cnt})" for d, cnt in list(tree["top_dirs"].items())[:8]))
    if tree["lang_counts"]:
        lines.append("- **Languages:** " + ", ".join(f"`{ext}` ({cnt})" for ext, cnt in tree["lang_counts"].items()))
    if tree["ui_score"] is not None or tree["ui_frameworks"]:
        fw_str = ", ".join(tree["ui_frameworks"]) or "Web"
        sc_str = f"{tree['ui_score']}/100" if tree["ui_score"] is not None else "N/A"
        lines.append(f"- **UI/UX:** frameworks=`{fw_str}` · score=`{sc_str}` (see `.agent/FORENSIC_REPORT.md`)")

    if tree["monoliths_split"] or tree["monoliths_warn"]:
        lines.extend(["", "## Monolith & Context Hygiene Alerts (Rule 3)"])
        for p, l in tree["monoliths_split"][:8]:
            lines.append(f"- **SPLIT-FIRST (>2000L):** `{p}` ({l} lines) -> `quick_outline` + `read_slices` ONLY")
        for p, l in tree["monoliths_warn"][:8]:
            lines.append(f"- **OUTLINE-FIRST (>800L):** `{p}` ({l} lines)")

    if dbs:
        lines.extend(["", "## SQLite Databases (see `.agent/DB_SCHEMA_MAP.md`)"])
        for db in dbs:
            rel = db["path"]
            try:
                rel = str(Path(db["path"]).relative_to(proj))
            except ValueError:
                pass
            lines.append(
                f"- `{rel}`: {db['size_mb']} MiB (WAL {db['wal_mb']} MiB) · `{db['journal_mode']}` · "
                f"{len(db['tables'])} tables · `quick_check={db['quick_check']}`"
            )

    if links["linked_dirs"] or links["desktop_entries"] or links["sibling_refs"]:
        lines.extend(["", "## Linked Personal Dirs & Entrypoints"])
        for ld in links["linked_dirs"]:
            lines.append(f"- **Home ({ld['kind']}):** `{ld['path']}`")
        for de in links["desktop_entries"]:
            lines.append(f"- **Desktop:** `{de['path']}` (exec=`{de['executable']}`)")
        for sr in links["sibling_refs"]:
            lines.append(f"- **Sibling Ref:** `{sr}`")

    if agent_audit["doc_drift_missing"]:
        lines.extend(["", "## Doc-Drift Warnings"])
        for miss in agent_audit["doc_drift_missing"][:8]:
            lines.append(f"- Missing ref: `{miss}`")

    if recommended_skills:
        lines.extend(["", "## Recommended Antigravity Skills (Auto-Routed 0-Token)"])
        for sk_name, sk_reason in recommended_skills:
            lines.append(f"- `{sk_name}` — {sk_reason}")

    if custom_block:
        lines.extend(["", custom_block])

    atomic_write(repo_map_path, "\n".join(lines).rstrip() + "\n", dry_run=dry_run)

    if tree["forensic_mode"]:
        cs = tree["code_stats"]
        u = tree["ui_totals"]
        f_lines: list[str] = [
            f"# {proj.name} — FORENSIC_REPORT (v{VERSION})",
            f"_Generated {now_iso} · Fingerprint `{tree['fingerprint']}` ({hash_label}) · Cache hits: {tree['cache_hits']}/{tree['code_file_count']}_",
            "",
            "## 1. Changements & Intégrité (Delta vs Baseline Graphify)",
            f"- Delta cumulé: `+{graph['added']}` ajoutés · `-{graph['removed']}` supprimés · `~{graph['modified']}` modifiés · mutations furtives: `{len(tree['stealth_modified'])}`",
        ]
        if tree["stealth_modified"]:
            f_lines.append(
                "- **ALERTE MUTATIONS FURTIVES (mtime/taille identiques, SHA-256 différent):** "
                + ", ".join(f"`{x}`" for x in tree["stealth_modified"][:10])
            )
        df = graph["delta_files"]
        if df["added"]:
            f_lines.append("- Ajoutés: " + ", ".join(f"`{x}`" for x in df["added"][:10]))
        if df["modified"]:
            f_lines.append("- Modifiés: " + ", ".join(f"`{x}`" for x in df["modified"][:10]))
        if df["removed"]:
            f_lines.append("- Supprimés: " + ", ".join(f"`{x}`" for x in df["removed"][:10]))

        f_lines.extend(
            [
                "",
                "## 2. Fonctionnalités, Points d'Entrée & Architecture",
                f"- Inventaire multi-langages: `{cs['classes']}` types/classes · `{cs['functions']}` fonctions/exports · `{cs['routes']}` routes/composants · `{cs['todos']}` TODO/FIXME",
            ]
        )
        if tree["routes_sample"]:
            f_lines.append("- Points d'entrée détectés: " + ", ".join(f"`{rt}` (`{fp}`)" for fp, rt in tree["routes_sample"][:12]))

        f_lines.extend(
            [
                "",
                "## 3. Interconnexions & Couplage Inter-Modules",
                f"- Arêtes d'imports internes détectées (local): `{tree['internal_edges_count']}` · Graphify: `{graph['nodes']}` nœuds / `{graph['edges']}` arêtes / `{len(graph['cycles'])}` cycles",
            ]
        )
        if tree["top_internal_hubs"]:
            f_lines.append("- Hubs internes (fan-in): " + ", ".join(f"`{p}` ({n}←)" for p, n in tree["top_internal_hubs"][:8]))
        if tree["top_deps"]:
            f_lines.append("- Dépendances majeures: " + ", ".join(f"`{k}` ({v})" for k, v in tree["top_deps"][:12]))

        if tree["smells_freq"]:
            f_lines.extend(["", "## 4. Signaux Qualité & Sécurité Statique"])
            f_lines.append("- Détections: " + ", ".join(f"`{k}`×{v}" for k, v in tree["smells_freq"].items()))

        f_lines.extend(["", "## 5. Audit UI / UX"])
        ui_sc_str = f"{tree['ui_score']}/100" if tree["ui_score"] is not None else "N/A"
        f_lines.append(
            f"- Frameworks détectés: `{', '.join(tree['ui_frameworks']) or 'aucun'}` · Score Hygiène UI/UX: `{ui_sc_str}`"
        )
        f_lines.append(
            f"- Fichiers UI web: `{u['files']}` · Compose: `{u['composables']}` · Android XML: `{u['xml_layouts']}` · "
            f"CSS vars: `{u['css_vars']}` · `@media`: `{u['media_queries']}` · Thème dark/light: `{u['theme_support']}`"
        )
        f_lines.append(
            f"- Risques UI/A11y: inline styles=`{u['inline_styles']}` · `!important`=`{u['important_css']}` · "
            f"inline handlers=`{u['inline_handlers']}` · couleurs hex=`{u['hardcoded_colors']}` · "
            f"ARIA=`{u['aria_attrs']}` · roles=`{u['role_attrs']}` · `<img>` sans `alt`=`{u['missing_alt']}`"
        )
        if unslop_res.get("ran"):
            if unslop_res.get("error"):
                f_lines.append(f"- `unslop-anything detect.js`: erreur (`{unslop_res['error']}`)")
            else:
                f_lines.append(f"- `unslop-anything detect.js` (local 0-LLM): `{unslop_res['findings_count']}` finding(s)")
                for sline in (unslop_res.get("sample") or [])[:6]:
                    f_lines.append(f"  - `{sline}`")

        if tree.get("ponytail_debt_sample"):
            f_lines.extend(["", "## 6. Dette Ponytail (`shortcut:` / `ponytail:`)"])
            for fp, note in tree["ponytail_debt_sample"][:10]:
                f_lines.append(f"- `{fp}`: {note}")

        if recommended_skills:
            f_lines.extend(["", "## 7. Skills Antigravity Recommandées (Auto-Routed)"])
            for sk_name, sk_reason in recommended_skills:
                f_lines.append(f"- `{sk_name}` — {sk_reason}")

        if isinstance(security_res, dict) and security_res.get("scanned"):
            f_lines.extend(["", "## 8. Audit DLP & Sécurité (0-Token, Redacted)"])
            f_cnt = int(security_res.get("findings_count", 0))
            c_cnt = int(security_res.get("critical_count", 0))
            h_cnt = int(security_res.get("high_count", 0))
            f_lines.append(f"- Fichiers scannés: `{security_res.get('files_scanned', 0)}` · Findings: `{f_cnt}` (`{c_cnt}` critical, `{h_cnt}` high)")
            for item in (security_res.get("findings") or [])[:15]:
                f_lines.append(
                    f"  - `[{item.get('severity', '?')}]` `{item.get('location', '?')}` (`{item.get('rule', '?')}`) -> `{_REDACTED_MASK}`"
                )

        if agent_audit.get("doc_drift_missing"):
            f_lines.extend(["", "## Doc-Drift & Fuzzy Suggestions"])
            for miss in agent_audit["doc_drift_missing"][:12]:
                f_lines.append(f"- `{miss}`")

        if isinstance(advisor, dict) and advisor:
            f_lines.extend(["", "## 9. Antigravity Optimization Advisor"])
            f_lines.append(f"- **Routing recommandé:** `{advisor.get('model_routing', '-')}` — {advisor.get('routing_reason', '')}")
            for act in (advisor.get("priority_actions") or [])[:6]:
                f_lines.append(f"- **`{act.get('priority', 'P2')}` {act.get('tag', '')}:** {act.get('detail', '')} (`{act.get('command', '')}`)")
            cmds = advisor.get("agy_fast_commands") or []
            if cmds:
                f_lines.append("- **Commandes `agy-fast`:** " + " · ".join(f"`{cmd}`" for cmd in cmds[:4]))

        atomic_write(forensic_path, "\n".join(f_lines).rstrip() + "\n", dry_run=dry_run, private=True)

    if dbs:
        db_lines = [
            f"# {proj.name} — SQLite Live Schema Map (Auto-Generated Read-Only)",
            f"_Generated {now_iso}. Read this file instead of opening `.db` binaries._",
            "",
        ]
        for db in dbs:
            db_lines.append(f"## `{db['path']}`")
            db_lines.append(
                f"- Size: `{db['size_mb']} MiB` · WAL: `{db['wal_mb']} MiB` · Mode: `{db['journal_mode']}` · "
                f"Indexes: `{db['index_count']}` · FTS: `{', '.join(db['fts_tables']) or 'none'}` · Check: `{db['quick_check']}`"
            )
            if db["warnings"]:
                db_lines.append(f"- Warnings: {'; '.join(db['warnings'])}")
            if db["tables"]:
                db_lines.extend(["", "| Table | Rows | Columns |", "| :--- | ---: | :--- |"])
                for t in db["tables"]:
                    col_list = ", ".join(t["cols"]) + (" ..." if t["total_cols"] > len(t["cols"]) else "")
                    db_lines.append(f"| `{t['name']}` | {t['rows']} | {col_list} |")
            db_lines.append("")
        atomic_write(db_map_path, "\n".join(db_lines).rstrip() + "\n", dry_run=dry_run, private=True)


def format_delta_badge(delta: dict[str, Any]) -> str:
    """Format a compact one-line header badge from compute_run_delta output."""
    parts: list[str] = []
    hs_cur = delta.get("health_cur")
    hs_d = delta.get("health_delta")
    if hs_cur is not None and hs_d is not None:
        parts.append(f"Sante {hs_cur}/100 ({hs_d:+d})")
    drift_cur = delta.get("drift_cur")
    drift_d = delta.get("drift_delta")
    if drift_cur is not None and drift_d is not None:
        parts.append(f"Drift {drift_cur} ({drift_d:+d})")
    w_d = delta.get("warnings_delta")
    if isinstance(w_d, int) and w_d != 0:
        parts.append(f"Warn {delta.get('warnings_cur', 0)} ({w_d:+d})")
    n_d = delta.get("nodes_delta")
    if isinstance(n_d, int) and n_d != 0:
        parts.append(f"Graph {n_d:+d}N")
    return " · ".join(parts)


def write_global_report(results: list[dict[str, Any]], toolchain: dict[str, Any], health_score: int, dry_run: bool) -> None:
    if not isinstance(health_score, int) or isinstance(health_score, bool):
        raise TypeError(f"health_score must be int, got {type(health_score).__name__}")
    if not dry_run and REPORT_JSON.is_file():
        try:
            prev_raw = REPORT_JSON.read_text(encoding="utf-8")
            atomic_write(PREV_REPORT_JSON, prev_raw, dry_run=False, private=True)
        except OSError:
            pass
    payload = {
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "health_score": health_score,
        "toolchain": toolchain,
        "projects": results,
    }
    atomic_write(REPORT_JSON, json.dumps(payload, indent=2, ensure_ascii=False) + "\n", dry_run=dry_run, private=True)

    g_ver = f" v{toolchain['graphify_version']}" if toolchain.get("graphify_version") else ""
    md_lines = [
        f"# Agy-Workspace-Sync Report v{VERSION} ({payload['generated_at']})",
        f"- **Score Sante Workspace:** `{health_score}/100`",
        f"- **Graphify CLI:** {'OK' if toolchain['graphify_ok'] else 'MISSING'}{g_ver} (`{toolchain.get('graphify_bin') or 'N/A'}`)"
        + (f" — _{toolchain['graphify_warning']}_" if toolchain.get("graphify_warning") else ""),
        f"- **agy-fast:** {toolchain['agy_fast_version'] or ('OK' if toolchain['agy_fast_ok'] else 'N/A')} (`{toolchain.get('agy_fast_path') or 'N/A'}`) · **Global Skills:** {toolchain['skills_count']}",
        *(
            [
                f"- **Runtime v5:** context-mode=`{(toolchain.get('context_mode') or {}).get('plugin_version') or ('OK' if (toolchain.get('context_mode') or {}).get('plugin_installed') else 'N/A')}`"
                f" (db={(toolchain.get('context_mode') or {}).get('db_size_mb', 0.0)} MiB)"
                f" · adb=`{(toolchain.get('adb_info') or {}).get('version') or 'N/A'}`"
                f" · node=`{(toolchain.get('node_info') or {}).get('version') or 'N/A'}`"
                f" (`sqlite_ok={(toolchain.get('node_info') or {}).get('sqlite_ok', False)}`)"
            ]
            if (toolchain.get("context_mode") or toolchain.get("adb_info") or toolchain.get("node_info"))
            else []
        ),
        "",
        "## Projets (Vue Forensique)",
        "",
        "| Projet | Fichiers | Graphify | Noeuds/Aretes | Mono>2k | SQLite | UI (Score) | Liens Home | Drift | Warnings |",
        "| :--- | ---: | :--- | :--- | ---: | ---: | :--- | :--- | ---: | ---: |",
    ]
    for r in results:
        g = r["graph"]
        ui_cell = f"{r['ui_files']} ({r['ui_score']})" if r["ui_score"] is not None else str(r["ui_files"])
        md_lines.append(
            f"| `{r['name']}` | {r['code_files']} | `{g['action']}` ({g['reason']}) | "
            f"{g['nodes']}/{g['edges']} | {r['monoliths_split']} | {r['dbs_count']} | {ui_cell} | "
            f"{r['linked_dirs_count']} (+{r['desktop_count']} .desktop) | {r['doc_drift_count']} | {len(r['warnings'])} |"
        )

    drift_lines: list[str] = []
    for r in results:
        for miss in (r.get("doc_drift_missing") or [])[:6]:
            drift_lines.append(f"- `{r['name']}`: `{miss}`")
    if drift_lines:
        md_lines.extend(["", "### Doc-Drift (Fuzzy Suggestions)", *drift_lines[:20]])

    imp_dirs = toolchain.get("important_dirs") or []
    if imp_dirs:
        md_lines.extend(
            [
                "",
                "## Dossiers Critiques Systeme / Utilisateur",
                "",
                "| Dossier | Statut | $PATH | Entrees | Taille | Alertes |",
                "| :--- | :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        dir_details: list[str] = []
        for d in imp_dirs:
            path_col = "OK" if d["in_path"] is True else ("MANQUANT" if d["in_path"] is False else "-")
            warns_col = "; ".join(d["warnings"]) if d["warnings"] else "RAS"
            md_lines.append(
                f"| `{d['path']}` | `{d['status']}` | {path_col} | {d['entries']} | {d['size_mb']} MiB | {warns_col} |"
            )
            for bl in d.get("broken_links") or []:
                dir_details.append(f"- Symlink casse : `{bl['path']}` -> cible morte `{bl['target']}`")
            for ij in d.get("invalid_json") or []:
                dir_details.append(f"- JSON invalide : `{ij['path']}` ({ij['error']})")
        if dir_details:
            md_lines.extend(["", "### Details exacts des alertes dossiers", *dir_details])

    md_lines.extend(
        [
            "",
            "## Toolchain, Binaires & Mises a Jour GitHub",
            "",
            "| Outil | Statut / Origine | Chemin | Local -> GitHub |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    gh_up = toolchain.get("github_updates") or {}
    for bname, binfo in (toolchain.get("binaries") or {}).items():
        gh_cell = "-"
        if bname in gh_up:
            u = gh_up[bname]
            note = " (apt/system)" if binfo["origin"] == "system" and u.get("update_state") == "update_available" else ""
            gh_cell = f"`{u.get('local') or '?'}` -> `{u.get('latest') or u.get('status')}` ({u.get('update_state')}{note})"
        md_lines.append(f"| `{bname}` | `{binfo['origin']}` | `{binfo['path'] or 'MANQUANT'}` | {gh_cell} |")
    for tname, u in gh_up.items():
        if tname not in (toolchain.get("binaries") or {}):
            md_lines.append(
                f"| `{tname}` | `plugin/skill` | `{u.get('slug')}` | `{u.get('local') or '?'}` -> `{u.get('latest') or u.get('status')}` ({u.get('update_state')}) |"
            )

    sp_map = toolchain.get("skill_packs") or {}
    if sp_map:
        md_lines.extend(
            [
                "",
                "## Packs de Skills Antigravity (Depots Officiels GitHub)",
                "",
                "| Pack | Depot Officiel | Skills | Local -> GitHub | Statut |",
                "| :--- | :--- | ---: | :--- | :--- |",
            ]
        )
        for pname, pinfo in sp_map.items():
            loc_v = str(pinfo.get("local_version") or "?")
            if pinfo.get("mode") == "local":
                ver_s = loc_v if (loc_v.startswith("v") or loc_v == "?") else f"v{loc_v}"
                ver_col = f"`{ver_s} (local)`"
            else:
                ver_col = f"`{loc_v}` -> `{pinfo.get('remote_version') or '?'}`"
            md_lines.append(
                f"| `{pname}` | `{pinfo.get('repo')}` | {pinfo.get('installed_count')}/{pinfo.get('expected_count')} | {ver_col} | `{pinfo.get('update_state')}` |"
            )
        if toolchain.get("untracked_skills"):
            md_lines.append("\n- **Skills hors packs officiels :** " + ", ".join(f"`{s}`" for s in toolchain["untracked_skills"]))

    sa = toolchain.get("skills_audit") or {}
    if sa.get("broken_symlinks") or sa.get("duplicates") or sa.get("invalid_frontmatter"):
        md_lines.extend(["", "### Alertes Skills"])
        for bs in sa.get("broken_symlinks", []):
            md_lines.append(f"- Symlink casse: `{bs}`")
        for dup in sa.get("duplicates", []):
            md_lines.append(f"- Doublon divergent: `{dup}`")
        for ifm in sa.get("invalid_frontmatter", []):
            md_lines.append(f"- Frontmatter SKILL.md invalide: `{ifm}`")
    if sa.get("symlink_aliases_count") or sa.get("mirrored_copies_count"):
        md_lines.append(
            f"\n_Note skills : {sa.get('symlink_aliases_count', 0)} alias symlink(s) et {sa.get('mirrored_copies_count', 0)} copie(s) miroir identiques ignore(es)._"
        )

    mcp = toolchain.get("mcp_audit") or {}
    if mcp:
        ag_h = mcp.get("agy_fast_health") or {}
        md_lines.extend(
            [
                "",
                "## Audit MCP & Sécurité (DLP)",
                f"- **MCP Status:** `{mcp.get('status', 'N/A')}` · **agy-fast healthy:** `{ag_h.get('healthy', 'N/A')}` · **Configs invalides/vides:** `{len(mcp.get('invalid_configs') or []) + len(mcp.get('empty_configs') or [])}` · **Commandes manquantes:** `{len(mcp.get('missing_commands') or [])}`",
            ]
        )
        for bad in list(mcp.get("empty_configs") or []) + list(mcp.get("invalid_configs") or []):
            md_lines.append(f"  - Config MCP a reparer : `{bad}`")
        for mc in (mcp.get("missing_commands") or [])[:10]:
            md_lines.append(f"  - Serveur `{mc.get('server')}`: `{mc.get('reason')}` (`{mc.get('command')}`)")

    dlp_rows: list[str] = []
    for r in results:
        sec = r.get("security") or {}
        for item in (sec.get("findings") or [])[:10]:
            dlp_rows.append(
                f"- `{r.get('name')}` `[{item.get('severity', '?')}]` `{item.get('location', '?')}` (`{item.get('rule', '?')}`) -> `{_REDACTED_MASK}`"
            )
    if dlp_rows:
        md_lines.extend(["", "### Findings DLP (strictement masqués)", *dlp_rows[:40]])
    elif any((r.get("security") or {}).get("scanned") for r in results):
        md_lines.append("\n- **DLP Projets :** `0` finding.")

    storage = toolchain.get("storage_breakdown") or {}
    if storage:
        md_lines.extend(["", "## Stockage `~/.gemini` & `~/.cargo` (Top 5)"])
        for skey in ("gemini", "cargo"):
            sinfo = storage.get(skey) or {}
            if not sinfo:
                continue
            md_lines.append(
                f"- **`~/.{skey}`:** `{sinfo.get('total_mb', 0.0)} MiB` (cleanable: `{sinfo.get('cleanable_total_mb', 0.0)} MiB`)"
            )
            for sub in (sinfo.get("top_subdirs") or [])[:5]:
                md_lines.append(f"  - `{sub.get('name')}/`: `{sub.get('size_mb', 0.0)} MiB`")
            if skey == "gemini":
                ag_l2 = sinfo.get("antigravity_l2")
                if isinstance(ag_l2, dict) and ag_l2.get("top_subdirs"):
                    md_lines.append(
                        f"  - **L2 `~/.gemini/antigravity/`:** `{ag_l2.get('total_mb', 0.0)} MiB`"
                    )
                    for l2s in (ag_l2.get("top_subdirs") or [])[:8]:
                        md_lines.append(
                            f"    - `{l2s.get('name')}/`: `{l2s.get('size_mb', 0.0)} MiB` (`{l2s.get('tag', 'protected')}`)"
                        )

    adv_rows = [r for r in results if isinstance(r.get("advisor"), dict)]
    if adv_rows:
        md_lines.extend(
            [
                "",
                "## Antigravity Optimization Advisor",
                "",
                "| Projet | Routing | Action Prioritaire | Raison |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for r in adv_rows:
            adv = r["advisor"]
            top_a = (adv.get("priority_actions") or [{}])[0].get("tag", "-")
            md_lines.append(
                f"| `{r['name']}` | `{adv.get('model_routing', '-')}` | {top_a} | {adv.get('routing_reason', '-')} |"
            )

    radar = toolchain.get("radar")
    if isinstance(radar, dict):
        r_recs = list(radar.get("recommendations") or [])
        r_st = str(radar.get("status") or "unknown").upper()
        md_lines.extend(
            [
                "",
                "## Radar GitHub (Découvertes Contextuelles)",
                f"- **Statut:** `{r_st}` · **Recommandations:** `{len(r_recs)}` · **Cache:** `{'oui' if radar.get('cached') else 'non'}`",
            ]
        )
        if radar.get("notice"):
            md_lines.append(f"- **Note:** {radar['notice']}")
        if r_recs:
            md_lines.extend(
                [
                    "",
                    "| Score | Catégorie | Stratégie | Repo | Stars | Stack Match | Description | Lien |",
                    "| ---: | :--- | :--- | :--- | ---: | :--- | :--- | :--- |",
                ]
            )
            for rec in r_recs[:15]:
                m_stack = ", ".join(rec.get("matched_stack") or []) or "-"
                strat = str(rec.get("install_strategy") or "manual")
                raw_desc = str(rec.get("mini_desc") or rec.get("description") or rec.get("description_snippet") or "")
                mdesc = " ".join(raw_desc.split()).replace("|", "\\|") or "-"
                url = str(rec.get("html_url") or "")
                link_md = f"[inspect]({url})" if url.startswith("https://github.com/") else "-"
                md_lines.append(
                    f"| `{rec.get('relevance_score', 0)}` | {rec.get('category', '-')} | `{strat}` | `{rec.get('full_name', '?')}` | "
                    f"{rec.get('stars', 0)} | {m_stack} | {mdesc} | {link_md} |"
                )

    atomic_write(REPORT_MD, "\n".join(md_lines) + "\n", dry_run=dry_run, private=True)


def print_summary(
    results: list[dict[str, Any]],
    toolchain: dict[str, Any],
    health_score: int | None,
    total_s: float,
    dry_run: bool,
    forensic: bool,
    deep_hash: bool,
    audit_tools: bool,
    toolchain_only: bool = False,
) -> None:
    tags: list[str] = []
    if toolchain_only:
        tags.append("TOOLCHAIN/MAJ")
    elif deep_hash:
        tags.append("DEEP-SHA256")
    elif forensic:
        tags.append("FORENSIC-INC")
    else:
        tags.append("FAST")
    if dry_run:
        tags.append("DRY-RUN")
    if health_score is None:
        hs_col = c("N/A (toolchain)", "36")
    else:
        hs_col = c(f"{health_score}/100", "32" if health_score >= 85 else ("33" if health_score >= 65 else "31"))
    hr_w = _term_width()
    compact = hr_w < 84
    hr = "─" * hr_w
    hr_heavy = "═" * hr_w
    banner_text = f" Agy-Workspace-Sync v{VERSION} (0-Token Ultra-Forensic Engine) [{'|'.join(tags)}]"
    print()
    print(c("╔" + "═" * (hr_w - 2) + "╗", "1;36"))
    print(c("║" + _pad_cell(_truncate_ellipsis(banner_text, hr_w - 2), hr_w - 2) + "║", "1;36"))
    print(c("╚" + "═" * (hr_w - 2) + "╝", "1;36"))

    g_ver = f" {toolchain['graphify_version']}" if toolchain.get("graphify_version") else ""
    g_status = c(f"OK{g_ver}", "32") if toolchain["graphify_ok"] else c("MANQUANT", "31")
    a_status = c(f"OK ({toolchain['agy_fast_version'] or 'active'})", "32") if toolchain["agy_fast_ok"] else c("N/A", "33")
    untracked = list(toolchain.get("untracked_skills") or [])
    if untracked:
        preview = ", ".join(untracked[:3]) + (f", +{len(untracked) - 3}" if len(untracked) > 3 else "")
        skills_str = f"{toolchain['skills_count']} " + c(f"({len(untracked)} hors pack: {preview})", "33")
    else:
        skills_str = str(toolchain["skills_count"])
    print(f"Sante     : {hs_col} | graphify={g_status} | agy-fast={a_status} | skills={skills_str}")
    sec_sum = toolchain.get("security_summary") or {}
    dlp_real = sec_sum.get("dlp_findings_total")
    if dlp_real is None:
        dlp_real = sum(int((r.get("security") or {}).get("findings_count", 0) or 0) for r in results)
    dlp_fix = sec_sum.get("test_fixture_total")
    if dlp_fix is None:
        dlp_fix = sum(int((r.get("security") or {}).get("test_fixture_count", 0) or 0) for r in results)
    dlp_real_c = c(str(dlp_real), "1;31" if dlp_real else "32")
    dlp_fix_c = c(str(dlp_fix), "36")
    print(f"Securite  : DLP reel={dlp_real_c} | test_fixture={dlp_fix_c} (exclu du score)")
    cm = toolchain.get("context_mode") or {}
    adb = toolchain.get("adb_info") or {}
    node_i = toolchain.get("node_info") or {}
    if cm or adb or node_i:
        cm_tag = (
            c(f"OK {cm.get('plugin_version') or ''}".strip() + f" ({cm.get('db_size_mb', 0.0)} MiB)", "32")
            if cm.get("plugin_installed")
            else c("N/A", "33")
        )
        adb_tag = c(adb.get("version") or "OK", "32") if adb.get("installed") else c("N/A", "33")
        nver = node_i.get("version")
        node_tag = (
            c(f"{nver}", "32") if node_i.get("sqlite_ok") else c(f"{nver or 'N/A'} (<22.5)", "33")
        )
        print(f"Runtime   : context-mode={cm_tag} | adb={adb_tag} | node={node_tag}")
    if health_score is not None:
        bd_parts = _health_breakdown_parts(results, toolchain)
        if bd_parts:
            print(c(f"  Breakdown : {health_score}/100 ({', '.join(bd_parts)})", "36"))

    if toolchain.get("graphify_warning"):
        print(c(f"  ! {toolchain['graphify_warning']}", "33"))

    imp_dirs = toolchain.get("important_dirs") or []
    dirs_ok = sum(1 for d in imp_dirs if d["status"] == "OK")
    dirs_warn = [d for d in imp_dirs if d["status"] != "OK"]
    d_col = c(f"{dirs_ok}/{len(imp_dirs)} OK", "32") if not dirs_warn else c(f"{dirs_ok}/{len(imp_dirs)} OK ({len(dirs_warn)} alerte)", "33")
    print(f"Dossiers  : {d_col} (~/.gemini, ~/.local/bin, ~/.cargo, ~/.nvm, pipx...)")
    for d in dirs_warn:
        print(c(f"  ! [{d['status']}] {d['path']} -> {', '.join(d['warnings'])}", "33" if d["status"] == "WARN" else "31"))
        for bl in (d.get("broken_links") or [])[:5]:
            print(c(f"      -> symlink casse : {bl['path']} -> {bl['target']}", "31"))
        for ij in (d.get("invalid_json") or [])[:5]:
            print(c(f"      -> JSON invalide : {ij['path']} ({ij['error']})", "33"))

    sa = toolchain.get("skills_audit") or {}
    if sa.get("broken_symlinks"):
        print(c(f"  ! {len(sa['broken_symlinks'])} symlink(s) skill casse(s)", "31"))
    if sa.get("invalid_frontmatter"):
        print(c(f"  ! {len(sa['invalid_frontmatter'])} SKILL.md frontmatter invalide(s)", "33"))
        for ifm in sa["invalid_frontmatter"][:5]:
            print(c(f"      -> {ifm}", "33"))
    if sa.get("duplicates"):
        print(c(f"  ! {len(sa['duplicates'])} doublon(s) de skill DIVERGENT(S)", "33"))
    elif sa.get("mirrored_copies_count") or sa.get("symlink_aliases_count"):
        print(
            c(
                f"  i Skills miroirs sains : {sa.get('symlink_aliases_count', 0)} symlink(s), {sa.get('mirrored_copies_count', 0)} copie(s) identique(s)",
                "36",
            )
        )

    sp_map = toolchain.get("skill_packs") or {}
    if sp_map:
        sp_bits = []
        for pname, pinfo in sp_map.items():
            cnt_s = f"{pinfo['installed_count']}/{pinfo['expected_count']}"
            ver_s = pinfo.get("local_version") or "sync?"
            sp_bits.append(f"{pname}({cnt_s} · {ver_s})")
        det_tag = c("detect.js=OK", "32") if toolchain.get("unslop_detector_ok") else c("detect.js=N/A", "33")
        print(f"Packs     : {' | '.join(sp_bits)} | unslop {det_tag}")

    gh_updates = toolchain.get("github_updates") or {}
    outdated = []
    for k, u in gh_updates.items():
        if u.get("update_state") in {"update_available", "needs_baseline_sync"}:
            orig = (toolchain.get("binaries") or {}).get(k, {}).get("origin", "")
            tag_sys = " [apt/system]" if orig == "system" else (" [init-sync]" if u.get("update_state") == "needs_baseline_sync" else "")
            outdated.append(f"{k}: {u.get('local') or '?'} -> {u.get('latest')}{tag_sys}")
    if toolchain.get("rustup_update_available"):
        outdated.append("rustup: update available")
    missing_auto = [b for b in ("uv", "fd") if (toolchain.get("binaries") or {}).get(b, {}).get("path") is None]

    if outdated:
        print(c("  [MAJ DISPONIBLE] " + " | ".join(outdated), "1;33"))
    if missing_auto:
        print(c("  [OUTILS MANQUANTS] " + ", ".join(missing_auto), "31"))
    if toolchain.get("reconciled_tools"):
        print(c("  [RECONCILED] Statuts obsoletes nettoyes : " + ", ".join(toolchain["reconciled_tools"]), "32"))
    active_holds = _active_security_holds(toolchain)
    if active_holds:
        print(c("  [SECURITY HOLD] Auto-MAJ suspendue (tag deplace/force-push) : " + ", ".join(active_holds), "1;31"))
    if toolchain.get("bg_update_launched"):
        print(
            c(
                f"  [BG-WORKER] MAJ/Installation lancee en arriere-plan ({', '.join(toolchain['bg_update_launched'])}) -> {UPDATER_LOG_PATH}",
                "1;32",
            )
        )
    elif gh_updates and not outdated and not missing_auto:
        up_ok = [f"{k}={u.get('latest')}" for k, u in gh_updates.items() if u.get("status") == "ok" and u.get("local")]
        if up_ok:
            print(c("  [UPDATES] A jour : " + ", ".join(up_ok), "32"))

    active_outs = _active_bg_outcomes(toolchain)
    if active_outs:
        lbu = toolchain.get("last_bg_update") or {}
        summary_u = ", ".join(f"{o['tool']}:{o['status']}" for o in active_outs)
        print(c(f"  [DERNIERE MAJ BG {str(lbu.get('completed_at', ''))[:16]}] {summary_u}", "36"))
        for o in active_outs:
            if o.get("status") in {"failed", "security_hold"} and o.get("detail"):
                detail_w = max(20, hr_w - len(str(o["tool"])) - 12)
                print(c(f"      -> {o['tool']}: {_truncate_ellipsis(str(o['detail']), detail_w)}", "31"))

    hr_w = _term_width()
    compact = hr_w < 84
    hr = "─" * hr_w
    if audit_tools:
        print("\n" + hr)
        if compact:
            st_w = 7
            sz_w = 11
            dir_w = max(18, min(30, hr_w - st_w - sz_w - 12))
            notes_w = max(8, hr_w - dir_w - st_w - sz_w - 1)
            print(
                _pad_cell("DOSSIER CRITIQUE", dir_w)
                + _pad_cell("STATUT", st_w)
                + _pad_cell("TAILLE", sz_w) + " "
                + "NOTES"
            )
            print(hr)
            for d in imp_dirs:
                st_raw = _truncate_ellipsis(str(d["status"]), st_w - 1)
                st_c = c(st_raw, "32" if d["status"] == "OK" else ("33" if d["status"] == "WARN" else "31"))
                notes = "; ".join(d["warnings"]) if d["warnings"] else "RAS"
                print(
                    _pad_cell(_truncate_ellipsis(d["path"], dir_w - 1), dir_w)
                    + _pad_cell(st_c, st_w)
                    + _pad_cell(_truncate_ellipsis(f"{d['size_mb']} MiB", sz_w - 1), sz_w) + " "
                    + _truncate_ellipsis(notes, notes_w)
                )
        else:
            dir_w = max(24, min(44, hr_w - 58))
            notes_w = max(10, hr_w - dir_w - 36)
            print(
                _pad_cell("DOSSIER CRITIQUE", dir_w)
                + _pad_cell("STATUT", 8)
                + _pad_cell("$PATH", 8)
                + _pad_cell("ENTREES", 8)
                + _pad_cell("TAILLE", 11) + " "
                + "NOTES"
            )
            print(hr)
            for d in imp_dirs:
                st_c = c(d["status"], "32" if d["status"] == "OK" else ("33" if d["status"] == "WARN" else "31"))
                p_str = "OK" if d["in_path"] is True else ("ABSENT" if d["in_path"] is False else "-")
                notes = "; ".join(d["warnings"]) if d["warnings"] else "RAS"
                print(
                    _pad_cell(_truncate_ellipsis(d["path"], dir_w - 1), dir_w)
                    + _pad_cell(st_c, 8)
                    + _pad_cell(p_str, 8)
                    + _pad_cell(str(d["entries"]), 8)
                    + _pad_cell(f"{d['size_mb']} MiB", 11) + " "
                    + _truncate_ellipsis(notes, notes_w)
                )

        if sp_map:
            print("\n" + hr)
            if compact:
                pk_w = 16
                sk_w = 8
                st_w = 12
                vg_w = max(14, hr_w - pk_w - sk_w - st_w)
                print(
                    _pad_cell("PACK SKILL", pk_w)
                    + _pad_cell("SKILLS", sk_w)
                    + _pad_cell("LOCAL -> GITHUB", vg_w)
                    + "STATUT"
                )
                print(hr)
                for pname, pinfo in sp_map.items():
                    sk_c = f"{pinfo['installed_count']}/{pinfo['expected_count']}"
                    loc_v = str(pinfo.get("local_version") or "?")
                    if pinfo.get("mode") == "local":
                        ver_s = loc_v if (loc_v.startswith("v") or loc_v == "?") else f"v{loc_v}"
                        vg = f"{ver_s} (local)"
                    else:
                        vg = f"{loc_v} -> {pinfo.get('remote_version') or '?'}"
                    st = str(pinfo.get("update_state", "?"))
                    st_disp = _truncate_ellipsis(st, st_w)
                    st_c = c(
                        st_disp,
                        "32"
                        if st in {"up_to_date", "installed", "tracked"}
                        else ("33" if st in {"update_available", "needs_baseline_sync"} else "36"),
                    )
                    print(
                        _pad_cell(_truncate_ellipsis(pname, pk_w - 1), pk_w)
                        + _pad_cell(sk_c, sk_w)
                        + _pad_cell(_truncate_ellipsis(vg, vg_w - 1), vg_w)
                        + st_c
                    )
            else:
                pk_w = 18
                st_w = 14
                repo_w = max(20, min(32, hr_w - 64))
                vg_w = max(15, min(24, hr_w - pk_w - repo_w - 9 - st_w))
                print(
                    _pad_cell("PACK SKILL", pk_w)
                    + _pad_cell("DEPOT GITHUB", repo_w)
                    + _pad_cell("SKILLS", 9)
                    + _pad_cell("LOCAL -> GITHUB", vg_w)
                    + "STATUT"
                )
                print(hr)
                for pname, pinfo in sp_map.items():
                    sk_c = f"{pinfo['installed_count']}/{pinfo['expected_count']}"
                    loc_v = str(pinfo.get("local_version") or "?")
                    if pinfo.get("mode") == "local":
                        ver_s = loc_v if (loc_v.startswith("v") or loc_v == "?") else f"v{loc_v}"
                        vg = f"{ver_s} (local)"
                    else:
                        vg = f"{loc_v} -> {pinfo.get('remote_version') or '?'}"
                    st = str(pinfo.get("update_state", "?"))
                    st_disp = _truncate_ellipsis(st, st_w)
                    st_c = c(
                        st_disp,
                        "32"
                        if st in {"up_to_date", "installed", "tracked"}
                        else ("33" if st in {"update_available", "needs_baseline_sync"} else "36"),
                    )
                    print(
                        _pad_cell(_truncate_ellipsis(pname, pk_w - 1), pk_w)
                        + _pad_cell(_truncate_ellipsis(pinfo["repo"], repo_w - 1), repo_w)
                        + _pad_cell(sk_c, 9)
                        + _pad_cell(_truncate_ellipsis(vg, vg_w - 1), vg_w)
                        + st_c
                    )

        print("\n" + hr)
        if compact:
            b_w = 13
            o_w = 10
            p_w = max(20, hr_w - b_w - o_w)
            print(_pad_cell("BINAIRE", b_w) + _pad_cell("ORIGINE", o_w) + "CHEMIN")
            print(hr)
            for bname, binfo in (toolchain.get("binaries") or {}).items():
                orig_raw = _truncate_ellipsis(str(binfo["origin"]), o_w - 1)
                orig = c(orig_raw, "32" if binfo["path"] else "31")
                print(
                    _pad_cell(_truncate_ellipsis(bname, b_w - 1), b_w)
                    + _pad_cell(orig, o_w)
                    + _truncate_ellipsis(binfo["path"] or "MANQUANT", p_w)
                )
        else:
            b_w = 14
            o_w = 12
            bin_path_w = max(24, min(42, hr_w - 48))
            res_w = max(12, hr_w - b_w - o_w - bin_path_w)
            print(_pad_cell("BINAIRE", b_w) + _pad_cell("ORIGINE", o_w) + _pad_cell("CHEMIN", bin_path_w) + "CIBLE RESOLUE")
            print(hr)
            for bname, binfo in (toolchain.get("binaries") or {}).items():
                orig = c(binfo["origin"], "32" if binfo["path"] else "31")
                print(
                    _pad_cell(_truncate_ellipsis(bname, b_w - 1), b_w)
                    + _pad_cell(orig, o_w)
                    + _pad_cell(_truncate_ellipsis(binfo["path"] or "MANQUANT", bin_path_w - 1), bin_path_w)
                    + _truncate_ellipsis(binfo["resolved"] or "-", res_w)
                )

    if toolchain_only:
        print(hr_heavy)
        print(f"Termine en {total_s:.2f}s · mode toolchain/MAJ uniquement (last_report preserve)")
        return

    print(hr)
    if compact:
        g_w, ne_w, mono_w, db_w, ui_w, dlp_w, warn_w, time_w = 7, 10, 5, 3, 7, 6, 5, 5
        home_w = drft_w = 0
        name_w = max(12, min(28, hr_w - 48))
        print(
            _pad_cell("PROJET", name_w)
            + _pad_cell("GRAPH", g_w)
            + _pad_cell("N/E", ne_w)
            + _pad_cell("MONO", mono_w)
            + _pad_cell("DB", db_w)
            + _pad_cell("UI(SC)", ui_w)
            + _pad_cell("DLP", dlp_w)
            + _pad_cell("WARN", warn_w)
            + "TIME"
        )
    else:
        g_w = 11 if hr_w >= 96 else 9
        ne_w = 14 if hr_w >= 96 else 12
        mono_w, db_w, ui_w, dlp_w, home_w, drft_w, warn_w, time_w = 5, 3, 9, 7, 5, 5, 5, 6
        fixed_w = g_w + ne_w + mono_w + db_w + ui_w + dlp_w + home_w + drft_w + warn_w + time_w
        name_w = max(14, min(30, hr_w - fixed_w))
        print(
            _pad_cell("PROJET", name_w)
            + _pad_cell("GRAPHIFY", g_w)
            + _pad_cell("NODES/EDGES", ne_w)
            + _pad_cell("MONO", mono_w)
            + _pad_cell("DB", db_w)
            + _pad_cell("UI(SC)", ui_w)
            + _pad_cell("DLP", dlp_w)
            + _pad_cell("HOME", home_w)
            + _pad_cell("DRFT", drft_w)
            + _pad_cell("WARN", warn_w)
            + "TIME"
        )
    print(hr)
    total_warns = 0
    for r in results:
        g = r["graph"]
        act = g["action"].upper()
        act_disp = _truncate_ellipsis(act, g_w - 1)
        act_col = c(act_disp, "32") if act in {"UPDATE", "INIT"} else (c(act_disp, "36") if act == "SKIP" else c(act_disp, "31"))

        nodes_edges = f"{g['nodes']}/{g['edges']}"
        mono_s = str(r["monoliths_split"])
        mono_col = c(mono_s, "31") if r["monoliths_split"] > 0 else "0"

        ui_raw = f"{r['ui_files']}({r['ui_score']})" if r["ui_score"] is not None else str(r["ui_files"])
        sec_r = r.get("security") or {}
        r_real = int(sec_r.get("findings_count", 0) or 0)
        r_fix = int(sec_r.get("test_fixture_count", 0) or 0)
        if r_real > 0:
            dlp_col = c(_truncate_ellipsis(str(r_real), dlp_w - 1), "1;31")
        elif r_fix > 0:
            dlp_col = c(_truncate_ellipsis(f"0/{r_fix}f", dlp_w - 1), "36")
        else:
            dlp_col = c("0", "32")
        wcnt = len(r["warnings"])
        total_warns += wcnt
        wstr = c(str(wcnt), "33") if wcnt > 0 else c("0", "32")
        dstr = c(str(r["doc_drift_count"]), "33") if r["doc_drift_count"] > 0 else "0"

        row_parts = (
            _pad_cell(_truncate_ellipsis(r["name"], name_w - 1), name_w)
            + _pad_cell(act_col, g_w)
            + _pad_cell(_truncate_ellipsis(nodes_edges, ne_w - 1), ne_w)
            + _pad_cell(mono_col, mono_w)
            + _pad_cell(str(r["dbs_count"]), db_w)
            + _pad_cell(_truncate_ellipsis(ui_raw, ui_w - 1), ui_w)
            + _pad_cell(dlp_col, dlp_w)
        )
        if not compact:
            row_parts += _pad_cell(str(r["linked_dirs_count"]), home_w) + _pad_cell(dstr, drft_w)
        time_s = _truncate_ellipsis(f"{r['elapsed_s']:.1f}s", time_w) if compact else f"{r['elapsed_s']:.2f}s"
        print(row_parts + _pad_cell(wstr, warn_w) + time_s)
        for w in r["warnings"]:
            print(c(f"    -> {_truncate_ellipsis(str(w), hr_w - 8)}", "33"))
    print(hr)
    radar = toolchain.get("radar")
    if isinstance(radar, dict):
        r_recs = list(radar.get("recommendations") or [])
        r_st = str(radar.get("status") or "unknown").upper()
        print(c(f"RADAR GITHUB (Decouvertes Contextuelles · {r_st} · {len(r_recs)} repo(s) · lecture seule)", "1;36"))
        if radar.get("notice"):
            print(c(f"  Note: {_truncate_ellipsis(str(radar['notice']), hr_w - 8)}", "33"))
        for rec in r_recs[:8]:
            stack = ", ".join(rec.get("matched_stack") or []) or "-"
            strat = str(rec.get("install_strategy") or "manual")
            url = str(rec.get("html_url") or "").strip()
            line_r = (
                f"  - [{rec.get('relevance_score', 0):>3}] {rec.get('category', '-')} [{strat}]: "
                f"{rec.get('full_name', '?')} ({rec.get('stars', 0)}*) [{stack}]"
            )
            if url and _visible_len(line_r) + len(url) + 4 <= hr_w:
                print(f"{line_r} -> {url}")
            else:
                print(_truncate_ellipsis(line_r, hr_w))
                if url:
                    print(c(f"      {_truncate_ellipsis(url, max(20, hr_w - 6))}", "36"))
            mdesc = str(rec.get("mini_desc") or rec.get("description_snippet") or rec.get("description") or "").strip()
            if mdesc:
                for wline in textwrap.wrap(mdesc, width=max(40, hr_w - 6), break_long_words=False, break_on_hyphens=False):
                    print(c(f"      {wline}", "2"))
        print(hr)
    print(hr_heavy)
    print(
        _truncate_ellipsis(
            f"Termine en {total_s:.2f}s · {len(results)} projet(s) · {total_warns} avertissement(s) · Rapport: {REPORT_MD}",
            hr_w,
        )
    )


__all__ = [
    "DASHBOARD_HTML",
    "PREV_REPORT_JSON",
    "_active_bg_outcomes",
    "_active_security_holds",
    "_pad_cell",
    "_term_width",
    "_truncate_ellipsis",
    "_visible_len",
    "build_antigravity_prompt",
    "compute_run_delta",
    "compute_workspace_health_score",
    "format_delta_badge",
    "load_report_json",
    "notify_desktop",
    "print_summary",
    "write_global_report",
    "write_html_dashboard",
    "write_repo_and_forensic_maps",
]
