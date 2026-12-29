"""agy_sync.forensics — Single-pass multi-language forensics, UI/UX, Git, SQLite & skill router."""
from __future__ import annotations

import ast
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import (
    HOME,
    RE_ANDROID_COMP,
    RE_JS_EXPORT,
    RE_JS_IMPORT,
    RE_JS_ROUTE,
    RE_JS_XSS,
    RE_JVM_IMPORT,
    RE_JVM_TYPE,
    RE_KT_COMPOSABLE,
    RE_KT_FUN,
    RE_PONYTAIL_DEBT,
    RE_PY_UI_LIB,
    RE_RS_MOD,
    RE_RS_PUB_FN,
    RE_RS_PUB_TYPE,
    RE_RS_ROUTE,
    RE_RS_UI,
    RE_RS_UNSAFE,
    RE_RS_UNWRAP,
    RE_RS_USE,
    RE_SH_FUNC,
    RE_SH_SMELL,
    RE_SH_STRICT,
    RE_TODO,
    RE_UI_ARIA,
    RE_UI_CSS_VAR_DEF,
    RE_UI_CSS_VAR_USE,
    RE_UI_HEX_COLOR,
    RE_UI_IMG_TAG,
    RE_UI_IMPORTANT,
    RE_UI_INLINE_HANDLER,
    RE_UI_INLINE_STYLE,
    RE_UI_MEDIA,
    RE_UI_ROLE,
    RE_UI_THEME,
    RE_UNSLOP_FINDING,
    RE_UNSLOP_TOTAL,
    UI_WEB_EXTS,
    run_cmd,
)
from .platform_compat import is_file_locked_os
from .security import scan_project_security


def analyze_file_forensics(rel_path: str, ext: str, text: str) -> dict[str, Any]:
    todos = len(RE_TODO.findall(text))
    ponytail_debt = [m.strip()[:100] for m in RE_PONYTAIL_DEBT.findall(text)[:8]]
    imports: list[str] = []
    symbols: list[str] = []
    routes: list[str] = []
    smells: list[str] = []
    ui_frameworks: list[str] = []
    classes_count = 0
    funcs_count = 0
    ui: dict[str, int] = {}

    if ext == ".py":
        py_ui = sorted(set(RE_PY_UI_LIB.findall(text)))
        if py_ui:
            ui_frameworks.extend(py_ui[:4])
        try:
            tree = ast.parse(text, filename=rel_path)
            imp_set: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imp_set.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        imp_set.add(node.module.split(".")[0])
                    elif node.level > 0:
                        for alias in node.names:
                            imp_set.add(f".{alias.name}")
                elif isinstance(node, ast.ClassDef):
                    classes_count += 1
                    if not node.name.startswith("_"):
                        symbols.append(f"class:{node.name}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs_count += 1
                    if not node.name.startswith("_"):
                        symbols.append(f"def:{node.name}")
                    for dec in node.decorator_list:
                        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                            if dec.func.attr in {"get", "post", "put", "delete", "patch", "route", "websocket"}:
                                arg0 = dec.args[0] if dec.args else None
                                route_val = arg0.value if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) else "?"
                                routes.append(f"{dec.func.attr.upper()} {route_val}")
                elif isinstance(node, ast.ExceptHandler) and node.type is None:
                    smells.append("bare_except")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                        smells.append(f"py_{node.func.id}")
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            smells.append("subprocess_shell_true")
            imports = sorted(imp_set)[:35]
        except SyntaxError:
            smells.append("syntax_error")

    elif ext == ".rs":
        imp_set = set(RE_RS_USE.findall(text)) | set(RE_RS_MOD.findall(text))
        imports = sorted(imp_set)[:35]
        pub_fns = RE_RS_PUB_FN.findall(text)
        pub_types = RE_RS_PUB_TYPE.findall(text)
        funcs_count = len(pub_fns)
        classes_count = len(pub_types)
        symbols = [f"type:{t}" for t in pub_types[:15]] + [f"fn:{f}" for f in pub_fns[:20]]
        rs_routes = list(RE_RS_ROUTE.finditer(text))
        if rs_routes:
            routes.extend(f"rust_cmd:{m.group(0)}" for m in rs_routes[:10])
        unsafe_hits = len(RE_RS_UNSAFE.findall(text))
        if unsafe_hits:
            smells.append(f"rust_unsafe({unsafe_hits})")
        unwraps = len(RE_RS_UNWRAP.findall(text))
        if unwraps >= 5:
            smells.append(f"rust_unwrap({unwraps})")
        rs_ui = sorted(set(RE_RS_UI.findall(text)))
        if rs_ui:
            ui_frameworks.extend(rs_ui[:4])

    elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte"}:
        raw_imps = RE_JS_IMPORT.findall(text)
        imports = sorted({imp.split("/")[0] if not imp.startswith(".") else imp for imp in raw_imps})[:35]
        exps = RE_JS_EXPORT.findall(text)
        funcs_count = len(exps)
        symbols = [f"export:{e}" for e in exps[:25]]
        routes = [f"JS {r}" for r in RE_JS_ROUTE.findall(text)[:10]]
        xss_hits = len(RE_JS_XSS.findall(text))
        if xss_hits:
            smells.append(f"js_xss_eval({xss_hits})")

    elif ext in {".kt", ".kts", ".java"}:
        raw_imps = RE_JVM_IMPORT.findall(text)
        imports = sorted({".".join(i.split(".")[:3]) for i in raw_imps})[:35]
        types = RE_JVM_TYPE.findall(text)
        funs = RE_KT_FUN.findall(text) if ext in {".kt", ".kts"} else []
        classes_count = len(types)
        funcs_count = len(funs)
        symbols = [f"type:{t}" for t in types[:15]] + [f"fun:{f}" for f in funs[:15]]
        composables = len(RE_KT_COMPOSABLE.findall(text))
        if composables:
            ui_frameworks.append(f"Compose({composables})")
            ui["composables"] = composables
        comps = sorted(set(RE_ANDROID_COMP.findall(text)))
        if comps:
            routes.extend(f"android:{c_name}" for c_name in comps[:5])

    elif ext in {".sh", ".bash"}:
        fns = RE_SH_FUNC.findall(text)
        funcs_count = len(fns)
        symbols = [f"sh:{f}" for f in fns[:20]]
        if not RE_SH_STRICT.search(text) and len(text) > 150:
            smells.append("sh_no_strict_mode")
        if RE_SH_SMELL.search(text):
            smells.append("sh_risky_cmd")

    elif ext == ".xml" and ("/layout/" in f"/{rel_path}" or "xmlns:android" in text):
        ui_frameworks.append("AndroidXML")
        ui["xml_layouts"] = 1

    if ext in UI_WEB_EXTS:
        missing_alt = sum(1 for img_tag in RE_UI_IMG_TAG.findall(text) if "alt=" not in img_tag.lower())
        ui.update(
            {
                "web_ui_file": 1,
                "inline_styles": len(RE_UI_INLINE_STYLE.findall(text)),
                "important_css": len(RE_UI_IMPORTANT.findall(text)),
                "aria_attrs": len(RE_UI_ARIA.findall(text)),
                "role_attrs": len(RE_UI_ROLE.findall(text)),
                "media_queries": len(RE_UI_MEDIA.findall(text)),
                "css_vars": len(RE_UI_CSS_VAR_DEF.findall(text)) + len(RE_UI_CSS_VAR_USE.findall(text)),
                "hardcoded_colors": len(RE_UI_HEX_COLOR.findall(text)),
                "missing_alt": missing_alt,
                "inline_handlers": len(RE_UI_INLINE_HANDLER.findall(text)),
                "theme_support": 1 if RE_UI_THEME.search(text) else 0,
            }
        )

    return {
        "todos": todos,
        "ponytail_debt": ponytail_debt,
        "imports": imports,
        "symbols": symbols[:25],
        "routes": routes[:12],
        "smells": sorted(set(smells))[:10],
        "ui_fw": sorted(set(ui_frameworks))[:4],
        "classes": classes_count,
        "funcs": funcs_count,
        "ui": ui,
    }


def compute_ui_score(ui_totals: dict[str, int]) -> int | None:
    if ui_totals.get("files", 0) == 0:
        return None
    score = 100
    score -= min(25, ui_totals.get("missing_alt", 0) * 5)
    score -= min(20, ui_totals.get("inline_handlers", 0) * 2)
    score -= min(15, ui_totals.get("important_css", 0))
    score -= min(15, ui_totals.get("inline_styles", 0) // 2)
    if ui_totals.get("hardcoded_colors", 0) > 25 and ui_totals.get("css_vars", 0) == 0:
        score -= 10
    if ui_totals.get("files", 0) >= 3 and ui_totals.get("media_queries", 0) == 0:
        score -= 8
    if ui_totals.get("files", 0) >= 3 and ui_totals.get("aria_attrs", 0) == 0:
        score -= 7
    if ui_totals.get("theme_support", 0) > 0:
        score = min(100, score + 3)
    return max(0, min(100, score))


def inspect_git_forensics(proj: Path) -> dict[str, Any]:
    info: dict[str, Any] = {
        "is_git": False,
        "branch": None,
        "dirty_count": 0,
        "untracked_count": 0,
        "last_commit": None,
    }
    if not (proj / ".git").exists() or shutil.which("git") is None:
        return info
    info["is_git"] = True
    rc, out, _ = run_cmd(["git", "status", "--porcelain=v1", "-b"], cwd=proj, timeout_s=8)
    if rc == 0:
        for line in out.splitlines():
            if line.startswith("## "):
                info["branch"] = line[3:].strip()[:60]
            elif line.startswith("?? "):
                info["untracked_count"] += 1
            elif line.strip():
                info["dirty_count"] += 1
    rc2, out2, _ = run_cmd(["git", "log", "-1", "--format=%h | %cs | %s"], cwd=proj, timeout_s=8)
    if rc2 == 0 and out2.strip():
        info["last_commit"] = out2.strip()[:100]
    return info


def is_file_in_use(path: Path) -> bool:
    return is_file_locked_os(path)


def _quote_sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def inspect_sqlite_db(db_path: Path, maintain: bool, wal_bloat_mb: int, dry_run: bool) -> dict[str, Any]:
    info: dict[str, Any] = {
        "path": str(db_path),
        "size_mb": 0.0,
        "wal_mb": 0.0,
        "journal_mode": "unknown",
        "quick_check": "skipped",
        "tables": [],
        "fts_tables": [],
        "index_count": 0,
        "warnings": [],
        "maintained": False,
    }
    try:
        info["size_mb"] = round(db_path.stat().st_size / (1024 * 1024), 2)
        wal_path = Path(f"{db_path}-wal")
        if wal_path.is_file():
            info["wal_mb"] = round(wal_path.stat().st_size / (1024 * 1024), 2)
            if info["wal_mb"] >= wal_bloat_mb:
                info["warnings"].append(f"WAL volumineux ({info['wal_mb']} MiB)")
    except OSError as exc:
        info["warnings"].append(f"stat error: {exc}")
        return info

    uri = f"file:{quote(str(db_path))}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        try:
            cur = conn.cursor()
            jm = cur.execute("PRAGMA journal_mode;").fetchone()
            info["journal_mode"] = str(jm[0]).upper() if jm else "unknown"
            qc = cur.execute("PRAGMA quick_check(1);").fetchone()
            qc_val = str(qc[0]) if qc else "unknown"
            info["quick_check"] = qc_val
            if qc_val.lower() != "ok":
                info["warnings"].append(f"quick_check={qc_val}")
            idx_row = cur.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND sql IS NOT NULL;"
            ).fetchone()
            info["index_count"] = int(idx_row[0]) if idx_row else 0
            rows = cur.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
            ).fetchall()
            fts_shadows: set[str] = set()
            for tname, tsql in rows:
                sql_l = (tsql or "").lower()
                if "using fts5" in sql_l or "using fts4" in sql_l:
                    info["fts_tables"].append(tname)
                    for suffix in ("_data", "_idx", "_content", "_docsize", "_config"):
                        fts_shadows.add(f"{tname}{suffix}")
            for tname, _ in rows:
                if tname in fts_shadows or tname in info["fts_tables"]:
                    continue
                q_tname = _quote_sql_ident(tname)
                cols = [r[1] for r in cur.execute(f"PRAGMA table_info({q_tname});").fetchall()]
                try:
                    cnt = cur.execute(f"SELECT COUNT(*) FROM {q_tname};").fetchone()[0]
                except sqlite3.Error:
                    cnt = -1
                info["tables"].append({"name": tname, "rows": int(cnt), "cols": cols[:14], "total_cols": len(cols)})
        finally:
            conn.close()
    except sqlite3.Error as exc:
        info["warnings"].append(f"ro inspect failed: {exc}")
        return info

    if maintain and not dry_run:
        if is_file_in_use(db_path):
            info["warnings"].append("maintenance ignoree (base ouverte par un processus actif)")
        else:
            try:
                wconn = sqlite3.connect(str(db_path), timeout=3.0)
                try:
                    wconn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                    wconn.execute("PRAGMA optimize;")
                    wconn.commit()
                    info["maintained"] = True
                finally:
                    wconn.close()
            except sqlite3.Error as exc:
                info["warnings"].append(f"maintenance error: {exc}")
    return info


def find_unslop_detector() -> Path | None:
    """Locate local zero-LLM scripts/detect.js from unslop-anything."""
    candidates = (
        HOME / ".gemini" / "antigravity" / "skills" / "unslop-anything" / "scripts" / "detect.js",
        HOME / ".gemini" / "config" / "skills" / "unslop-anything" / "scripts" / "detect.js",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def run_unslop_detector(
    proj: Path,
    timeout_s: float = 12.0,
    detector_path: Path | None = None,
) -> dict[str, Any]:
    """Run local deterministic unslop-anything/scripts/detect.js (0 LLM tokens)."""
    res: dict[str, Any] = {
        "ran": False,
        "available": False,
        "findings_count": 0,
        "sample": [],
        "error": None,
    }
    det = detector_path if detector_path is not None else find_unslop_detector()
    node_bin = shutil.which("node")
    if not (det and node_bin):
        return res
    res["available"] = True
    rc, out, err = run_cmd([node_bin, str(det), "."], cwd=proj, timeout_s=timeout_s)
    res["ran"] = True
    combined = (out or "").strip()
    if rc not in {0, 1, 2} and err.strip():
        res["error"] = err.strip().splitlines()[-1][:140]
        return res
    finding_lines: list[str] = []
    for line in combined.splitlines():
        s = line.strip()
        if not s:
            continue
        if RE_UNSLOP_FINDING.search(s):
            if not s.lower().startswith(("total", "summary", "scanned", "checked")):
                finding_lines.append(s[:140])
    m_tot = RE_UNSLOP_TOTAL.search(combined)
    res["findings_count"] = int(m_tot.group(1)) if m_tot else len(finding_lines)
    res["sample"] = finding_lines[:12]
    return res


def get_installed_skill_names_fast() -> set[str]:
    names: set[str] = set()
    for base in (HOME / ".gemini" / "antigravity" / "skills", HOME / ".gemini" / "config" / "skills"):
        if not base.is_dir():
            continue
        try:
            with os.scandir(base) as it:
                for e in it:
                    if not e.name.startswith(".") and (e.is_dir() or (e.is_symlink() and Path(e.path).is_dir())):
                        names.add(e.name)
        except OSError:
            continue
    return names


def run_project_security_audit(proj: Path) -> dict[str, Any]:
    """Run 0-token DLP & hygiene scan on proj (strictly redacted)."""
    return scan_project_security(proj)


def recommend_skills_for_project(
    tree: dict[str, Any],
    graph: dict[str, Any],
    agent_audit: dict[str, Any],
    installed_skills: set[str],
    unslop_res: dict[str, Any] | None = None,
    security_res: dict[str, Any] | None = None,
) -> list[tuple[str, str]]:
    """Route installed Antigravity skills using pre-computed installed_skills set."""
    recs: list[tuple[str, str]] = []

    def _add(skill_name: str, cmd_or_name: str, reason: str) -> None:
        if skill_name in installed_skills and all(r[0] != cmd_or_name for r in recs):
            recs.append((cmd_or_name, reason))

    ui_score = tree.get("ui_score")
    ui_totals = tree.get("ui_totals") or {}
    ui_files = ui_totals.get("files", 0)
    unslop_cnt = int((unslop_res or {}).get("findings_count", 0))
    if (ui_score is not None and ui_score < 85) or unslop_cnt > 0 or ui_totals.get("composables", 0) > 0:
        reason_ui = f"UI score {ui_score}/100" if ui_score is not None else "UI/Compose"
        if unslop_cnt > 0:
            reason_ui += f", {unslop_cnt} detect.js finding(s)"
        _add("unslop-anything", "/unslop-anything", reason_ui)
        if ui_files > 0:
            _add("frontend-ui-engineering", "frontend-ui-engineering", f"{ui_files} fichiers UI")
        if ui_totals.get("missing_alt", 0) > 0 or (ui_files >= 3 and ui_totals.get("aria_attrs", 0) == 0):
            _add("accessibility-engineering", "accessibility-engineering", "lacunes A11y/ARIA/alt")

    if tree.get("monoliths_split"):
        _add("ponytail-audit", "/ponytail-audit", f"{len(tree['monoliths_split'])} monolithe(s) >2000L")
        _add("code-simplification", "code-simplification", "decoupage/simplification prioritaire")

    code_stats = tree.get("code_stats") or {}
    if code_stats.get("ponytail_debt", 0) > 0:
        _add("ponytail-debt", "/ponytail-debt", f"{code_stats['ponytail_debt']} marqueur(s) shortcut:/ponytail:")

    if graph.get("cycles") or graph.get("nodes", 0) >= 5000:
        _add("graphify", "/graphify", f"{graph.get('nodes', 0)} noeuds, {len(graph.get('cycles') or [])} cycle(s)")
        _add("context-engineering", "context-engineering", "gros graphe multi-couches")

    sec_smells = [
        k for k in (tree.get("smells_freq") or {})
        if any(tok in k for tok in ("eval", "exec", "shell_true", "xss", "unsafe", "risky"))
    ]
    if sec_smells:
        _add("security-and-hardening", "security-and-hardening", f"signaux statiques ({', '.join(sec_smells[:3])})")
        _add("doubt-driven-development", "doubt-driven-development", "verification adversariale recommandee")

    if code_stats.get("routes", 0) >= 3:
        _add("api-and-interface-design", "api-and-interface-design", f"{code_stats['routes']} routes/endpoints")

    sec_findings = int((security_res or {}).get("findings_count", 0))
    if sec_findings > 0:
        _add("security-and-hardening", "security-and-hardening", f"{sec_findings} finding(s) DLP/hygiene")
        _add("doubt-driven-development", "doubt-driven-development", "audit DLP/securite requis")

    if agent_audit.get("doc_drift_missing"):
        _add("documentation-and-adrs", "documentation-and-adrs", f"{len(agent_audit['doc_drift_missing'])} ref(s) cassee(s)")

    return recs[:6]


def advise_project_optimization(
    proj_name: str,
    metrics: dict[str, Any],
    graph: dict[str, Any] | None = None,
    agent_audit: dict[str, Any] | None = None,
    security_res: dict[str, Any] | None = None,
    handoff_lines: int | None = None,
) -> dict[str, Any]:
    """Antigravity optimization advisor accepting either a raw tree dict or process_project result."""
    g_info = graph if isinstance(graph, dict) else (metrics.get("graph") or {})
    sec_info = security_res if isinstance(security_res, dict) else (metrics.get("security") or {})
    audit_info = agent_audit if isinstance(agent_audit, dict) else {}

    code_files = int(metrics.get("code_files", metrics.get("code_file_count", 0)) or 0)
    nodes = int(g_info.get("nodes", 0) or 0)
    raw_cycles = g_info.get("cycles", 0)
    cycles_cnt = len(raw_cycles) if isinstance(raw_cycles, list) else int(raw_cycles or 0)
    raw_split = metrics.get("monoliths_split", 0)
    monoliths_split_cnt = len(raw_split) if isinstance(raw_split, list) else int(raw_split or 0)
    raw_warn = metrics.get("monoliths_warn", 0)
    monoliths_warn_cnt = len(raw_warn) if isinstance(raw_warn, list) else int(raw_warn or 0)
    internal_edges = int(metrics.get("internal_edges", metrics.get("internal_edges_count", 0)) or 0)
    ui_score = metrics.get("ui_score")
    raw_drift = audit_info.get("doc_drift_missing")
    if isinstance(raw_drift, list):
        doc_drift_cnt = len(raw_drift)
    elif isinstance(metrics.get("doc_drift_missing"), list):
        doc_drift_cnt = len(metrics["doc_drift_missing"])
    else:
        doc_drift_cnt = int(metrics.get("doc_drift_count", 0) or 0)
    top_dirs = metrics.get("top_dirs") or {}
    active_modules = (
        sum(1 for k, v in top_dirs.items() if str(k) not in {"", "."} and int(v or 0) >= 3)
        if isinstance(top_dirs, dict)
        else 0
    )
    dlp_total = int(sec_info.get("findings_count", 0) or 0)
    dlp_critical = int(sec_info.get("critical_count", 0) or 0)
    warnings_list = [str(w) for w in (metrics.get("warnings") or [])]

    h_lines = handoff_lines if handoff_lines is not None else audit_info.get("handoff_lines")
    handoff_warning = any("HANDOFF.md depasse 80 lignes" in w for w in warnings_list)
    needs_handoff_compact = bool((isinstance(h_lines, int) and h_lines > 80) or handoff_warning)

    reasons: list[str] = []
    if dlp_critical >= 1:
        reasons.append(f"{dlp_critical} finding(s) DLP critique(s)")
    if monoliths_split_cnt >= 1:
        reasons.append(f"{monoliths_split_cnt} monolithe(s) >2000L")
    if cycles_cnt >= 1:
        reasons.append(f"{cycles_cnt} cycle(s) graphify")
    if code_files > 100:
        reasons.append(f"{code_files} fichiers code")
    if active_modules >= 4:
        reasons.append(f"{active_modules} modules actifs")
    if internal_edges >= 150:
        reasons.append(f"{internal_edges} aretes internes")
    if nodes >= 2500:
        reasons.append(f"{nodes} noeuds graphify")

    if reasons:
        model_routing = "ORCHESTRATOR (Neon High + Helium Med)"
        routing_reason = ", ".join(reasons)
    else:
        model_routing = "DIRECT (Helium Med)"
        routing_reason = f"perimetre cible ({code_files} fichiers, {nodes} noeuds, 0 cycle, 0 monolithe >2000L)"

    priority_actions: list[dict[str, str]] = []
    agy_fast_commands: list[str] = []

    if dlp_total > 0:
        cmd_dlp = f"agy-sync --project {proj_name} --security-audit --repair-dry-run"
        priority_actions.append(
            {
                "priority": "P0",
                "tag": "DLP Alert",
                "detail": f"{dlp_total} finding(s) ({dlp_critical} critical) — rotation & remediation requises",
                "command": cmd_dlp,
            }
        )
        agy_fast_commands.append(cmd_dlp)

    if monoliths_split_cnt > 0:
        sample_paths: list[str] = []
        if isinstance(raw_split, list):
            sample_paths.extend(str(x[0]) for x in raw_split[:2] if isinstance(x, (list, tuple)) and x)
        paths_arg = ", ".join(f'"{p}"' for p in sample_paths) if sample_paths else '"<large_file>"'
        cmd_mono = f'quick_outline(mode="skeleton", paths=[{paths_arg}]) -> read_slices(lineRanges=["<file>:1-200"])'
        priority_actions.append(
            {
                "priority": "P1",
                "tag": "Monolith Split-First (>2000L)",
                "detail": f"{monoliths_split_cnt} >2000L ({monoliths_warn_cnt} >800L) — skeleton puis decoupage cible",
                "command": cmd_mono,
            }
        )
        agy_fast_commands.append(f'quick_outline(mode="skeleton", paths=[{paths_arg}])')

    if cycles_cnt > 0:
        cmd_cy = "graphify cycles --json && graphify path <src> <dst>"
        priority_actions.append(
            {
                "priority": "P1",
                "tag": "Break Import Cycles",
                "detail": f"{cycles_cnt} cycle(s) d'import detecte(s) — casser la dependance circulaire",
                "command": cmd_cy,
            }
        )
        agy_fast_commands.append("graphify cycles --json")

    ui_score_low = isinstance(ui_score, (int, float)) and ui_score < 80
    if ui_score_low:
        priority_actions.append(
            {
                "priority": "P1",
                "tag": "UI/UX Unslop (<80)",
                "detail": f"Score UI {ui_score}/100 — lancer /unslop-anything avant de nouvelles features UI",
                "command": "/unslop-anything",
            }
        )

    if doc_drift_cnt > 0:
        cmd_drift = f"agy-sync --project {proj_name} --forensic"
        priority_actions.append(
            {
                "priority": "P2",
                "tag": "Fix Doc-Drift",
                "detail": f"{doc_drift_cnt} reference(s) cassee(s) dans .agent/*.md — synchroniser docs et code",
                "command": cmd_drift,
            }
        )

    if needs_handoff_compact:
        priority_actions.append(
            {
                "priority": "P2",
                "tag": "/handoff Compaction (>80L)",
                "detail": f"HANDOFF.md ({h_lines or '>80'}L > 80L) — compacter pour preserver le KV-cache",
                "command": "/handoff",
            }
        )

    default_cmds = [
        'batch_search(queries=[{"type":"symbol","pattern":"<sym>","enclosing":true}])',
        'run_checks(outputMode="compact", failFast=True)',
    ]
    for dc in default_cmds:
        if dc not in agy_fast_commands:
            agy_fast_commands.append(dc)
    if not priority_actions:
        priority_actions.append(
            {
                "priority": "P2",
                "tag": "Direct Execution",
                "detail": "Projet sain — utiliser batch_search + quick_outline + edits groupes",
                "command": default_cmds[0],
            }
        )

    return {
        "model_routing": model_routing,
        "routing_reason": routing_reason,
        "priority_actions": priority_actions,
        "agy_fast_commands": agy_fast_commands,
        "flags": {
            "dlp_findings": dlp_total,
            "monolith_split_first": monoliths_split_cnt > 0,
            "monoliths_warn": monoliths_warn_cnt,
            "ui_score_low": ui_score_low,
            "doc_drift_count": doc_drift_cnt,
            "needs_handoff_compaction": needs_handoff_compact,
            "graphify_cycles": cycles_cnt,
        },
    }
