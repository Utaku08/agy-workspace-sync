"""agy_sync.dashboard_views: M3 Telemetry (Tokens & Quotas) and Toolchain/Agents view builders."""
from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from .dashboard_assets import ICONS as _ICONS

_AGENT_LABELS: tuple[tuple[str, str], ...] = (
    ("antigravity", "Google Antigravity"),
    ("gemini-cli", "Gemini CLI"),
    ("claude-code", "Claude Code"),
    ("codex", "OpenAI Codex CLI"),
    ("cursor", "Cursor"),
    ("windsurf", "Windsurf"),
    ("opencode", "OpenCode"),
    ("cline", "Cline"),
    ("roo-code", "Roo Code"),
    ("aider", "Aider"),
    ("vscode-copilot", "VS Code Copilot"),
    ("continue", "Continue"),
)
_PARITY_LABELS: tuple[tuple[str, str], ...] = (
    ("source", "Source"),
    ("user_cli", "CLI ~/.local/bin/agy-sync"),
    ("portable_pyz", "Portable .pyz"),
    ("desktop_shortcut", "Lanceur .desktop"),
    ("system_deb", "Paquet .deb"),
)
_QUOTA_LABELS: tuple[tuple[str, str], ...] = (
    ("gemini_7d", "Gemini 7j"),
    ("gemini_5h", "Gemini 5h"),
    ("claude_gpt_7d", "Claude / GPT 7j"),
    ("claude_gpt_5h", "Claude / GPT 5h"),
)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _fmt_tok(val: Any) -> str:
    try:
        n = int(val or 0)
    except (TypeError, ValueError):
        return "0"
    return f"{n:,}".replace(",", "\u202f")


def _seg_w_cls(part: Any, total: Any) -> str:
    try:
        p, t = float(part or 0), float(total or 0)
    except (TypeError, ValueError):
        return "seg-w-0"
    if t <= 0 or p <= 0:
        return "seg-w-0"
    pct = max(5, min(100, int(round((p / t) * 100.0 / 5.0) * 5)))
    return f"seg-w-{pct}"


def _quota_cls(pct: float) -> str:
    if pct <= 15.0:
        return "prog-err"
    if pct <= 35.0:
        return "prog-warn"
    return "prog-ok"


def _sev_pill_cls(sev: str) -> str:
    s = sev.lower()
    if s in {"critical", "crit"}:
        return "crit"
    if s in {"high", "err", "error"}:
        return "err"
    if s in {"warn", "warning", "medium"}:
        return "warn"
    return "muted"


def build_new_project_banner(banner_id: str, live_mode: bool) -> str:
    """Return hidden-by-default M3 banner revealed when unindexed project folders appear."""
    btn = (
        '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-live-act="discover-index">Indexer maintenant</button>'
        if live_mode
        else '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="~/.local/bin/agy-sync" data-toast="Commande copiée" data-label="Copier commande sync">Copier commande sync</button>'
    )
    return (
        f'<div id="{_esc(banner_id)}" class="new-proj-banner" role="status" aria-live="polite" hidden>'
        '<div class="npb-main"><span class="pill primary">Nouveau projet</span>'
        '<span class="npb-txt">Nouveau(x) dossier(s) détecté(s) : <strong class="npb-names"></strong></span></div>'
        f'<div class="npb-actions">{btn}</div></div>'
    )


def _fmt_model_label(raw: Any) -> str:
    txt = str(raw or "").strip()
    if not txt or txt.upper().startswith("MODEL_PLACEHOLDER") or txt.upper() in ("UNKNOWN", "NONE"):
        return "Antigravity Model"
    return txt


def build_telemetry_section(telemetry: dict[str, Any] | None, live_mode: bool) -> str:
    """Build the M3 Tokens & Quotas (#telemetry) view (zero inline style=, zero CDN)."""
    esc = _esc
    tel = telemetry if isinstance(telemetry, dict) else {}
    enabled = bool(tel.get("enabled", True))
    model = _fmt_model_label(tel.get("model"))
    sources = [str(s).strip() for s in (tel.get("sources") or []) if str(s).strip()]
    cw = tel.get("context_window") if isinstance(tel.get("context_window"), dict) else {}
    segs = cw.get("segments") if isinstance(cw.get("segments"), dict) else {}
    ctx_total = int(cw.get("total") or 0)
    ctx_limit = int(cw.get("limit") or 200000)
    ctx_pct = float(cw.get("pct") or 0.0)
    live_calls = int(cw.get("live_calls") or 0)
    seg_sys = int(segs.get("system_prompt") or 0)
    seg_mcp = int(segs.get("mcp") or 0)
    seg_tools = int(segs.get("tools") or 0)
    seg_msg = int(segs.get("messages") or 0)
    seg_sum = max(1, seg_sys + seg_mcp + seg_tools + seg_msg)

    cm = tel.get("context_mode") if isinstance(tel.get("context_mode"), dict) else {}
    cm_avail = bool(cm.get("available"))
    cm_saved = int(cm.get("saved_tokens") or 0)
    cm_pct = float(cm.get("saved_pct") or 0.0)
    cm_cutoff = cm.get("cutoff_kb")
    cm_idx = int(cm.get("indexed_sources") or 0)
    cm_badge = (
        f'<div id="tel-cm-badge" class="runtime-strip">'
        f'<span class="pill ok">Context Mode actif</span>'
        f'<span class="tag num">Économisés : {_fmt_tok(cm_saved)} tok</span>'
        f'<span class="tag num">Filtré : {cm_pct:.1f}%</span>'
        f'<span class="tag num">Cutoff : {esc(cm_cutoff if cm_cutoff is not None else "-")} Ko</span>'
        f'<span class="tag num">Sources : {cm_idx}</span></div>'
        if cm_avail
        else '<div id="tel-cm-badge" class="runtime-strip"><span class="pill muted">Context Mode inactif ou absent</span></div>'
    )

    seg_bar_html = (
        '<div id="tel-seg-bar" class="seg-bar" role="img" '
        f'aria-label="Ventilation du contexte : {_fmt_tok(ctx_total)} sur {_fmt_tok(ctx_limit)} tokens ({ctx_pct:.1f}%)">'
        f'<span class="seg seg-sys {_seg_w_cls(seg_sys, seg_sum)}" title="Prompt système : {_fmt_tok(seg_sys)} tok"></span>'
        f'<span class="seg seg-mcp {_seg_w_cls(seg_mcp, seg_sum)}" title="MCP : {_fmt_tok(seg_mcp)} tok"></span>'
        f'<span class="seg seg-tools {_seg_w_cls(seg_tools, seg_sum)}" title="Outils : {_fmt_tok(seg_tools)} tok"></span>'
        f'<span class="seg seg-msg {_seg_w_cls(seg_msg, seg_sum)}" title="Messages : {_fmt_tok(seg_msg)} tok"></span></div>'
        '<div id="tel-seg-legend" class="seg-legend">'
        f'<span class="seg-item"><span class="seg-dot seg-sys"></span>Prompt système <strong class="num">{_fmt_tok(seg_sys)}</strong></span>'
        f'<span class="seg-item"><span class="seg-dot seg-mcp"></span>MCP <strong class="num">{_fmt_tok(seg_mcp)}</strong></span>'
        f'<span class="seg-item"><span class="seg-dot seg-tools"></span>Outils <strong class="num">{_fmt_tok(seg_tools)}</strong></span>'
        f'<span class="seg-item"><span class="seg-dot seg-msg"></span>Messages <strong class="num">{_fmt_tok(seg_msg)}</strong></span></div>'
    )

    quotas = tel.get("quotas") if isinstance(tel.get("quotas"), dict) else {}
    q_rows: list[str] = []
    for qk, qlbl in _QUOTA_LABELS:
        qobj = quotas.get(qk) if isinstance(quotas.get(qk), dict) else {}
        rem = qobj.get("remaining_pct")
        if isinstance(rem, (int, float)) and not isinstance(rem, bool):
            val = max(0.0, min(100.0, float(rem)))
            q_rows.append(
                f'<div class="bar-row"><div class="bar-meta"><span>{esc(qlbl)}</span>'
                f'<strong class="num">{val:.1f}% restant</strong></div>'
                f'<progress class="m3-prog {_quota_cls(val)}" value="{val:.1f}" max="100" aria-label="{esc(qlbl)}">{val:.0f}% restant</progress></div>'
            )
    if not q_rows:
        q_rows.append('<p class="muted">Instantané AGY-Context indisponible : les quotas apparaîtront dès qu\'une base locale est accessible.</p>')

    anomalies = [a for a in (tel.get("anomalies") or []) if isinstance(a, dict)]
    anom_lis: list[str] = []
    for an in anomalies[:25]:
        sev = str(an.get("severity") or "info")
        title = str(an.get("title") or an.get("id") or "Anomalie")
        detail = str(an.get("detail") or "")
        hint = str(an.get("fix_hint") or "")
        anom_lis.append(
            f'<li class="tel-anom-row"><div class="remed-info"><div class="remed-top">'
            f'<span class="pill {_sev_pill_cls(sev)}">{esc(sev.upper())}</span><strong>{esc(title)}</strong></div>'
            f'{f"<span class=\"muted\">{esc(detail)}</span>" if detail else ""}'
            f'{f"<span class=\"cfg-hint\">Action : {esc(hint)}</span>" if hint else ""}</div></li>'
        )
    anom_html = (
        f'<ul id="tel-anomalies" class="remed-list">{"".join(anom_lis)}</ul>'
        if anom_lis
        else '<ul id="tel-anomalies" class="remed-list"><li class="ok-txt">Aucune anomalie de configuration Antigravity détectée.</li></ul>'
    )

    by_proj = sorted(
        [p for p in (tel.get("by_project") or []) if isinstance(p, dict)],
        key=lambda x: int(x.get("total_tokens") or 0),
        reverse=True,
    )
    proj_trs: list[str] = []
    for row in by_proj:
        pnm = str(row.get("project") or "-")
        p_tot = int(row.get("total_tokens") or 0)
        p_segs = row.get("segments") if isinstance(row.get("segments"), dict) else {}
        psys = int(p_segs.get("system_prompt") or 0)
        pmcp = int(p_segs.get("mcp") or 0)
        ptools = int(p_segs.get("tools") or 0)
        pmsg = int(p_segs.get("messages") or 0)
        psaved = int(row.get("saved_tokens_cm") or 0)
        phot = int(row.get("hot_lines") or 0)
        phot_ok = bool(row.get("hot_budget_ok", True))
        used_txt = f'{int(row.get("skills_used") or 0)} sk / {int(row.get("tools_used") or 0)} out'
        hot_cls = "ok" if phot_ok else "warn"
        proj_trs.append(
            '<tr class="tel-row">'
            f'<td data-label="Projet" data-v="{esc(pnm.lower())}"><strong>{esc(pnm)}</strong></td>'
            f'<td class="num" data-label="Total" data-v="{p_tot}">{_fmt_tok(p_tot)}</td>'
            f'<td class="num" data-label="Prompt/.agent" data-v="{psys}">{_fmt_tok(psys)}</td>'
            f'<td class="num" data-label="MCP" data-v="{pmcp}">{_fmt_tok(pmcp)}</td>'
            f'<td class="num" data-label="Outils" data-v="{ptools}">{_fmt_tok(ptools)}</td>'
            f'<td class="num" data-label="Messages" data-v="{pmsg}">{_fmt_tok(pmsg)}</td>'
            f'<td class="num" data-label="Économisés (CM)" data-v="{psaved}">{_fmt_tok(psaved)}</td>'
            f'<td class="num" data-label="HOT (L)" data-v="{phot}"><span class="pill {hot_cls}">{phot} L</span></td>'
            f'<td data-label="Skills &amp; Outils" data-v="{esc(used_txt)}">{esc(used_txt)}</td></tr>'
        )
    if not proj_trs:
        proj_trs.append('<tr><td colspan="9" class="muted">Aucune consommation par projet mesurée.</td></tr>')

    refresh_btn = (
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-live-act="telemetry-refresh">Actualiser Télémétrie</button>'
        if live_mode
        else '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="~/.local/bin/agy-sync --telemetry" data-toast="Commande copiée" data-label="Copier commande télémétrie">Copier commande télémétrie</button>'
    )
    src_txt = ", ".join(sources) if sources else "aucune source"
    disabled_note = "" if enabled else '<p class="warn-txt">Télémétrie désactivée dans la configuration (<code>telemetry_enabled: false</code>).</p>'
    return (
        '<section id="telemetry" class="view" aria-labelledby="tel-h">'
        f'<div class="sec-head"><h2 id="tel-h">Tokens &amp; Quotas</h2><div class="sec-actions"><span id="tel-model-pill" class="pill primary">{esc(model)}</span>{refresh_btn}</div></div>'
        f'{disabled_note}'
        '<div class="two-col">'
        '<article class="m3-card"><div class="card-head"><h3>Fenêtre de Contexte &amp; Ventilation</h3>'
        f'<span id="tel-ctx-meta" class="pill {"warn" if ctx_pct >= 75 else "primary"} num">{_fmt_tok(ctx_total)} / {_fmt_tok(ctx_limit)} ({ctx_pct:.1f}%)</span></div>'
        f'<p class="muted num">Appels live : {live_calls} | Sources : {esc(src_txt)}</p>'
        f'{seg_bar_html}{cm_badge}</article>'
        '<article class="m3-card"><div class="card-head"><h3>Quotas &amp; Rythme d\'Épuisement</h3>'
        '</div><div id="tel-quotas">' + "".join(q_rows) + '</div></article></div>'
        f'<article class="m3-card"><div class="card-head"><h3>Audit Configuration Antigravity &amp; Anomalies</h3>'
        f'<span id="tel-anom-cnt" class="pill {"warn" if anomalies else "ok"} num">{len(anomalies)} anomalie(s)</span></div>{anom_html}</article>'
        '<article class="m3-card"><div class="card-head"><h3>Consommation Ventilée par Projet</h3>'
        f'<span id="tel-proj-cnt" class="muted num">{len(by_proj)} entrée(s)</span></div>'
        '<div class="tbl-scroll"><table id="tel-proj-tbl"><thead><tr>'
        '<th scope="col" aria-sort="none" data-t="str"><button type="button" class="sort-btn tel-sort-btn" data-tcol="0">Projet</button></th>'
        '<th scope="col" aria-sort="descending" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="1">Total</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="2">Prompt/.agent</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="3">MCP</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="4">Outils</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="5">Messages</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="6">Économisés (CM)</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn tel-sort-btn" data-tcol="7">HOT (L)</button></th>'
        '<th scope="col" aria-sort="none" data-t="str"><button type="button" class="sort-btn tel-sort-btn" data-tcol="8">Skills &amp; Outils</button></th>'
        f'</tr></thead><tbody id="tel-proj-tbody">{"".join(proj_trs)}</tbody></table></div></article></section>'
    )


def build_toolchain_section(
    toolchain: dict[str, Any],
    mcp_status: str,
    mcp_html: str,
    dlp_total: int,
    dlp_html: str,
    toolchain_actions_html: str,
    live_mode: bool,
    telemetry: dict[str, Any] | None = None,
) -> str:
    """Build the Outils & Agents (#toolchain) view with collapsed absent agents."""
    esc = _esc
    ad = toolchain.get("agents_discovery") if isinstance(toolchain.get("agents_discovery"), dict) else {}
    ag_map = ad.get("agents") if isinstance(ad.get("agents"), dict) else {}
    by_ag = ad.get("by_agent") if isinstance(ad.get("by_agent"), dict) else {}
    plugins = [p for p in (ad.get("plugins") or []) if isinstance(p, dict)]
    skills = [s for s in (ad.get("skills") or []) if isinstance(s, dict)]
    parity = toolchain.get("install_parity") if isinstance(toolchain.get("install_parity"), dict) else {}

    ordered_ids = [aid for aid, _ in _AGENT_LABELS]
    for k in ag_map:
        if k not in ordered_ids:
            ordered_ids.append(str(k))
    label_map = dict(_AGENT_LABELS)
    inst_tiles: list[str] = []
    abs_tiles: list[str] = []
    if ag_map:
        sorted_ids = sorted(
            [k for k in ordered_ids if isinstance(ag_map.get(k), dict)],
            key=lambda k: (0 if ag_map[k].get("installed") else 1, 0 if k == "antigravity" else 1, k),
        )
        for aid in sorted_ids:
            ag = ag_map[aid]
            inst = bool(ag.get("installed"))
            nm = str(ag.get("name") or label_map.get(aid, aid))
            cnts = by_ag.get(aid) if isinstance(by_ag.get(aid), dict) else {}
            pc, sc = int(cnts.get("plugins") or 0), int(cnts.get("skills") or 0)
            bin_s = str(ag.get("binary") or "")
            ver_txt = str(ag.get("version") or (Path(bin_s).name if bin_s else "-"))
            paths = list(ag.get("config_paths") or []) + list(ag.get("skill_dirs") or []) + list(ag.get("mcp_configs") or [])
            uniq_p = list(dict.fromkeys(str(p) for p in paths if p))[:2]
            p_html = "".join(f"<code>{esc(p)}</code>" for p in uniq_p) or '<span class="muted">Aucun chemin détecté</span>'
            tile = (
                f'<div class="agent-tile {"is-inst" if inst else "is-abs"}">'
                f'<div class="agent-top"><strong>{esc(nm)}</strong>'
                f'<span class="pill {"ok" if inst else "muted"}">{"Installé" if inst else "Absent"}</span></div>'
                f'<div class="muted num">{esc(ver_txt)} | {pc} plugin(s), {sc} skill(s)</div>'
                f'<div class="agent-paths">{p_html}</div></div>'
            )
            (inst_tiles if inst else abs_tiles).append(tile)
    det_cnt = len(inst_tiles)
    tot_cnt = len(ag_map) if ag_map else len(_AGENT_LABELS)
    agents_grid_html = f'<div id="agents-grid" class="agents-grid">{"".join(inst_tiles) if inst_tiles else "<p class=\"muted\">Aucun agent IA installé détecté.</p>"}</div>'
    absent_html = (
        f'<details id="absent-agents" class="absent-agents"{" hidden" if not abs_tiles else ""}>'
        f'<summary id="absent-agents-sum">{len(abs_tiles)} agent(s) absent(s)</summary>'
        f'<div id="agents-absent-grid" class="agents-grid">{"".join(abs_tiles)}</div></details>'
    )

    tel = telemetry if isinstance(telemetry, dict) else (toolchain.get("antigravity_telemetry") if isinstance(toolchain.get("antigravity_telemetry"), dict) else {})
    tel_anom = len(tel.get("anomalies") or [])
    tel_ctx_pct = float((tel.get("context_window") or {}).get("pct") or 0.0)
    tel_callout = (
        '<div class="tel-callout"><div><strong>Audit Config Antigravity</strong>'
        f'<span class="muted num"> | Contexte {tel_ctx_pct:.1f}% | {tel_anom} anomalie(s)</span></div>'
        '<a class="m3-btn m3-btn-tonal m3-btn-sm" href="#telemetry" data-view-jump="telemetry">Ouvrir Tokens &amp; Quotas</a></div>'
    )

    inv_rows: list[str] = []
    for p in plugins:
        aid, pnm = str(p.get("agent") or "other"), str(p.get("name") or "?")
        pver, psrc = str(p.get("version") or ""), str(p.get("source") or "")
        ppath, pst = str(p.get("path") or ""), str(p.get("status") or "active")
        extra = ('<span class="pill ok">MCP</span>' if p.get("has_mcp") else "") + ('<span class="pill err">lien cassé</span>' if pst == "broken_symlink" else "")
        blob = f"{pnm} {aid} {pver} {psrc} {ppath} plugin".lower()
        inv_rows.append(
            f'<li class="inv-row" data-agent="{esc(aid)}" data-search="{esc(blob)}"><div class="inv-main">'
            f'<span class="pill primary">Plugin</span><strong>{esc(pnm)}</strong><span class="tag">{esc(aid)}</span>'
            f'{f"<span class=\"tag\">{esc(pver)}</span>" if pver else ""}{f"<span class=\"tag\">{esc(psrc)}</span>" if psrc else ""}{extra}</div>'
            f'<code class="inv-path">{esc(ppath)}</code></li>'
        )
    for s in skills:
        aid, snm = str(s.get("agent") or "other"), str(s.get("name") or "?")
        spack, spath = str(s.get("pack") or ""), str(s.get("path") or "")
        extra = ('<span class="pill ok">miroir</span>' if s.get("is_mirrored") else "") + ('<span class="tag">symlink</span>' if s.get("symlink_target") else "")
        blob = f"{snm} {aid} {spack} {spath} skill".lower()
        inv_rows.append(
            f'<li class="inv-row" data-agent="{esc(aid)}" data-search="{esc(blob)}"><div class="inv-main">'
            f'<span class="pill tertiary">Skill</span><strong>{esc(snm)}</strong><span class="tag">{esc(aid)}</span>'
            f'{f"<span class=\"tag\">{esc(spack)}</span>" if spack else ""}{extra}</div>'
            f'<code class="inv-path">{esc(spath)}</code></li>'
        )
    inv_chips = "".join(
        f'<button type="button" class="m3-chip inv-flt" data-inv-agent="{v}" aria-pressed="{"true" if v == "all" else "false"}">{lbl}</button>'
        for v, lbl in (("all", "Tous"), ("antigravity", "Antigravity"), ("claude-code", "Claude Code"), ("codex", "Codex"), ("other", "Autres"))
    )

    p_targets = parity.get("targets") if isinstance(parity.get("targets"), dict) else {}
    outdated = list(parity.get("outdated_targets") or [])
    p_badge_cls, p_badge_txt = ("muted", "Non mesuré") if not p_targets else (("warn", f"{len(outdated)} obsolète(s)") if outdated else ("ok", "Synchronisé"))
    st_lbl_map = {"synced": ("Synchronisé", "ok"), "outdated": ("Obsolète", "warn"), "missing": ("Absent", "muted")}
    p_lis = []
    for tk, tl in _PARITY_LABELS:
        td = p_targets.get(tk) or {}
        st_txt, st_cls = st_lbl_map.get(str(td.get("status") or "missing"), ("?", "muted"))
        ver_val = td.get("version")
        ver_txt = f"v{ver_val}" if ver_val else "-"
        p_lis.append(
            f'<li class="parity-row"><div class="parity-meta"><span class="pill {st_cls}">'
            f'{esc(st_txt)}</span>'
            f'<strong>{esc(tl)}</strong><span class="tag num">{esc(ver_txt)}</span></div>'
            f'<code class="inv-path">{esc(str(td.get("path") or "-"))}</code></li>'
        )
    p_btn_html = (
        f'<button type="button" id="parity-sync-btn" class="m3-btn {"m3-btn-filled" if outdated else "m3-btn-tonal"} m3-btn-sm" data-live-act="parity-sync">Synchroniser Portable &amp; Installé</button>'
        if live_mode
        else f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="bash scripts/linux/install_portable_desktop.sh" data-toast="Commande copiée" data-label="Copier commande sync">{_ICONS["copy"]}<span>Copier commande sync</span></button>'
    )
    return (
        f'<section id="toolchain" class="view" aria-labelledby="tc-h"><div class="sec-head"><h2 id="tc-h">Outils &amp; Agents</h2><div class="sec-actions">{toolchain_actions_html}</div></div>'
        f'{tel_callout}'
        f'<article class="m3-card" id="agents-eco-card"><div class="card-head"><h3>Écosystème Codeurs IA Détectés</h3><span id="agents-det-cnt" class="pill primary num">{det_cnt} / {tot_cnt} détecté(s)</span></div>{agents_grid_html}{absent_html}</article>'
        f'<article class="m3-card" id="inv-card"><div class="card-head"><h3>Plugins &amp; Skills Installés</h3><span id="inv-cnt" class="pill primary num">{len(plugins)} plugin(s), {len(skills)} skill(s)</span></div>'
        f'<div class="toolbar"><label class="sr-only" for="inv-q">Rechercher plugins et skills</label><input type="search" id="inv-q" class="logs-search" placeholder="Filtrer par nom, agent, pack ou chemin" autocomplete="off"><div class="flt-group" role="group" aria-label="Filtrer par agent">{inv_chips}</div></div>'
        f'<ul id="inv-list" class="inv-list">{"".join(inv_rows)}</ul><p id="inv-empty" class="muted empty-msg"{" hidden" if inv_rows else ""}>Aucun plugin ou skill ne correspond au filtre.</p></article>'
        f'<div class="two-col"><article class="m3-card" id="parity-card"><div class="card-head"><h3>Parité Portable / Installé / .deb</h3><span id="parity-badge" class="pill {p_badge_cls}">{esc(p_badge_txt)}</span></div>'
        f'<ul id="parity-list" class="parity-list">{"".join(p_lis)}</ul><div class="card-foot">{p_btn_html}</div></article>'
        f'<article class="m3-card"><h3>MCP ({esc(mcp_status)})</h3>{mcp_html}</article>'
        f'<article class="m3-card"><h3>Alertes DLP ({esc(dlp_total)} réelle(s))</h3>{dlp_html}</article></div></section>'
    )


__all__ = ["build_new_project_banner", "build_telemetry_section", "build_toolchain_section"]
