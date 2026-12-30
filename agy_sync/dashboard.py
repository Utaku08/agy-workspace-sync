"""agy_sync.dashboard: Self-contained offline Material Design 3 HTML5 dashboard."""
from __future__ import annotations

import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import CONFIG_MOD as _cfg
from .dashboard_assets import ICONS as _ICONS, build_css as _build_css, build_js as _build_js
from .remediator import list_available_remediations
from .toolchain import compute_health_breakdown

_SCHEME_RE = re.compile(r"https?://", re.I)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _strip_scheme(val: Any) -> str:
    return _SCHEME_RE.sub("", str(val or ""))


def _avg_ui(projs: list[dict[str, Any]]) -> int | None:
    vals = [
        int(p["ui_score"])
        for p in projs
        if isinstance(p, dict) and isinstance(p.get("ui_score"), (int, float))
    ]
    return round(sum(vals) / len(vals)) if vals else None


def _delta_pill(val: int | float | None, *, invert: bool = False) -> str:
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, float):
        if abs(val) < 0.05:
            return '<span class="delta muted">0.0 vs préc.</span>'
        sign = "+" if val > 0 else ""
        good = (val < 0) if invert else (val > 0)
        cls = "ok" if good else "err"
        return f'<span class="delta {cls}">{sign}{val:.1f} vs préc.</span>'
    if val == 0:
        return '<span class="delta muted">0 vs préc.</span>'
    sign = "+" if val > 0 else ""
    good = (val < 0) if invert else (val > 0)
    cls = "ok" if good else "err"
    return f'<span class="delta {cls}">{sign}{val} vs préc.</span>'


def _badge_cls(val: str) -> str:
    up = val.upper()
    if up in {"OK", "UP_TO_DATE", "DIRECT HYDROGEN", "DIRECT", "SAFE"}:
        return "ok"
    if up in {"WARN", "ORCHESTRATOR", "STDIO"}:
        return "warn"
    if up in {"ERROR", "MISSING", "HIGH", "CRITICAL"}:
        return "err"
    return "muted"


def _bar_pct(part: Any, total: Any) -> float:
    try:
        p_val = float(part or 0.0)
        t_val = float(total or 0.0)
    except (TypeError, ValueError):
        return 0.0
    if t_val <= 0 or p_val <= 0:
        return 0.0
    return round(min(100.0, max(1.5, (p_val / t_val) * 100.0)), 1)


def _proj_dlp_counts(proj: dict[str, Any]) -> tuple[int, int]:
    sec = proj.get("security") or {}
    real_c = int(sec.get("findings_count", 0) or 0)
    if sec.get("test_fixture_count") is not None:
        fix_c = int(sec.get("test_fixture_count") or 0)
    else:
        fix_c = sum(
            1
            for it in (sec.get("findings") or [])
            if isinstance(it, dict) and str(it.get("severity") or "").lower() == "test_fixture"
        )
    return real_c, fix_c


def _health_breakdown_parts(results: list[dict[str, Any]], toolchain: dict[str, Any]) -> list[str]:
    """Build compact itemized deduction labels delegating to toolchain.compute_health_breakdown()."""
    _, breakdown = compute_health_breakdown(toolchain, results=results)
    buckets: dict[str, int] = {}
    for item in breakdown:
        src = str(item.get("source") or "")
        delta = int(item.get("delta", 0) or 0)
        if delta == 0:
            continue
        reason = str(item.get("reason") or "").lower()
        if src == "graphify":
            key = "graphify"
        elif src.startswith("dir:"):
            key = "MCP" if "mcp" in reason or "mcp" in src.lower() else "dirs"
        elif "stealth" in reason:
            key = "stealth"
        elif "drift" in reason:
            key = "drift"
        else:
            key = "warn"
        buckets[key] = buckets.get(key, 0) + delta
    return [f"{val} {key}" for key, val in buckets.items()]


def _read_current_config() -> dict[str, Any]:
    """Read-only config snapshot merged with defaults (never writes to disk)."""
    base: dict[str, Any] = {
        "project_roots": [],
        "extra_projects": [],
        "github_repos": dict(getattr(_cfg, "DEFAULT_GITHUB_REPOS", {})),
    }
    def_fn = getattr(_cfg, "_default_settings_map", None)
    if callable(def_fn):
        base.update(def_fn())
    cfg_path = getattr(_cfg, "CONFIG_PATH", None)
    if isinstance(cfg_path, Path) and cfg_path.is_file():
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                base.update(loaded)
        except (OSError, ValueError):
            pass
    return base


def _os_label() -> str:
    if sys.platform.startswith("win"):
        return "Windows"
    if sys.platform == "darwin":
        return "macOS"
    return "Linux"


def _remed_btn(kind: str, params: dict[str, Any], label: str, title: str = "", cls: str = "m3-btn m3-btn-tonal m3-btn-sm") -> str:
    pj = json.dumps(params, ensure_ascii=False)
    return (
        f'<button type="button" class="{cls}" data-remed-kind="{_esc(kind)}" '
        f'data-remed-params="{_esc(pj)}" data-remed-title="{_esc(title or label)}">{_esc(label)}</button>'
    )


def _rem_sev_cls(sev: Any) -> str:
    s = str(sev or "low").lower()
    return "err" if s in {"critical", "high"} else ("warn" if s == "medium" else "primary")


def _build_logs_section(remediations: list[dict[str, Any]], live_mode: bool) -> str:
    esc = _esc
    lvl_chips = "".join(
        f'<button type="button" class="m3-chip log-lvl" data-log-lvl="{lv}" aria-pressed="{"true" if lv == "ALL" else "false"}">{lbl}</button>'
        for lv, lbl in (("ALL", "Tous"), ("CRITICAL", "CRITICAL"), ("ERROR", "ERROR"), ("WARN", "WARN"), ("INFO", "INFO"), ("DEBUG", "DEBUG"))
    )
    if live_mode:
        log_acts = (
            '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-log-exp="llm" data-label="Copier pour LLM (Anonymisé)" data-toast="Copié pour LLM">Copier pour LLM (Anonymisé)</button>'
            '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-log-exp="md">Export .md</button>'
            '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-log-exp="json">Export .json</button>'
            '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-log-exp="jsonl">Export .jsonl</button>'
            '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-log-exp="txt">Export .txt</button>'
            '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm btn-danger" data-live-act="logs-clear">Vider logs</button>'
        )
        hdr_acts = '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="logs-refresh">Actualiser</button>'
        rem_hdr_btn = '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="remed-refresh">Actualiser</button>'
    else:
        log_acts = (
            f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" '
            f'data-copy="~/.local/bin/agy-sync --web" data-toast="Commande copiée" '
            f'data-label="Ouvrir mode Live (CLI)">{_ICONS["copy"]}<span>Ouvrir mode Live (CLI)</span></button>'
        )
        hdr_acts = ""
        rem_hdr_btn = ""
    rem_lis = "".join(
        f'<li class="remed-row"><div class="remed-info"><div class="remed-top">'
        f'<span class="pill {_rem_sev_cls(it.get("severity"))}">{esc(it.get("severity", "low"))}</span>'
        f'<strong>{esc(it.get("title") or it.get("kind") or "?")}</strong></div>'
        f'<span class="muted">{esc(it.get("description") or "")}</span>'
        f'<code>{esc(it.get("preview_cmd") or "")}</code></div>'
        + (
            _remed_btn(str(it.get("kind") or ""), dict(it.get("params") or {}), "Prévisualiser & Corriger", str(it.get("title") or ""))
            if live_mode
            else ""
        )
        + "</li>"
        for it in remediations[:25]
        if isinstance(it, dict)
    ) or '<li class="muted">Aucune correction interne en attente.</li>'
    stream_init = (
        "Ouvrez cet onglet en mode Live pour charger le flux d'audit."
        if live_mode
        else "Mode hors ligne : lancez agy-sync --web pour consulter et exporter les journaux."
    )
    return (
        '<section id="logs" class="view" aria-labelledby="logs-h">'
        f'<div class="sec-head"><h2 id="logs-h">Logs &amp; Audit</h2><div class="sec-actions"><span id="logs-cnt" class="muted num" aria-live="polite">0 entrée(s)</span>{hdr_acts}</div></div>'
        '<article class="m3-card logs-controls">'
        f'<div class="flt-group" role="group" aria-label="Filtres de sévérité">{lvl_chips}</div>'
        '<div class="logs-row">'
        '<label class="sr-only" for="logs-mod">Filtrer par module</label>'
        '<select id="logs-mod" class="cfg-input logs-mod-sel" aria-label="Module"><option value="">Tous les modules</option></select>'
        '<label class="sr-only" for="logs-q">Rechercher dans les logs</label>'
        '<input type="search" id="logs-q" class="logs-search" placeholder="Filtrer message, code ou projet" autocomplete="off">'
        '<label class="chk-inline" for="logs-verbose"><input type="checkbox" id="logs-verbose"><span>Mode Verbose</span></label>'
        '<label class="chk-inline" for="logs-anon"><input type="checkbox" id="logs-anon" checked><span>Anonymisation LLM</span></label>'
        f'</div><div class="logs-actions">{log_acts}</div></article>'
        '<article class="m3-card" id="remed-card">'
        f'<div class="card-head"><h3>Auto-Réparation Interne</h3><div class="sec-actions"><span id="remed-cnt" class="pill primary num">{len(remediations)} action(s)</span>{rem_hdr_btn}</div></div>'
        f'<ul id="remed-list" class="remed-list">{rem_lis}</ul></article>'
        f'<article class="m3-card"><h3>Flux des journaux</h3><div id="logs-stream" class="logs-stream" aria-live="polite"><p class="muted">{esc(stream_init)}</p></div></article>'
        '</section>'
    )


def _render_cfg_field(spec: tuple[Any, ...], cfg_snap: dict[str, Any]) -> str:
    esc = _esc
    kind, key, label, hint = spec[0], spec[1], spec[2], spec[3]
    cid = spec[4] if len(spec) > 4 and isinstance(spec[4], str) and spec[4].startswith("cfg-") else f"cfg-{key.replace('_', '-')}"
    val = cfg_snap.get(key)
    hint_h = f'<small class="cfg-hint">{esc(hint)}</small>' if hint else ""
    if kind == "bool":
        return f'<div class="cfg-field"><label class="cfg-chk" for="{cid}"><input type="checkbox" id="{cid}" data-cfg-key="{esc(key)}" data-cfg-type="bool"{" checked" if val else ""}><span>{esc(label)}</span></label>{hint_h}</div>'
    if kind in ("int", "float"):
        lo, hi, step, unit = spec[5], spec[6], spec[7], spec[8]
        st = f' step="{esc(step)}"' if step else ""
        u_h = f'<span class="cfg-unit">{esc(unit)}</span>' if unit else ""
        return f'<div class="cfg-field"><label for="{cid}">{esc(label)}</label><div class="cfg-input-wrap"><input class="cfg-input" type="number" id="{cid}" data-cfg-key="{esc(key)}" data-cfg-type="{kind}" min="{lo}" max="{hi}"{st} value="{esc("" if val is None else val)}">{u_h}</div>{hint_h}</div>'
    if kind == "select":
        opts = "".join(f'<option value="{esc(ov)}"{" selected" if str(val or "") == ov else ""}>{esc(ol)}</option>' for ov, ol in spec[5])
        return f'<div class="cfg-field"><label for="{cid}">{esc(label)}</label><select class="cfg-input" id="{cid}" data-cfg-key="{esc(key)}" data-cfg-type="select">{opts}</select>{hint_h}</div>'
    if kind == "list":
        txt = "\n".join(str(x).strip() for x in (val or []) if str(x).strip()) if isinstance(val, list) else ""
        return f'<div class="cfg-field"><label for="{cid}">{esc(label)}</label><textarea class="cfg-textarea" id="{cid}" data-cfg-key="{esc(key)}" data-cfg-type="list" rows="2">{esc(txt)}</textarea>{hint_h}</div>'
    ph = spec[5] if len(spec) > 5 else ""
    return f'<div class="cfg-field"><label for="{cid}">{esc(label)}</label><input class="cfg-input" type="text" id="{cid}" data-cfg-key="{esc(key)}" data-cfg-type="str" value="{esc("" if val is None else val)}" placeholder="{esc(ph)}">{hint_h}</div>'


_CFG_CATS: tuple[tuple[str, str, str], ...] = (
    ("workspaces", "Espaces", "Dossiers & Portabilité"),
    ("scanning", "Analyse", "Analyse, Seuils & Performance"),
    ("security", "Sécurité", "Sécurité DLP & Remédiation"),
    ("logging", "Logs & LLM", "Journaux, Rétention & Export LLM"),
    ("cleanup", "Nettoyage", "Nettoyage & SQLite"),
    ("updates", "Mises à jour", "Mises à jour & GitHub"),
    ("radar", "Radar", "Radar GitHub & Traduction FR"),
    ("ui", "Interface", "Interface, Web & Notifications"),
)

_CFG_SCHEMA: dict[str, tuple[tuple[Any, ...], ...]] = {
    "scanning": (
        ("int", "major_change_min_files", "Seuil changement majeur", "Fichiers modifiés avant audit complet.", None, 1, 500, "", "fichiers"),
        ("int", "monolith_warn_lines", "Avertissement monolithe", "Seuil d'alerte sur la taille d'un fichier.", None, 100, 20000, "", "L"),
        ("int", "monolith_split_lines", "Découpage monolithe", "Doit être supérieur ou égal au seuil d'alerte.", None, 200, 50000, "", "L"),
        ("int", "large_text_kb_threshold", "Seuil fichier texte volumineux", "Alerte au-dessus de cette taille.", None, 16, 10240, "", "Ko"),
        ("int", "max_workers", "Workers parallèles", "Nombre de threads pour l'analyse.", None, 1, 16, "", "workers"),
        ("int", "graphify_timeout_seconds", "Timeout Graphify", "Durée maximale d'exécution par projet.", None, 15, 3600, "", "s"),
        ("bool", "deep_hash_reuse_ast", "Réutiliser le cache AST par hash", "Accélère les analyses répétées."),
        ("bool", "unslop_auto_on_forensic", "Exécuter unslop en audit profond", "Active le contrôle UI automatiquement."),
        ("bool", "dynamic_agent_discovery", "Découverte dynamique des agents IA", "Détecte les codeurs IA, plugins, skills et racines projets."),
        ("list", "excluded_dirs_extra", "Dossiers exclus (1 par ligne)", "Noms simples sans slash (ex: build_tmp)."),
    ),
    "security": (
        ("bool", "dlp_enabled", "Activer le scan DLP", "Détection de secrets et permissions faibles."),
        ("bool", "dlp_scan_test_fixtures", "Scanner les fixtures de test", "Marquées séparément du score de santé."),
        ("bool", "dlp_check_env_perms", "Vérifier permissions .env / clés", "Détecte les fichiers exposés au-delà de 0600."),
        ("float", "dlp_entropy_threshold", "Seuil d'entropie DLP", "Filtre les faux positifs triviaux.", None, 1.0, 6.0, "0.1", "bits"),
        ("list", "dlp_allowlist_paths", "Chemins allowlist DLP (1 par ligne)", "Exclusions explicites de l'analyse."),
        ("bool", "remediation_auto_backup", "Sauvegarde auto avant correction", "Crée un fichier .bak avant toute écriture."),
        ("int", "remediation_max_backups_keep", "Nombre de sauvegardes conservées", "Rotation automatique des .bak.", None, 1, 50, "", "bak"),
    ),
    "logging": (
        ("select", "log_level", "Niveau de journalisation", "Seuil minimal enregistré.", None, (("DEBUG", "DEBUG"), ("INFO", "INFO"), ("WARN", "WARN"), ("ERROR", "ERROR"))),
        ("bool", "log_verbose", "Mode Verbose par défaut", "Inclut les entrées de diagnostic détaillées."),
        ("int", "log_max_entries", "Entrées max en mémoire", "Limite de rétention logique.", None, 100, 50000, "", "entrées"),
        ("int", "log_max_file_mb", "Taille max fichier journal", "Rotation automatique au dépassement.", None, 1, 100, "", "MiB"),
        ("int", "log_retention_days", "Rétention des journaux", "Durée de conservation avant purge.", None, 1, 365, "", "jours"),
        ("bool", "llm_export_anonymize", "Anonymiser les exports LLM par défaut", "Masque chemins home, hôte, IP LAN et emails."),
        ("int", "llm_export_max_lines", "Lignes max export LLM", "Garde le contexte compact.", None, 20, 2000, "", "L"),
        ("str", "llm_target_model_hint", "Indication modèle cible LLM", "Ajoutée à l'en-tête d'export.", None, "Neon High + Helium Med"),
    ),
    "cleanup": (
        ("int", "wal_bloat_mb_threshold", "Seuil alerte SQLite WAL", "Avertit si un fichier -wal dépasse ce seuil.", None, 1, 4096, "", "MiB"),
        ("int", "cargo_cache_warn_mb", "Seuil alerte cache Cargo", "Alerte de volume sur ~/.cargo.", None, 64, 102400, "", "MiB"),
        ("float", "cleanup_tmp_min_age_hours", "Âge min fichiers temporaires", "Protection des fichiers récents.", None, 0, 8760, "1", "h"),
        ("bool", "cleanup_include_cargo_src", "Inclure registry/src Cargo", "Propose les sources Cargo au nettoyage."),
        ("bool", "sqlite_auto_maintain_on_sync", "Maintenance SQLite pendant sync", "Exécute checkpoint PASSIVE et optimize."),
        ("list", "cleanup_exclude_paths", "Chemins exclus du nettoyage (1 par ligne)", "Protégés contre toute suppression."),
    ),
    "updates": (
        ("int", "github_check_ttl_seconds", "Durée cache vérif GitHub", "Évite les appels API répétés.", None, 60, 604800, "", "s"),
        ("bool", "auto_update_in_background", "Vérification auto en arrière-plan", "Contrôle périodique des versions."),
        ("bool", "auto_install_missing_tools", "Installation auto des outils manquants", "Active l'installation guidée."),
        ("str", "github_token_env_var", "Variable env token GitHub", "Nom de variable uniquement, jamais un secret.", None, "GITHUB_TOKEN"),
    ),
    "radar": (
        ("bool", "radar_enabled", "Activer le Radar GitHub", "Découverte d'outils, plugins et skills."),
        ("bool", "radar_translate_fr", "Traduction automatique en français", "Affiche aussi l'original EN dépliable."),
        ("int", "radar_cache_ttl_seconds", "Durée cache Radar", "Temps de conservation du cache local.", None, 60, 604800, "", "s"),
        ("int", "radar_max_results", "Nombre maximal de résultats", "Cartes affichées dans la grille.", None, 1, 50, "", "dépôts"),
        ("int", "radar_min_stars", "Nombre minimal d'étoiles", "Filtre qualité des dépôts GitHub.", None, 0, 100000, "", "étoiles"),
        ("list", "radar_ecosystems", "Écosystèmes Radar (1 par ligne)", "Valeurs : antigravity, claude-code, codex, gemini-cli, cursor, windsurf, opencode, mcp, dev-cli."),
        ("list", "radar_install_mirror_agents", "Agents miroir à l'installation (1 par ligne)", "Valeurs : antigravity, claude-code, codex."),
        ("list", "radar_custom_blocked_terms", "Termes bloqués personnalisés (1 par ligne)", "Exclut les dépôts correspondants."),
    ),
    "ui": (
        ("select", "ui_language", "Langue de l'interface", "Langue par défaut des rapports.", None, (("fr", "Français"), ("en", "English"))),
        ("select", "ui_default_palette", "Palette Material Design 3", "Appliquée aussi en direct dans ce navigateur.", "cfg-pal-sel", (("teal", "Teal"), ("sage", "Sage"), ("slate", "Slate"), ("amber", "Amber"))),
        ("select", "ui_default_theme", "Thème", "Clair, sombre ou automatique.", "cfg-theme-sel", (("auto", "Auto (système)"), ("light", "Clair"), ("dark", "Sombre"))),
        ("select", "ui_default_tab", "Onglet par défaut", "Vue affichée au démarrage.", None, (("overview", "Aperçu"), ("projects", "Projets"), ("cleaner", "Nettoyage"), ("toolchain", "MCP"), ("radar", "Radar"), ("logs", "Logs"), ("settings", "Paramètres"), ("about", "À propos"))),
        ("int", "web_default_port", "Port serveur web (0 = auto)", "Utilisé par agy-sync --web.", None, 0, 65535, "", "port"),
        ("bool", "web_auto_open_browser", "Ouvrir le navigateur automatiquement", "Lance l'URL locale au démarrage."),
        ("bool", "web_auto_shutdown_on_close", "Fermer automatiquement le serveur à la fermeture de la fenêtre", "Arrête le processus local dès que la fenêtre est fermée."),
        ("bool", "web_app_window_mode", "Mode fenêtre application", "Ouvre Chromium en mode --app si présent."),
        ("bool", "auto_redirect_synthesis", "Ouvrir la Synthèse en fin d'analyse", "Bascule automatiquement vers la vue Synthèse après un scan."),
        ("bool", "desktop_notifications_enabled", "Notifications bureau", "Affiche une alerte en fin de tâche."),
    ),
}


def _build_settings_section(cfg_snap: dict[str, Any], live_mode: bool) -> str:
    esc = _esc
    portable = bool(getattr(_cfg, "PORTABLE_MODE", False))
    mode_badge = (
        '<span id="cfg-mode-badge" class="pill primary">Mode Portable</span>'
        if portable
        else '<span id="cfg-mode-badge" class="pill ok">Mode Standard</span>'
    )
    roots_li = "".join(f"<li><code>{esc(r)}</code></li>" for r in (cfg_snap.get("project_roots") or []) if str(r).strip()) or '<li class="muted">Aucun dossier configuré.</li>'
    extra_li = "".join(f"<li><code>{esc(p)}</code></li>" for p in (cfg_snap.get("extra_projects") or []) if str(p).strip()) or '<li class="muted">Aucun projet additionnel.</li>'
    gh_repos = cfg_snap.get("github_repos") if isinstance(cfg_snap.get("github_repos"), dict) else {}
    repos_li = "".join(f"<li><strong>{esc(k)}</strong><code>{esc(v)}</code></li>" for k, v in gh_repos.items()) or '<li class="muted">Aucun dépôt configuré.</li>'
    ignored = [str(x).strip() for x in (cfg_snap.get("radar_ignored_repos") or []) if str(x).strip()]
    ignored_li = "".join(
        f"<li><code>{esc(repo)}</code>"
        + (f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-cfg-restore="{esc(repo)}">Réactiver</button>' if live_mode else "")
        + "</li>"
        for repo in ignored
    ) or '<li class="muted">Aucun dépôt ignoré.</li>'
    cfg_path_str = str(getattr(_cfg, "CONFIG_PATH", ""))

    tabs = "".join(
        f'<button type="button" class="m3-chip cfg-cat" data-cfg-filter="{cid}" aria-pressed="{"true" if cid == "all" else "false"}">{esc(lbl)}</button>'
        for cid, lbl in (("all", "Toutes"), *((c[0], c[1]) for c in _CFG_CATS))
    )
    extras = {
        "workspaces": (
            f'<p class="muted">Fichier : <code>{esc(cfg_path_str)}</code></p>'
            f'<h4>Dossiers racines (project_roots)</h4><ul id="cfg-roots-list" class="cfg-list">{roots_li}</ul>'
            f'<h4>Projets additionnels (extra_projects)</h4><ul id="cfg-extra-list" class="cfg-list">{extra_li}</ul>'
        ),
        "updates": f'<h4>Dépôts suivis (github_repos)</h4><ul id="cfg-repos-list" class="cfg-list">{repos_li}</ul>',
        "radar": f'<h4>Dépôts ignorés (radar_ignored_repos)</h4><ul id="cfg-ignored-list" class="cfg-list">{ignored_li}</ul>',
    }
    cards = "".join(
        f'<article class="m3-card cfg-card" data-cfg-cat="{cid}"><h3>{esc(title)}</h3>'
        + "".join(_render_cfg_field(f, cfg_snap) for f in _CFG_SCHEMA.get(cid, ()))
        + extras.get(cid, "")
        + "</article>"
        for cid, _, title in _CFG_CATS
    )
    copy_btn = (
        f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" '
        f'data-copy="{esc(cfg_path_str)}" data-toast="Chemin config.json copié" '
        f'data-label="Copier chemin config.json">{_ICONS["copy"]}<span>Copier chemin config.json</span></button>'
    )
    bar_actions = (
        '<div class="sec-actions">'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="cfg-reset">Réinitialiser</button>'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="cfg-export">Exporter JSON</button>'
        f'{copy_btn}'
        '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-live-act="cfg-save">Enregistrer</button></div>'
        if live_mode
        else copy_btn
    )
    msg_init = "Modifiez les champs puis cliquez sur Enregistrer." if live_mode else "Mode statique : modifiez config.json localement."
    return (
        f'<section id="settings" class="view" aria-labelledby="cfg-h"><div class="sec-head"><h2 id="cfg-h">Paramètres</h2><div class="sec-actions">{mode_badge}</div></div>'
        f'<div class="cfg-tabs" role="group" aria-label="Catégories de paramètres">{tabs}</div>'
        f'<div class="cfg-grid">{cards}</div>'
        f'<div class="cfg-bar"><span id="cfg-msg" class="muted" role="status" aria-live="polite">{msg_init}</span>{bar_actions}</div></section>'
    )


def _build_about_section() -> str:
    esc, mode_lbl = _esc, "Portable" if bool(getattr(_cfg, "PORTABLE_MODE", False)) else "Standard"
    return (
        f'<section id="about" class="view" aria-labelledby="about-h"><div class="sec-head"><h2 id="about-h">À propos</h2><span class="pill primary">v{esc(_cfg.VERSION)}</span></div>'
        '<div class="two-col"><article class="m3-card"><h3>Développement &amp; Contact</h3><dl class="about-dl">'
        '<dt>Développement</dt><dd><strong>Crokaert Johan</strong></dd>'
        '<dt>Email</dt><dd><a href="mailto:crokaertjohan@gmail.com">crokaertjohan@gmail.com</a></dd>'
        '<dt>Téléphone</dt><dd><a href="tel:+32498561036">0498/56.10.36</a></dd>'
        f'<dt>GitHub</dt><dd><a class="m3-btn m3-btn-tonal m3-btn-sm" href="https://github.com/Utaku08" target="_blank" rel="noopener noreferrer">{_ICONS["github"]}<span>github.com/Utaku08</span></a></dd>'
        '</dl></article><article class="m3-card"><h3>Spécifications techniques</h3><dl class="about-dl">'
        f'<dt>Version</dt><dd><code>v{esc(_cfg.VERSION)}</code></dd><dt>Environnement</dt><dd>{esc(_os_label())} ({esc(mode_lbl)})</dd>'
        '<dt>Architecture</dt><dd>Python stdlib, 0 dépendance externe</dd>'
        '<dt>Raccourcis</dt><dd><kbd>1</kbd> à <kbd>9</kbd> vues, <kbd>/</kbd> recherche, <kbd>t</kbd> thème, <kbd>Échap</kbd> fermer</dd>'
        '</dl></article></div></section>'
    )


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


def _build_toolchain_section(
    toolchain: dict[str, Any],
    mcp_status: str,
    mcp_html: str,
    dlp_total: int,
    dlp_html: str,
    toolchain_actions_html: str,
    live_mode: bool,
) -> str:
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
    det_cnt = sum(1 for k in ordered_ids if isinstance(ag_map.get(k), dict) and ag_map[k].get("installed"))
    tot_cnt = len(ag_map) if ag_map else len(_AGENT_LABELS)
    tiles: list[str] = []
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
            tiles.append(
                f'<div class="agent-tile {"is-inst" if inst else "is-abs"}">'
                f'<div class="agent-top"><strong>{esc(nm)}</strong>'
                f'<span class="pill {"ok" if inst else "muted"}">{"Installé" if inst else "Absent"}</span></div>'
                f'<div class="muted num">{esc(ver_txt)} | {pc} plugin(s), {sc} skill(s)</div>'
                f'<div class="agent-paths">{p_html}</div></div>'
            )
    agents_grid_html = f'<div id="agents-grid" class="agents-grid">{"".join(tiles) if tiles else "<p class=\"muted\">Aucun agent IA sondé lors de cette analyse.</p>"}</div>'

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
    if not p_targets:
        p_badge_cls, p_badge_txt = "muted", "Non mesuré"
    elif outdated:
        p_badge_cls, p_badge_txt = "warn", f"{len(outdated)} obsolète(s)"
    else:
        p_badge_cls, p_badge_txt = "ok", "Synchronisé"
    st_lbl_map = {"synced": ("Synchronisé", "ok"), "outdated": ("Obsolète", "warn"), "missing": ("Absent", "muted")}
    p_lis: list[str] = []
    for tkey, tlbl in _PARITY_LABELS:
        ti = p_targets.get(tkey) if isinstance(p_targets.get(tkey), dict) else {}
        tst = str(ti.get("status") or "missing")
        slbl, scls = st_lbl_map.get(tst, (tst, "muted"))
        tver = f'v{ti["version"]}' if ti.get("version") else "-"
        tpath = str(ti.get("path") or "-")
        p_lis.append(
            f'<li class="parity-row"><div class="parity-meta"><span class="pill {scls}">{esc(slbl)}</span>'
            f'<strong>{esc(tlbl)}</strong><span class="tag num">{esc(tver)}</span></div><code class="inv-path">{esc(tpath)}</code></li>'
        )
    p_btn_html = (
        f'<button type="button" id="parity-sync-btn" class="m3-btn {"m3-btn-filled" if outdated else "m3-btn-tonal"} m3-btn-sm" data-live-act="parity-sync">Synchroniser Portable &amp; Installé</button>'
        if live_mode
        else f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="bash scripts/linux/install_portable_desktop.sh" data-toast="Commande copiée" data-label="Copier commande sync">{_ICONS["copy"]}<span>Copier commande sync</span></button>'
    )
    return (
        f'<section id="toolchain" class="view" aria-labelledby="tc-h"><div class="sec-head"><h2 id="tc-h">Outils &amp; Agents</h2><div class="sec-actions">{toolchain_actions_html}</div></div>'
        f'<article class="m3-card" id="agents-eco-card"><div class="card-head"><h3>Écosystème Codeurs IA Détectés</h3><span id="agents-det-cnt" class="pill primary num">{det_cnt} / {tot_cnt} détecté(s)</span></div>{agents_grid_html}</article>'
        f'<article class="m3-card" id="inv-card"><div class="card-head"><h3>Plugins &amp; Skills Installés</h3><span id="inv-cnt" class="pill primary num">{len(plugins)} plugin(s), {len(skills)} skill(s)</span></div>'
        f'<div class="toolbar"><label class="sr-only" for="inv-q">Rechercher plugins et skills</label><input type="search" id="inv-q" class="logs-search" placeholder="Filtrer par nom, agent, pack ou chemin" autocomplete="off"><div class="flt-group" role="group" aria-label="Filtrer par agent">{inv_chips}</div></div>'
        f'<ul id="inv-list" class="inv-list">{"".join(inv_rows)}</ul><p id="inv-empty" class="muted empty-msg"{" hidden" if inv_rows else ""}>Aucun plugin ou skill ne correspond au filtre.</p></article>'
        f'<div class="two-col"><article class="m3-card" id="parity-card"><div class="card-head"><h3>Parité Portable / Installé / .deb</h3><span id="parity-badge" class="pill {p_badge_cls}">{esc(p_badge_txt)}</span></div>'
        f'<ul id="parity-list" class="parity-list">{"".join(p_lis)}</ul><div class="card-foot">{p_btn_html}</div></article>'
        f'<article class="m3-card"><h3>MCP ({esc(mcp_status)})</h3>{mcp_html}</article>'
        f'<article class="m3-card"><h3>Alertes DLP ({esc(dlp_total)} réelle(s))</h3>{dlp_html}</article></div></section>'
    )


def _build_synthesis_section(toolchain: dict[str, Any], results: list[dict[str, Any]]) -> str:
    esc = _esc
    synth = toolchain.get("last_run_synthesis") if isinstance(toolchain.get("last_run_synthesis"), dict) else {}
    mode_map = {"quick": "Sync rapide", "forensic": "Audit profond", "force": "Analyse forcée"}
    if not synth:
        body = '<article class="m3-card"><p class="muted">Aucune synthèse enregistrée. Lancez Sync rapide ou Audit profond pour générer le récapitulatif.</p></article>'
        meta = "En attente"
    else:
        m_lbl = mode_map.get(str(synth.get("mode") or "quick"), str(synth.get("mode") or "quick"))
        el_s = float(synth.get("elapsed_s") or 0.0)
        p_tot, p_upd = int(synth.get("projects_total") or len(results)), int(synth.get("projects_updated") or 0)
        f_sc = int(synth.get("files_scanned") or 0)
        hits, misses = int(synth.get("cache_hits") or 0), int(synth.get("cache_misses") or 0)
        c_ratio = f"{round((hits * 100) / (hits + misses))}%" if (hits + misses) > 0 else "N/A"
        hb, ha = synth.get("health_before"), synth.get("health_after")
        hs_pair = f"{hb if hb is not None else '-'} -> {ha if ha is not None else '-'}"
        sec_sum = toolchain.get("security_summary") if isinstance(toolchain.get("security_summary"), dict) else {}
        dlp_tot = int(sec_sum.get("dlp_findings_total") or 0)
        meta = f"{m_lbl} | {el_s:.1f}s"
        actions = [a for a in (synth.get("top_actions") or []) if isinstance(a, dict)]
        act_lis = "".join(
            f'<li class="synth-row"><span>{esc(a.get("label") or a.get("id") or "")}</span>'
            f'<span class="pill {"err" if a.get("severity") == "critical" else ("warn" if a.get("severity") == "warn" else "primary")}">{esc(a.get("severity") or "info")}</span></li>'
            for a in actions[:8]
        ) or '<li class="muted">Aucune action prioritaire.</li>'
        nw, rw = len(synth.get("new_warnings") or []), len(synth.get("resolved_warnings") or [])
        flagged: list[str] = []
        for r in results:
            if not isinstance(r, dict):
                continue
            g = r.get("graph") if isinstance(r.get("graph"), dict) else {}
            w_c = len(r.get("warnings") or [])
            d_c = int(r.get("doc_drift_count") or 0)
            dlp_c, _ = _proj_dlp_counts(r)
            cyc_c = len(g.get("cycles")) if isinstance(g.get("cycles"), list) else int(g.get("cycles") or 0)
            act_s = str(g.get("action") or "")
            changed = act_s not in {"", "unchanged", "skipped", "cached"}
            if changed or w_c or d_c or dlp_c or cyc_c:
                pills = "".join([
                    f'<span class="pill primary">{esc(act_s)}</span>' if changed else "",
                    f'<span class="pill warn">{w_c} warn</span>' if w_c else "",
                    f'<span class="pill err">{dlp_c} DLP</span>' if dlp_c else "",
                    f'<span class="pill muted">{d_c} drift</span>' if d_c else "",
                    f'<span class="pill warn">{cyc_c} cycle(s)</span>' if cyc_c else "",
                ])
                flagged.append(f'<li class="synth-row"><strong>{esc(r.get("name") or "?")}</strong><div class="chip-row">{pills}</div></li>')
            if len(flagged) >= 12:
                break
        body = (
            '<div class="kpi-grid">'
            f'<div class="m3-card"><div class="kpi-label">Mode &amp; Durée</div><div class="kpi-val">{esc(m_lbl)}</div><div class="kpi-sub"><span class="num">{el_s:.2f}s</span></div></div>'
            f'<div class="m3-card"><div class="kpi-label">Projets mis à jour</div><div class="kpi-val">{p_upd} / {p_tot}</div><div class="kpi-sub"><span class="num">{f_sc} fichier(s) scanné(s)</span></div></div>'
            f'<div class="m3-card"><div class="kpi-label">Cache SHA-256</div><div class="kpi-val">{esc(c_ratio)}</div><div class="kpi-sub"><span class="num">{hits} hits / {misses} misses</span></div></div>'
            f'<div class="m3-card"><div class="kpi-label">Score de santé</div><div class="kpi-val">{esc(hs_pair)}</div><div class="kpi-sub">{_delta_pill(synth.get("health_delta"))}</div></div>'
            f'<div class="m3-card"><div class="kpi-label">Drift / Warn / DLP</div><div class="kpi-val {"err" if dlp_tot else "ok"}">{dlp_tot} DLP</div><div class="kpi-sub">{_delta_pill(synth.get("drift_delta"), invert=True)}{_delta_pill(synth.get("warn_delta"), invert=True)}</div></div>'
            f'<div class="m3-card"><div class="kpi-label">Écosystème IA</div><div class="kpi-val">{int(synth.get("agents_detected_count") or 0)} agent(s)</div><div class="kpi-sub"><span class="num">{int(synth.get("plugins_count") or 0)} plugin(s), {int(synth.get("skills_count") or 0)} skill(s)</span></div></div></div>'
            '<div class="two-col">'
            f'<article class="m3-card"><h3>Actions &amp; Évolution</h3><p class="muted num">Alertes : +{nw} nouvelle(s), -{rw} résolue(s)</p><ul class="synth-list">{act_lis}</ul></article>'
            f'<article class="m3-card"><h3>Projets modifiés ou signalés</h3><ul class="synth-list">{"".join(flagged) or "<li class=\"muted\">Aucun projet modifié ou signalé.</li>"}</ul></article></div>'
        )
    return (
        f'<section id="synthesis" class="view" aria-labelledby="synth-h"><div class="sec-head"><h2 id="synth-h">Synthèse du scan</h2><span id="synth-meta" class="pill primary num">{esc(meta)}</span></div>'
        f'<div id="synth-body">{body}</div>'
        '<div class="card-foot"><a class="m3-btn m3-btn-filled" href="#projects" data-view-jump="projects">Voir Projets</a>'
        '<a class="m3-btn m3-btn-tonal" href="#logs" data-view-jump="logs">Ouvrir Logs &amp; Remédiation</a>'
        '<a class="m3-btn m3-btn-outlined" href="#overview" data-view-jump="overview">Retour Aperçu</a></div></section>'
    )


def write_html_dashboard(
    results: list[dict[str, Any]],
    toolchain: dict[str, Any],
    health_score: int | None,
    out_path: Path | None = None,
    dry_run: bool = False,
    *,
    output_path: Path | None = None,
    live_mode: bool = False,
    api_token: str = "",
) -> Path:
    """Write a self-contained offline Material Design 3 Edge-to-Edge HTML5 dashboard."""
    esc = _esc
    redacted_mask = _cfg._REDACTED_MASK
    target = (
        out_path
        if out_path is not None
        else (output_path if output_path is not None else _cfg.DASHBOARD_HTML)
    )
    gen_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cfg_snap = _read_current_config()

    prev_report = _cfg.load_report_json(_cfg.PREV_REPORT_JSON)
    cur_snap = {"health_score": health_score, "projects": results, "toolchain": toolchain}
    run_delta = _cfg.compute_run_delta(prev_report, cur_snap) if prev_report else {}
    try:
        remediations = list_available_remediations(cur_snap, cfg_snap)
    except Exception:
        remediations = []

    ui_vals = [int(r["ui_score"]) for r in results if isinstance(r.get("ui_score"), (int, float))]
    avg_ui_num = round(sum(ui_vals) / len(ui_vals)) if ui_vals else None
    avg_ui = f"{avg_ui_num}/100" if avg_ui_num is not None else "N/A"
    prev_ui_num = _avg_ui(list(prev_report.get("projects") or [])) if prev_report else None
    ui_delta = (avg_ui_num - prev_ui_num) if (avg_ui_num is not None and prev_ui_num is not None) else None

    sec_sum = toolchain.get("security_summary") or {}
    dlp_total = sec_sum.get("dlp_findings_total")
    if dlp_total is None:
        dlp_total = sum(_proj_dlp_counts(r)[0] for r in results)
    dlp_total = int(dlp_total or 0)

    dlp_fixtures_total = sec_sum.get("test_fixture_total")
    if dlp_fixtures_total is None:
        dlp_fixtures_total = sum(_proj_dlp_counts(r)[1] for r in results)
    dlp_fixtures_total = int(dlp_fixtures_total or 0)

    prev_dlp: int | None = None
    if prev_report:
        p_tc = prev_report.get("toolchain") or {}
        p_sec = p_tc.get("security_summary") or {}
        if p_sec.get("dlp_findings_total") is not None:
            prev_dlp = int(p_sec["dlp_findings_total"])
        else:
            prev_dlp = sum(
                _proj_dlp_counts(p)[0]
                for p in (prev_report.get("projects") or [])
                if isinstance(p, dict)
            )
    dlp_delta = (dlp_total - prev_dlp) if prev_dlp is not None else None

    drift_total = sum(int(r.get("doc_drift_count", 0) or 0) for r in results)
    drift_proj_cnt = sum(1 for r in results if int(r.get("doc_drift_count", 0) or 0) > 0)
    drift_delta = run_delta.get("drift_delta") if prev_report else None

    mcp = toolchain.get("mcp_audit") or {}
    mcp_status = str(mcp.get("status") or "N/A")
    skills_cnt = int(toolchain.get("skills_count", 0) or 0)
    prev_skills: int | None = None
    if prev_report:
        p_sk = (prev_report.get("toolchain") or {}).get("skills_count")
        if isinstance(p_sk, int) and not isinstance(p_sk, bool):
            prev_skills = p_sk
    skills_delta = (skills_cnt - prev_skills) if prev_skills is not None else None

    sp_map = toolchain.get("skill_packs") or {}
    packs_cnt = len(sp_map) if isinstance(sp_map, dict) else 0
    untracked_cnt = len(toolchain.get("untracked_skills") or [])
    storage = toolchain.get("storage_breakdown") or {}

    hs_valid = isinstance(health_score, int) and not isinstance(health_score, bool)
    hs_display = f"{health_score}/100" if hs_valid else "N/A"
    hs_pct = max(0, min(100, health_score)) if hs_valid else 0
    hs_cls = (
        "ok"
        if (hs_valid and health_score >= 85)
        else ("warn" if (hs_valid and health_score >= 65) else ("err" if hs_valid else "muted"))
    )
    hs_status = (
        "Sain"
        if (hs_valid and health_score >= 85)
        else ("Attention" if (hs_valid and health_score >= 65) else ("Critique" if hs_valid else "Inconnu"))
    )
    hs_delta = run_delta.get("health_delta") if prev_report else None

    tools_map = toolchain.get("tools") if isinstance(toolchain.get("tools"), dict) else {}
    cm_info = toolchain.get("context_mode") or tools_map.get("context-mode") or {}
    cm_installed = bool(cm_info.get("plugin_installed") or cm_info.get("version"))
    cm_ver_str = str(cm_info.get("plugin_version") or cm_info.get("version") or ("OK" if cm_installed else "N/A"))
    cm_db_mb = float(cm_info.get("db_size_mb") or 0.0)
    cm_cls = "ok" if cm_installed else "warn"

    adb_info = toolchain.get("adb_info") or tools_map.get("adb") or {}
    adb_ok = bool(adb_info.get("installed") or adb_info.get("path") or adb_info.get("version"))
    adb_str = str(adb_info.get("version") or "OK") if adb_ok else "N/A"
    adb_cls = "ok" if adb_ok else "warn"

    node_info = toolchain.get("node_info") or tools_map.get("node") or {}
    node_ver = str(node_info.get("version") or "N/A")
    node_sqlite_ok = bool(node_info.get("sqlite_ok"))

    raw_bd = toolchain.get("health_breakdown")
    hs_items_html: list[str] = []
    if isinstance(raw_bd, list) and raw_bd:
        for item in raw_bd:
            if not isinstance(item, dict):
                continue
            delta = item.get("delta", 0)
            reason = str(item.get("reason") or "")
            src = str(item.get("source") or "")
            label = f"{src}: {reason}" if src and reason else (reason or src or "penalty")
            hs_items_html.append(f'<li><span class="err num">{esc(delta)} pts</span>: {esc(label)}</li>')
    else:
        for part in _health_breakdown_parts(results, toolchain):
            tokens = str(part).split(" ", 1)
            pts = tokens[0]
            why = tokens[1] if len(tokens) > 1 else ""
            hs_items_html.append(f'<li><span class="err num">{esc(pts)} pts</span>: {esc(why)}</li>')
    hs_bd_count = len(hs_items_html)
    hs_bd_body = (
        f'<ul class="bd-list">{"".join(hs_items_html)}</ul>'
        if hs_items_html
        else '<p class="ok-txt">0 déduction</p>'
    )

    mcp_servers = list(mcp.get("servers") or [])
    cnt_stdio = 0
    cnt_remote = 0
    cnt_disabled = 0
    mcp_srv_rows: list[str] = []
    for srv in mcp_servers:
        if not isinstance(srv, dict):
            continue
        is_dis = bool(srv.get("disabled")) or str(srv.get("status", "")).upper() == "DISABLED"
        transport = str(srv.get("transport") or "stdio").lower()
        is_remote = transport in {"http", "sse"}
        if is_dis:
            cnt_disabled += 1
            t_badge = '<span class="pill muted">disabled</span>'
        elif is_remote:
            cnt_remote += 1
            t_badge = f'<span class="pill primary">remote ({esc(transport)})</span>'
        else:
            cnt_stdio += 1
            t_badge = '<span class="pill muted">stdio</span>'
        st = str(srv.get("status") or ("DISABLED" if is_dis else "OK")).upper()
        st_cls = "muted" if st == "DISABLED" else _badge_cls(st)
        raw_tgt = srv.get("url") if is_remote else (srv.get("command") or "")
        safe_tgt = _strip_scheme(raw_tgt) if raw_tgt else "-"
        mcp_srv_rows.append(
            f'<li><span class="pill {st_cls}">{esc(st)}</span> {t_badge} '
            f'<strong>{esc(srv.get("name", "?"))}</strong> '
            f'<code class="muted">{esc(safe_tgt)}</code></li>'
        )

    proj_rows: list[str] = []
    sheet_templates: list[str] = []
    for idx, r in enumerate(results):
        g = r.get("graph") or {}
        sec = r.get("security") or {}
        adv = r.get("advisor") or {}
        name = str(r.get("name") or "?")
        path_str = str(r.get("path") or name)
        top_act = str((adv.get("priority_actions") or [{}])[0].get("tag", "-"))
        code_files = int(r.get("code_files", 0) or 0)
        nodes = int(g.get("nodes", 0) or 0)
        edges = int(g.get("edges", 0) or 0)
        raw_cycles = g.get("cycles", 0)
        cycles_cnt = len(raw_cycles) if isinstance(raw_cycles, list) else int(raw_cycles or 0)
        cycle_details = (
            raw_cycles
            if isinstance(raw_cycles, list)
            else list(g.get("cycle_paths") or g.get("cycles_detail") or [])
        )
        ui_num = r.get("ui_score")
        ui_txt = f"{ui_num}" if ui_num is not None else "-"
        ui_sort = ui_num if ui_num is not None else -1
        ui_low_flag = "1" if (isinstance(ui_num, (int, float)) and ui_num < 80) else "0"
        dlp_cnt, dlp_fix_cnt = _proj_dlp_counts(r)
        dlp_sort = dlp_cnt if sec.get("scanned") else -1
        if sec.get("scanned"):
            dlp_cell_html = (
                f'<span class="err num">{dlp_cnt}</span>'
                if dlp_cnt > 0
                else (
                    f'<span class="muted num">0 ({dlp_fix_cnt}f)</span>'
                    if dlp_fix_cnt > 0
                    else '<span class="ok num">0</span>'
                )
            )
        else:
            dlp_cell_html = '<span class="muted">-</span>'
        drift_cnt = int(r.get("doc_drift_count", 0) or 0)
        w_cnt = len(list(r.get("warnings") or []))
        raw_mono = r.get("monoliths_split", 0)
        mono_cnt = len(raw_mono) if isinstance(raw_mono, list) else int(raw_mono or 0)
        routing = str(adv.get("model_routing") or "-")

        drift_missing = list(r.get("doc_drift_missing") or [])
        drift_sugs = list(r.get("doc_drift_suggestions") or [])
        raw_gods = g.get("god_nodes") or r.get("god_nodes") or []
        god_labels: list[str] = []
        for gn in raw_gods[:8]:
            if isinstance(gn, (list, tuple)) and len(gn) >= 2:
                god_labels.append(f"{gn[0]} ({gn[1]})")
            elif isinstance(gn, dict):
                god_labels.append(f"{gn.get('label') or gn.get('id') or '?'} ({gn.get('degree', '?')})")
            else:
                god_labels.append(str(gn))
        rec_skills = [str(s) for s in (r.get("recommended_skills") or []) if s]

        prompt_text = _cfg.build_antigravity_prompt(
            name,
            path_str,
            code_files=code_files,
            nodes=nodes,
            edges=edges,
            cycles_cnt=cycles_cnt,
            mono_cnt=mono_cnt,
            drift_cnt=drift_cnt,
            warnings_cnt=w_cnt,
            dlp_cnt=dlp_cnt,
            routing=routing,
            routing_reason=str(adv.get("routing_reason") or ""),
            top_action=top_act,
            god_nodes=list(raw_gods),
            recommended_skills=rec_skills,
            priority_actions=list(adv.get("priority_actions") or []),
        )

        drift_items: list[str] = []
        if drift_sugs:
            for s in drift_sugs[:12]:
                if isinstance(s, dict):
                    doc_f = str(s.get("doc") or "?")
                    miss = str(s.get("missing") or "?")
                    sug = str(s.get("suggestion") or "")
                    sug_html = f" (peut-être <code>{esc(sug)}</code>)" if sug else ""
                    fix_btn = (
                        _remed_btn(
                            "fix_doc_drift_ref",
                            {"project_path": path_str, "doc": doc_f, "missing": miss, "suggestion": sug},
                            "Corriger Drift",
                            f"Corriger {doc_f}",
                            "m3-btn m3-btn-tonal m3-btn-sm remed-inline",
                        )
                        if (live_mode and doc_f != "?" and miss != "?" and sug and miss != sug)
                        else ""
                    )
                    drift_items.append(f"<li><code>{esc(doc_f)}</code>: <code>{esc(miss)}</code>{sug_html}{fix_btn}</li>")
        elif drift_missing:
            for m in drift_missing[:12]:
                drift_items.append(f"<li><code>{esc(m)}</code></li>")
        drift_html = (
            f"<ul>{''.join(drift_items)}</ul>" if drift_items else '<p class="muted">Aucune référence cassée.</p>'
        )

        if cycle_details:
            cyc_html = (
                "<ul>"
                + "".join(
                    f"<li><code>{esc(' > '.join(str(x) for x in cyc) if isinstance(cyc, (list, tuple)) else cyc)}</code></li>"
                    for cyc in cycle_details[:6]
                )
                + "</ul>"
            )
        elif cycles_cnt > 0:
            cyc_html = f'<p class="warn-txt">{cycles_cnt} cycle(s) détecté(s) (voir FORENSIC_REPORT.md).</p>'
        else:
            cyc_html = '<p class="ok-txt">0 cycle d\'import.</p>'

        god_html = (
            '<div class="chip-row">'
            + "".join(f'<span class="tag"><code>{esc(gl)}</code></span>' for gl in god_labels)
            + "</div>"
            if god_labels
            else '<p class="muted">Aucun god node enregistré.</p>'
        )
        skills_html = (
            '<div class="chip-row">'
            + "".join(f'<span class="pill primary">{esc(sk)}</span>' for sk in rec_skills[:12])
            + "</div>"
            if rec_skills
            else '<p class="muted">Aucun skill additionnel suggéré.</p>'
        )

        search_blob = f"{name} {path_str} {routing} {top_act} {' '.join(rec_skills)}".lower()
        tpl_id = f"proj-tpl-{idx}"
        proj_rows.append(
            f'<tr class="p-row" data-search="{esc(search_blob)}" '
            f'data-warn="{"1" if w_cnt else "0"}" data-drift="{"1" if drift_cnt else "0"}" '
            f'data-ui-low="{ui_low_flag}" data-cycles="{"1" if cycles_cnt else "0"}" '
            f'data-mono="{"1" if mono_cnt else "0"}" data-dlp="{"1" if dlp_cnt else "0"}">'
            f'<td data-label="Project"><button type="button" class="row-btn sheet-open" '
            f'data-tpl="{tpl_id}" data-sheet-title="{esc(name)}" '
            f'aria-label="Ouvrir les détails pour {esc(name)}">'
            f'{_ICONS["inspect"]}<span>{esc(name)}</span></button></td>'
            f'<td class="num" data-label="Files" data-v="{code_files}">{code_files}</td>'
            f'<td class="num" data-label="Graph (N/E)" data-v="{nodes}">{nodes}/{edges}</td>'
            f'<td class="num" data-label="Cycles" data-v="{cycles_cnt}">{cycles_cnt}</td>'
            f'<td class="num" data-label="UI" data-v="{esc(ui_sort)}">{esc(ui_txt)}</td>'
            f'<td class="num" data-label="DLP" data-v="{esc(dlp_sort)}">{dlp_cell_html}</td>'
            f'<td class="num" data-label="Drift" data-v="{drift_cnt}">{drift_cnt}</td>'
            f'<td class="num" data-label="Warn" data-v="{w_cnt}">{w_cnt}</td>'
            f'<td data-label="Routing"><span class="pill {_badge_cls(routing)}">{esc(routing)}</span></td>'
            f'<td data-label="Top Action">{esc(top_act)}</td>'
            "</tr>"
        )
        dlp_find_lis = "".join(
            f'<li><span class="pill {"muted" if str(f.get("severity") or "").lower() == "test_fixture" else "err"}">'
            f'{esc(f.get("severity", "?"))}</span> <code>{esc(f.get("location", "?"))}</code> '
            f'({esc(f.get("rule", "?"))}) <code>{esc(redacted_mask)}</code></li>'
            for f in (sec.get("findings") or [])[:12]
            if isinstance(f, dict)
        )
        dlp_sheet_html = f"<ul>{dlp_find_lis}</ul>" if dlp_find_lis else '<p class="ok-txt">0 alerte DLP.</p>'
        deep_btn = (
            f'<button type="button" class="m3-btn m3-btn-tonal" data-sync-project="{esc(name)}">Audit profond (ce projet)</button>'
            + _remed_btn("fix_sqlite_maintain", {"project_path": path_str}, "Optimiser SQLite", f"SQLite: {name}", "m3-btn m3-btn-outlined")
            if live_mode
            else ""
        )
        sheet_templates.append(
            f'<template id="{tpl_id}"><div class="sheet-sec">'
            f'<p class="muted"><code>{esc(path_str)}</code></p>'
            '<div class="card-foot">'
            f'<button type="button" class="m3-btn m3-btn-filled copy-btn" '
            f'data-copy="{esc(prompt_text.replace(" · ", " | "))}" '
            'data-label="Copy Antigravity Prompt" '
            f'aria-label="Copy Antigravity prompt for {esc(name)}">Copy Antigravity Prompt</button>'
            f"{deep_btn}</div></div>"
            f'<div class="sheet-sec"><h4>Doc-Drift ({drift_cnt})</h4>{drift_html}</div>'
            f'<div class="sheet-sec"><h4>Cycles d\'import ({cycles_cnt})</h4>{cyc_html}</div>'
            f'<div class="sheet-sec"><h4>Détails DLP ({dlp_cnt} réel / {dlp_fix_cnt} fixture)</h4>{dlp_sheet_html}</div>'
            f'<div class="sheet-sec"><h4>Top God Nodes</h4>{god_html}</div>'
            f'<div class="sheet-sec"><h4>Skills recommandés</h4>{skills_html}</div></template>'
        )

    storage_blocks: list[str] = []
    total_storage_mb = 0.0
    total_cleanable_mb = 0.0
    for skey in ("gemini", "cargo"):
        sinfo = storage.get(skey) or {}
        if not sinfo:
            continue
        total_mb = float(sinfo.get("total_mb", 0.0) or 0.0)
        clean_mb = float(sinfo.get("cleanable_total_mb", 0.0) or 0.0)
        total_storage_mb += total_mb
        total_cleanable_mb += clean_mb
        st_delta = run_delta.get(f"{skey}_mb_delta") if prev_report else None
        st_delta_html = _delta_pill(st_delta, invert=True)
        resolved = str(sinfo.get("resolved") or "")
        offload_txt = (
            f"Déplacé vers <code>{esc(resolved)}</code>"
            if resolved.startswith("/data/antigravity-data")
            else f"Cible de déchargement : <code>/data/antigravity-data/caches/{esc(skey)}</code>"
        )
        bars_html: list[str] = []
        for sub in (sinfo.get("top_subdirs") or [])[:6]:
            if not isinstance(sub, dict):
                continue
            sname = str(sub.get("name") or "?")
            smb = float(sub.get("size_mb", 0.0) or 0.0)
            pct = _bar_pct(smb, total_mb)
            is_cache = skey == "cargo" and ("registry" in sname.lower() or "cache" in sname.lower())
            fill_cls = "prog-warn" if is_cache else "prog-primary"
            bars_html.append(
                '<div class="bar-row">'
                f'<div class="bar-meta"><code>{esc(sname)}/</code>'
                f'<span class="num">{smb:.1f} MiB ({pct:.0f}%)</span></div>'
                f'<progress class="m3-prog {fill_cls}" value="{pct:.1f}" max="100" '
                f'aria-label="{esc(sname)} usage">{pct:.0f}%</progress></div>'
            )

        extra_html = ""
        if skey == "gemini":
            ag_l2 = sinfo.get("antigravity_l2")
            if isinstance(ag_l2, dict) and (ag_l2.get("top_subdirs") or []):
                l2_tot = float(ag_l2.get("total_mb", 0.0) or 0.0)
                l2_bars: list[str] = []
                for lsub in (ag_l2.get("top_subdirs") or [])[:8]:
                    if not isinstance(lsub, dict):
                        continue
                    ln = str(lsub.get("name") or "?")
                    lmb = float(lsub.get("size_mb", 0.0) or 0.0)
                    lpct = _bar_pct(lmb, l2_tot)
                    tag = str(lsub.get("tag") or "protected").lower()
                    tag_cls = "ok" if tag == "safe" else "muted"
                    fill_c = "prog-ok" if tag == "safe" else "prog-muted"
                    l2_bars.append(
                        '<div class="bar-row">'
                        f'<div class="bar-meta"><span><code>{esc(ln)}/</code> '
                        f'<span class="pill {tag_cls}">{esc(tag)}</span></span>'
                        f'<span class="num">{lmb:.1f} MiB</span></div>'
                        f'<progress class="m3-prog {fill_c}" value="{lpct:.1f}" max="100" '
                        f'aria-label="antigravity/{esc(ln)} usage">{lpct:.0f}%</progress></div>'
                    )
                extra_html = (
                    f'<details class="sub-details" open><summary>L2 antigravity/* '
                    f'({l2_tot:.1f} MiB)</summary>{"".join(l2_bars)}</details>'
                )
        elif skey == "cargo":
            cargo_caches = [cc for cc in (sinfo.get("cleanable_caches") or []) if isinstance(cc, dict)]
            rc_val = (
                clean_mb
                if clean_mb > 0
                else round(sum(float(cc.get("size_mb", 0.0) or 0.0) for cc in cargo_caches), 1)
            )
            nonzero_parts = [
                f"<code>{esc(cc.get('name'))}</code> {float(cc.get('size_mb', 0.0) or 0.0):.1f} MiB"
                for cc in cargo_caches
                if float(cc.get("size_mb", 0.0) or 0.0) > 0
            ]
            breakdown_txt = f" ({', '.join(nonzero_parts)})" if nonzero_parts else ""
            extra_html = (
                f'<div class="cache-callout">Cache nettoyable <code>registry/cache</code> et associés : '
                f'<strong class="{"warn" if rc_val > 0 else "ok"} num">{rc_val:.1f} MiB</strong>'
                f"{breakdown_txt}</div>"
            )

        storage_blocks.append(
            '<article class="m3-card">'
            '<div class="card-head">'
            f'<h3>~/.{esc(skey)}</h3>'
            f'<span class="muted num">{total_mb:.1f} MiB, nettoyable {clean_mb:.1f} MiB</span>'
            f"{st_delta_html}"
            "</div>"
            f'<p class="muted offload-note">{offload_txt}</p>'
            f'{"".join(bars_html) or "<p class=\"muted\">Aucun sous-dossier mesuré.</p>"}'
            f"{extra_html}</article>"
        )

    repair_items = list(toolchain.get("repair_plan") or [])
    cleaner_extra_html = ""
    if repair_items:
        rp_lis: list[str] = []
        for rp in repair_items[:20]:
            if not isinstance(rp, dict):
                continue
            rp_cat = str(rp.get("category") or "general")
            rp_msg = str(rp.get("action") or rp.get("description") or rp.get("message") or rp_cat)
            rp_lis.append(
                f'<li><span class="pill tertiary">{esc(rp_cat)}</span> {esc(rp_msg)}</li>'
            )
        if rp_lis:
            cleaner_extra_html = (
                '<article class="m3-card">'
                f'<h3>Nettoyages &amp; réparations suggérés ({len(rp_lis)})</h3>'
                f'<ul>{"".join(rp_lis)}</ul></article>'
            )

    mcp_notes: list[str] = []
    for bad in list(mcp.get("empty_configs") or []) + list(mcp.get("invalid_configs") or []):
        mcp_notes.append(f'<li class="err-txt">Config invalide ou vide : <code>{esc(bad)}</code></li>')
    for mc in (mcp.get("missing_commands") or [])[:12]:
        if isinstance(mc, dict):
            missing_tgt = mc.get("script_path") or mc.get("command") or "?"
            mc_cfg = str(mc.get("config") or "")
            mc_srv = str(mc.get("server") or "")
            dis_btn = (
                _remed_btn(
                    "fix_mcp_disable_server",
                    {"config_path": mc_cfg, "server": mc_srv},
                    "Désactiver",
                    f"Désactiver {mc_srv}",
                    "m3-btn m3-btn-outlined m3-btn-sm remed-inline",
                )
                if (live_mode and mc_cfg and mc_srv)
                else ""
            )
            mcp_notes.append(
                f'<li class="warn-txt">Serveur <code>{esc(mc_srv or "?")}</code> : '
                f'{esc(mc.get("reason"))} (<code>{esc(missing_tgt)}</code>){dis_btn}</li>'
            )
    mcp_parts: list[str] = []
    if mcp_notes:
        mcp_parts.append(f'<ul>{"".join(mcp_notes)}</ul>')
    if mcp_srv_rows:
        mcp_parts.append(
            f'<details class="sub-details"><summary>Serveurs configurés ({len(mcp_srv_rows)})</summary>'
            f'<ul>{"".join(mcp_srv_rows)}</ul></details>'
        )
    runtime_list = (
        '<div class="runtime-strip">'
        f'<span class="tag">Context Mode: {esc(cm_ver_str)} ({esc(f"{cm_db_mb:.2f}")} MiB)</span>'
        f'<span class="tag">ADB: {esc(adb_str)}</span>'
        f'<span class="tag">Node: {esc(node_ver)}{" (sqlite ok)" if node_sqlite_ok else ""}</span>'
        "</div>"
    )
    mcp_html = ("".join(mcp_parts) if mcp_parts else '<p class="ok-txt">Aucune alerte MCP.</p>') + runtime_list

    dlp_real_items: list[str] = []
    dlp_fix_items: list[str] = []
    for r in results:
        r_path = str(r.get("path") or "")
        for item in ((r.get("security") or {}).get("findings") or [])[:12]:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "?").lower()
            rule = str(item.get("rule") or "?")
            perm_btn = ""
            if live_mode and sev != "test_fixture" and rule == "weak_file_perms":
                abs_f = str(item.get("canonical_path") or "")
                if not abs_f and item.get("file") and r_path:
                    abs_f = str(Path(r_path) / str(item.get("file")))
                if abs_f:
                    perm_btn = _remed_btn(
                        "fix_weak_file_perms",
                        {"path": abs_f},
                        "Corriger (chmod 600)",
                        f"Permissions {Path(abs_f).name}",
                        "m3-btn m3-btn-outlined m3-btn-sm remed-inline",
                    )
            li = (
                f'<li><span class="pill {"muted" if sev == "test_fixture" else "err"}">{esc(sev)}</span> '
                f'<strong>{esc(r.get("name"))}</strong> <code>{esc(item.get("location", "?"))}</code> '
                f'({esc(rule)}) <code>{esc(redacted_mask)}</code>{perm_btn}</li>'
            )
            if sev == "test_fixture":
                dlp_fix_items.append(li)
            else:
                dlp_real_items.append(li)
    dlp_parts: list[str] = []
    if dlp_real_items:
        dlp_parts.append(f'<ul>{"".join(dlp_real_items[:40])}</ul>')
    else:
        dlp_parts.append('<p class="ok-txt">0 alerte DLP exploitable exposée.</p>')
    if dlp_fix_items or dlp_fixtures_total > 0:
        fix_cnt_label = max(dlp_fixtures_total, len(dlp_fix_items))
        fix_body = (
            f'<ul>{"".join(dlp_fix_items[:30])}</ul>'
            if dlp_fix_items
            else '<p class="muted">Fixtures exclues du score de santé.</p>'
        )
        dlp_parts.append(
            f'<details class="sub-details"><summary>Fixtures de test ({fix_cnt_label})</summary>{fix_body}</details>'
        )
    dlp_html = "".join(dlp_parts)

    skills_sub = f"{packs_cnt} pack(s)"
    if untracked_cnt:
        skills_sub += f", {untracked_cnt} non suivi(s)"

    radar_data = toolchain.get("radar") if isinstance(toolchain.get("radar"), dict) else toolchain.get("github_radar")
    radar_cards: list[str] = []
    r_st = "UNAVAILABLE"
    r_notice_html = ""
    strat_map = {
        "skill": ("Auto-Install Skill", "ok"),
        "antigravity_skill": ("Auto-Install Skill", "ok"),
        "agent_skill": ("Auto-Install Agent Skill", "ok"),
        "plugin": ("Auto-Install Plugin", "ok"),
        "antigravity_plugin": ("Auto-Install Plugin", "ok"),
        "mcp": ("MCP", "primary"),
        "mcp_server": ("MCP", "primary"),
        "cli": ("Auto-Install CLI", "ok"),
        "cli_binary": ("Auto-Install CLI", "ok"),
        "manual": ("Manuel", "muted"),
        "manual_only": ("Manuel", "muted"),
    }
    if isinstance(radar_data, dict):
        r_recs = list(radar_data.get("recommendations") or [])
        r_st = str(radar_data.get("status") or "unknown").upper()
        r_notice = str(radar_data.get("notice") or "")
        if r_notice:
            r_notice_html = f'<p class="warn-txt">{esc(r_notice)}</p>'
        for ridx, rec in enumerate(r_recs):
            if not isinstance(rec, dict):
                continue
            r_sc = int(rec.get("relevance_score") or 0)
            r_sc_cls = "ok" if r_sc >= 70 else ("warn" if r_sc >= 45 else "muted")
            r_cat = str(rec.get("category") or "Dev CLI")
            r_strat_raw = str(rec.get("install_strategy") or "manual").strip().lower()
            r_strat_lbl, r_strat_cls = strat_map.get(
                r_strat_raw, (r_strat_raw.replace("_", " ").title() or "Manuel", "muted")
            )
            r_strat_pill = f'<span class="pill {r_strat_cls}">{esc(r_strat_lbl)}</span>'
            r_new_pill = '<span class="pill ok">NOUVEAU</span>' if bool(rec.get("is_new")) else ""
            r_name = str(rec.get("full_name") or rec.get("repo") or "?")
            r_stars = int(rec.get("stars") or 0)
            r_desc_orig = str(rec.get("mini_desc_orig") or rec.get("mini_desc") or rec.get("description") or rec.get("description_snippet") or "")
            r_desc_fr = str(rec.get("mini_desc_fr") or r_desc_orig)
            r_has_orig = bool(r_desc_orig and r_desc_orig != r_desc_fr)
            r_title_attr = f' title="{esc(r_desc_orig)}"' if r_has_orig else ""
            r_orig_html = f'<details class="radar-orig"><summary>Original (EN)</summary><p class="muted">{esc(r_desc_orig)}</p></details>' if r_has_orig else ""
            r_url = str(rec.get("html_url") or rec.get("url") or "")
            r_install_cmd = f"~/.local/bin/agy-sync --radar-install {r_name}"
            r_link_html = f'<a class="m3-btn m3-btn-outlined m3-btn-sm" href="{esc(r_url)}" target="_blank" rel="noopener noreferrer">Ouvrir sur GitHub</a>' if r_url.startswith("https://github.com/") else ""
            r_tags_list = list(rec.get("matched_stack") or rec.get("topics") or [])[:6]
            r_tags = "".join(f'<span class="tag">{esc(t)}</span>' for t in r_tags_list)
            rtpl_id = f"radar-tpl-{ridx}"
            r_is_manual = r_strat_raw in {"manual", "manual_only"}
            r_installed = bool(rec.get("installed"))
            r_inst_pill = '<span class="pill ok radar-inst-pill">Installé</span>' if r_installed else ""
            if r_is_manual:
                r_primary_cta = ""
            elif r_installed:
                r_primary_cta = '<span class="pill ok radar-inst-badge">Installé</span>'
            elif live_mode:
                r_primary_cta = f'<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-radar-quick-install="{esc(r_name)}">Installer</button>'
            else:
                r_primary_cta = f'<button type="button" class="m3-btn m3-btn-filled m3-btn-sm sheet-open" data-tpl="{rtpl_id}" data-sheet-title="{esc(r_name)}" data-radar-quick-install="{esc(r_name)}">Installer</button>'
            r_act_btns = (
                f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-radar-ignore="{esc(r_name)}">Ignorer</button>'
                f'<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-radar-plan="{esc(r_name)}">Inspecter</button>'
                if live_mode
                else f'<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm sheet-open" data-tpl="{rtpl_id}" data-sheet-title="{esc(r_name)}">Inspecter</button>'
            )
            radar_cards.append(
                f'<article class="m3-card radar-card" data-cat="{esc(r_cat)}" data-installable="{"0" if r_is_manual else "1"}" data-installed="{"1" if r_installed else "0"}" data-repo="{esc(r_name)}"><div class="radar-head">'
                f'<span class="pill {r_sc_cls} num">{esc(r_sc)}</span><span class="pill primary">{esc(r_cat)}</span>'
                f'{r_strat_pill}{r_inst_pill}{r_new_pill}<span class="muted num">{esc(r_stars)} étoiles</span></div>'
                f'<h3 class="radar-title">{esc(r_name)}</h3><p class="radar-desc"{r_title_attr}>{esc(r_desc_fr or "Aucune description fournie.")}</p>{r_orig_html}'
                f'<div class="chip-row">{r_tags or "<span class=\"muted\">Aucun tag</span>"}</div>'
                f'<div class="radar-actions">{r_link_html}<div class="radar-btns">{r_act_btns}'
                f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="{esc(r_install_cmd)}" data-toast="Commande copiée" data-label="Copier commande" data-copy-label="Copy Install Command" title="Copy Install Command" aria-label="Copy Install Command ({esc(r_name)})">Copier commande</button>'
                f'{r_primary_cta}</div></div></article>'
            )
            sheet_templates.append(
                f'<template id="{rtpl_id}"><div class="sheet-sec"><div class="radar-head">'
                f'<span class="pill {r_sc_cls} num">Score {esc(r_sc)}</span><span class="pill primary">{esc(r_cat)}</span>'
                f'{r_strat_pill}{r_new_pill}<span class="muted num">{esc(r_stars)} étoiles</span></div>'
                f'<p>{esc(r_desc_fr or "Aucune description fournie.")}</p>{r_orig_html}</div>'
                f'<div class="sheet-sec"><h4>Stack &amp; Topics</h4><div class="chip-row">{r_tags or "<span class=\"muted\">Aucun</span>"}</div></div>'
                f'<div class="sheet-sec"><h4>Commande d\'installation</h4><div class="cmd-box">{esc(r_install_cmd)}</div>'
                f'<button type="button" class="m3-btn m3-btn-filled copy-btn" data-copy="{esc(r_install_cmd)}" data-toast="Commande copiée" data-label="Copy Install Command">Copy Install Command</button></div></template>'
            )

    r_pills = (
        '<div class="flt-group" role="group" aria-label="Radar category filters">'
        '<button type="button" class="m3-chip r-flt" data-rcat="all" aria-pressed="true">Tous</button>'
        '<button type="button" class="m3-chip r-flt" data-rcat="Antigravity Plugin" aria-pressed="false">Antigravity Plugin</button>'
        '<button type="button" class="m3-chip r-flt" data-rcat="Antigravity Skill" aria-pressed="false">Antigravity Skill</button>'
        '<button type="button" class="m3-chip r-flt" data-rcat="Agent Skill" aria-pressed="false">Agent Skill</button>'
        '<button type="button" class="m3-chip r-flt" data-rcat="MCP Server" aria-pressed="false">MCP Server</button>'
        '<button type="button" class="m3-chip r-flt" data-rcat="Dev CLI" aria-pressed="false">Dev CLI</button></div>'
    )
    r_only_inst_html = '<label class="chk-inline" for="radar-only-inst"><input type="checkbox" id="radar-only-inst"><span>Installables uniquement</span></label>'
    r_only_new_html = '<label class="chk-inline" for="radar-only-new"><input type="checkbox" id="radar-only-new"><span>Nouveaux uniquement</span></label>' if live_mode else ""
    radar_grid_html = f'<div class="radar-grid" id="radar-grid">{"".join(radar_cards)}</div><p id="radar-empty" class="muted empty-msg"{" hidden" if radar_cards else ""}>Aucun dépôt ne correspond à cette catégorie.</p>'
    meta_token_html = f'<meta name="agy-token" content="{esc(api_token)}">' if (live_mode and api_token) else ""
    auto_synth_attr = "1" if cfg_snap.get("auto_redirect_synthesis", True) else "0"
    body_attrs = f'data-live="{"1" if live_mode else "0"}" data-auto-synth="{auto_synth_attr}"'
    top_synth_btn = '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-view-jump="synthesis" id="top-synth-btn">Synthèse</button>'
    top_sync_html = (
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-live-act="sync-quick">Sync rapide</button>'
        '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-live-act="sync-deep">Audit profond</button>'
        f'{top_synth_btn}'
        if live_mode
        else f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="~/.local/bin/agy-sync --force" data-toast="Commande copiée" data-label="Copier commande sync">Copier commande sync</button>{top_synth_btn}'
    )
    cleaner_actions_html = (
        '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" data-live-act="clean-scan">Scanner les caches</button>'
        if live_mode
        else f'<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="~/.local/bin/agy-sync --clean-caches" data-toast="Commande copiée" data-label="Copier commande nettoyage">{_ICONS["copy"]}<span>Copier commande nettoyage</span></button>'
    )
    toolchain_actions_html = (
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-live-act="agents-refresh">Actualiser Agents</button>'
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-live-act="updates-check">Vérifier mises à jour</button>'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="mcp-repair">Réparer MCP JSON</button>'
        if live_mode
        else '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" data-copy="~/.local/bin/agy-sync --audit-tools" data-toast="Commande copiée" data-label="Copier commande audit">Copier commande audit</button>'
    )
    radar_refresh_html = '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" data-live-act="radar-refresh">Actualiser le Radar</button>' if live_mode else ""
    cancel_btn_html = '<button type="button" id="live-cancel" class="m3-btn m3-btn-outlined m3-btn-sm" data-live-act="sync-cancel" hidden>Annuler</button>' if live_mode else ""

    doc = (
        '<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
        f"{meta_token_html}<title>Agy-Workspace-Sync v{esc(_cfg.VERSION)} Dashboard</title><style>{_build_css()}</style></head>"
        f'<body {body_attrs}><a class="skip" href="#main-content">Aller au contenu principal</a><div class="app-shell">'
        '<nav class="m3-rail" aria-label="Navigation principale">'
        f'<a class="nav-item" href="#overview" data-view="overview" aria-current="page"><span class="nav-ind">{_ICONS["overview"]}</span><span>Aperçu</span></a>'
        f'<a class="nav-item" href="#projects" data-view="projects"><span class="nav-ind">{_ICONS["projects"]}</span><span>Projets</span></a>'
        f'<a class="nav-item" href="#cleaner" data-view="cleaner"><span class="nav-ind">{_ICONS["cleaner"]}</span><span>Nettoyage</span></a>'
        f'<a class="nav-item" href="#toolchain" data-view="toolchain"><span class="nav-ind">{_ICONS["toolchain"]}</span><span>Outils</span></a>'
        f'<a class="nav-item" href="#radar" data-view="radar"><span class="nav-ind">{_ICONS["radar"]}</span><span>Radar</span></a>'
        f'<a class="nav-item" href="#logs" data-view="logs"><span class="nav-ind">{_ICONS["logs"]}</span><span>Logs</span></a>'
        f'<a class="nav-item" href="#settings" data-view="settings"><span class="nav-ind">{_ICONS["settings"]}</span><span>Paramètres</span></a>'
        f'<a class="nav-item" href="#about" data-view="about"><span class="nav-ind">{_ICONS["about"]}</span><span>À propos</span></a></nav>'
        '<div class="app-main-col"><header class="m3-top-bar"><div class="brand-block">'
        f'<h1>Agy-Workspace-Sync v{esc(_cfg.VERSION)}</h1><div class="meta-row"><time>{esc(gen_at)}</time>'
        f'<span>{"Centre de contrôle Live" if live_mode else "Rapport hors ligne autonome"}</span>'
        f'<span>Secrets masqués ({esc(redacted_mask)})</span></div></div><div class="top-actions">{top_sync_html}'
        f'<details class="hs-pop" id="hs-pop"><summary class="hs-trigger" aria-label="Score de santé : {esc(hs_display)}">'
        '<svg class="hs-ring" viewBox="0 0 36 36" width="28" height="28" aria-hidden="true"><circle class="ring-bg" cx="18" cy="18" r="15" pathLength="100"/>'
        f'<circle class="ring-fg {hs_cls}" cx="18" cy="18" r="15" pathLength="100" stroke-dasharray="{hs_pct} 100"/></svg>'
        f'<span class="num">{esc(hs_display)}</span><span class="pill {hs_cls}">{esc(hs_status)}</span></summary>'
        f'<div class="hs-popover"><h4>Détail santé ({hs_bd_count})</h4>{hs_bd_body}</div></details>'
        '<label class="sr-only" for="pal-sel">Palette de couleurs</label>'
        '<select id="pal-sel" class="pal-select" aria-label="Palette de couleurs"><option value="teal">Teal</option><option value="sage">Sage</option><option value="slate">Slate</option><option value="amber">Amber</option></select>'
        f'<button type="button" id="theme-toggle" class="m3-btn m3-btn-outlined" aria-pressed="false" aria-keyshortcuts="t">{_ICONS["theme"]}<span class="t-lbl">Thème: Auto</span></button></div>'
        f'<div id="live-scan-bar" class="live-scan-bar" hidden><div class="live-scan-row"><span id="live-status" class="live-status-txt" aria-live="polite"></span><div class="live-scan-meta"><span id="live-timer" class="muted num"></span>{cancel_btn_html}</div></div>'
        '<progress id="live-prog" class="m3-prog prog-primary top-prog" value="0" max="100" hidden aria-label="Progression de la tâche"></progress></div></header>'
        '<main id="main-content" class="views-host">'
        f'<section id="overview" class="view is-active" aria-labelledby="ov-h"><div class="sec-head"><h2 id="ov-h">Aperçu</h2><span class="muted num">{len(results)} projet(s) indexé(s)</span></div>'
        '<div class="kpi-grid">'
        f'<div class="m3-card"><div class="kpi-label">Score de santé</div><div class="kpi-val {hs_cls}">{esc(hs_display)}</div><div class="kpi-sub"><span>{hs_bd_count} déduction(s)</span>{_delta_pill(hs_delta)}</div></div>'
        f'<div class="m3-card"><div class="kpi-label">Moyenne UI</div><div class="kpi-val">{esc(avg_ui)}</div><div class="kpi-sub"><span>{len(ui_vals)} audité(s)</span>{_delta_pill(ui_delta)}</div></div>'
        f'<div class="m3-card"><div class="kpi-label">DLP (réel / fixtures)</div><div class="kpi-val {"err" if dlp_total else "ok"}">{esc(dlp_total)}</div><div class="kpi-sub"><span>{dlp_fixtures_total} test-fixture</span>{_delta_pill(dlp_delta, invert=True)}</div></div>'
        f'<div class="m3-card"><div class="kpi-label">Doc-drift</div><div class="kpi-val {"warn" if drift_total else "ok"}">{esc(drift_total)}</div><div class="kpi-sub"><span>{drift_proj_cnt} projet(s)</span>{_delta_pill(drift_delta, invert=True)}</div></div>'
        f'<div class="m3-card"><div class="kpi-label">MCP &amp; runtime</div><div class="kpi-val {_badge_cls(mcp_status)}">{esc(mcp_status)}</div><div class="kpi-sub"><span class="tag">stdio {cnt_stdio}</span><span class="tag">remote {cnt_remote}</span><span class="tag">disabled {cnt_disabled}</span><span class="pill {cm_cls}">Context Mode {esc(cm_ver_str)}</span><span class="pill {adb_cls}">ADB {esc(adb_str)}</span></div></div>'
        f'<div class="m3-card"><div class="kpi-label">Skills / packs</div><div class="kpi-val">{esc(skills_cnt)}</div><div class="kpi-sub"><span>{esc(skills_sub)}</span>{_delta_pill(skills_delta)}</div></div></div>'
        f'<div class="two-col"><article class="m3-card"><h3>Détail santé ({hs_bd_count})</h3>{hs_bd_body}<div class="card-foot"><a class="m3-btn m3-btn-tonal" href="#projects" data-view-jump="projects">Inspecter les projets</a></div></article>'
        f'<article class="m3-card"><h3>Stockage &amp; hygiène</h3><p class="muted num">Mesuré : {total_storage_mb:.1f} MiB, nettoyable : {total_cleanable_mb:.1f} MiB</p><p class="muted num">Alertes DLP : {dlp_total} réelle(s), {dlp_fixtures_total} fixture(s)</p><div class="card-foot"><a class="m3-btn m3-btn-outlined" href="#cleaner" data-view-jump="cleaner">Ouvrir Nettoyage</a><a class="m3-btn m3-btn-outlined" href="#radar" data-view-jump="radar">Ouvrir Radar</a></div></article></div></section>'
        f'<section id="projects" class="view" aria-labelledby="proj-h"><div class="sec-head"><h2 id="proj-h">Matrice Projets</h2><span id="match-cnt" class="muted num" aria-live="polite">{len(results)} / {len(results)}</span></div>'
        '<div class="toolbar"><label class="sr-only" for="proj-q">Rechercher des projets</label><input type="search" id="proj-q" placeholder="Nom, chemin, skill, routing (/)" autocomplete="off" aria-keyshortcuts="/">'
        '<div class="flt-group" role="group" aria-label="Project filters">'
        '<button type="button" class="m3-chip flt" data-f="all" aria-pressed="true">Tous</button><button type="button" class="m3-chip flt" data-f="warn" aria-pressed="false">Alertes</button>'
        '<button type="button" class="m3-chip flt" data-f="drift" aria-pressed="false">Doc-Drift</button><button type="button" class="m3-chip flt" data-f="ui-low" aria-pressed="false">UI &lt; 80</button>'
        '<button type="button" class="m3-chip flt" data-f="cycles" aria-pressed="false">Cycles</button><button type="button" class="m3-chip flt" data-f="mono" aria-pressed="false">Monolithes &gt;2k</button>'
        '<button type="button" class="m3-chip flt" data-f="dlp" aria-pressed="false">DLP</button></div></div>'
        '<div class="tbl-scroll"><table id="proj-tbl"><thead><tr>'
        '<th scope="col" aria-sort="none" data-t="str"><button type="button" class="sort-btn" data-col="0">Projet</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="1">Fichiers</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="2">Graphe (N/E)</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="3">Cycles</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="4">UI</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="5">DLP</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="6">Drift</button></th>'
        '<th scope="col" aria-sort="none" data-t="num"><button type="button" class="sort-btn" data-col="7">Alertes</button></th>'
        '<th scope="col" aria-sort="none" data-t="str"><button type="button" class="sort-btn" data-col="8">Routing</button></th>'
        '<th scope="col" aria-sort="none" data-t="str"><button type="button" class="sort-btn" data-col="9">Action</button></th>'
        f'</tr></thead><tbody>{"".join(proj_rows)}<tr id="proj-empty"{" hidden" if results else ""}><td colspan="10" class="muted">Aucun projet ne correspond au filtre actuel.</td></tr></tbody></table></div></section>'
        f'<section id="cleaner" class="view" aria-labelledby="cln-h"><div class="sec-head"><h2 id="cln-h">Nettoyage &amp; Stockage</h2><div class="sec-actions"><span class="muted">~/.gemini et ~/.cargo</span>{cleaner_actions_html}</div></div>'
        f'<div id="clean-results" class="m3-card" aria-live="polite"><p class="muted">{"Cliquez sur Scanner les caches pour inspecter les cibles SAFE, REVIEW et SYSTEM_RO." if live_mode else "Mode hors ligne : copiez la commande CLI pour analyser et nettoyer localement."}</p></div>'
        f'<div class="two-col">{"".join(storage_blocks) or "<div class=\"m3-card muted\">Stockage non mesuré lors de cette analyse.</div>"}</div>{cleaner_extra_html}</section>'
        f'{_build_toolchain_section(toolchain, mcp_status, mcp_html, dlp_total, dlp_html, toolchain_actions_html, live_mode)}'
        f'{_build_synthesis_section(toolchain, results)}'
        f'<section id="radar" class="view" aria-labelledby="radar-h"><div class="sec-head"><h2 id="radar-h">GitHub Radar</h2><div class="sec-actions"><span id="radar-status" class="muted">Statut: {esc(r_st)}</span>{radar_refresh_html}</div></div>'
        f'{r_notice_html}<div class="toolbar">{r_pills}{r_only_inst_html}{r_only_new_html}<span id="radar-cnt" class="muted num" aria-live="polite">{len(radar_cards)} / {len(radar_cards)}</span></div>{radar_grid_html}</section>'
        f'{_build_logs_section(remediations, live_mode)}{_build_settings_section(cfg_snap, live_mode)}{_build_about_section()}</main></div></div>'
        f'<dialog id="detail-sheet" class="m3-sheet" aria-labelledby="sheet-title"><div class="sheet-head"><h3 id="sheet-title">Détails</h3><button type="button" id="sheet-close" class="icon-btn" aria-label="Fermer le panneau">{_ICONS["close"]}</button></div><div id="sheet-body" class="sheet-body"></div></dialog>'
        f'{"".join(sheet_templates)}<div id="toast" class="toast" role="status" aria-live="polite" aria-atomic="true"></div><script>{_build_js()}</script></body></html>\n'
    )
    _cfg.atomic_write(target, doc, dry_run=dry_run, private=True)
    return target


__all__ = ["write_html_dashboard"]
