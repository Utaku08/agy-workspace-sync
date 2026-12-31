"""agy_sync.dashboard_publish: M3 Build & Release (#publish) view builder."""
from __future__ import annotations

import html
from typing import Any

from .config import CONFIG_MOD as _cfg
from .dashboard_assets import ICONS as _ICONS


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _unique_project_names(projects: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for p in projects or []:
        if not isinstance(p, dict):
            continue
        nm = str(p.get("name") or "").strip()
        if nm and nm not in seen:
            seen.add(nm)
            names.append(nm)
    return names


def build_publish_section(
    projects: list[dict[str, Any]],
    cfg: dict[str, Any],
    live_mode: bool,
) -> str:
    """Build the M3 Build & Release (#publish) section (zero inline style=, zero CDN)."""
    esc = _esc
    names = _unique_project_names(projects)
    first_proj = names[0] if names else "<projet>"
    if names:
        proj_opts = "".join(
            f'<option value="{esc(n)}">{esc(n)}</option>' for n in names
        )
    else:
        proj_opts = '<option value="">Aucun projet indexé</option>'

    conf = cfg if isinstance(cfg, dict) else {}
    def_owner = str(conf.get("github_default_owner") or "Utaku08").strip()
    def_branch = str(conf.get("github_default_branch") or "main").strip()
    def_vis = str(conf.get("github_default_visibility") or "public").strip().lower()
    def_watch = bool(conf.get("release_watch_ci", True))
    def_meta = bool(conf.get("release_update_repo_meta", True))
    summary_lbl = "Pré-vol en attente" if live_mode else "Mode statique"
    head = (
        '<section id="publish" class="view" aria-labelledby="pub-h">'
        '<div class="sec-head"><h2 id="pub-h">Build &amp; Release</h2>'
        '<div class="sec-actions">'
        f'<span id="pub-summary-pill" class="pill muted">{esc(summary_lbl)}</span>'
        "</div></div>"
    )

    if not live_mode:
        cli_rows = (
            ("pub-cli-qa", "QA (T0)", f"~/.local/bin/agy-sync --qa-check {first_proj}", "Copier commande QA"),
            ("pub-cli-pre", "Pré-vol publication", f"~/.local/bin/agy-sync --publish-preflight {first_proj}", "Copier commande pré-vol"),
            ("pub-cli-opt", "Optimisation IA (Dry-Run)", f"~/.local/bin/agy-sync --optimize-project {first_proj} --dry-run", "Copier commande optimisation"),
            ("pub-cli-rel", "Release complète", "bash scripts/release.sh", "Copier commande release"),
        )
        cmds_html = "".join(
            '<div class="pub-cli-row">'
            f'<span class="cfg-ro-lbl">{esc(lbl)}</span>'
            f'<div class="cmd-box"><code id="{cid}-code">{esc(cmd)}</code></div>'
            f'<button type="button" id="{cid}" class="m3-btn m3-btn-outlined m3-btn-sm copy-btn" '
            f'data-copy="{esc(cmd)}" data-toast="Commande copiée" '
            f'data-label="{esc(btn_lbl)}">{_ICONS["copy"]}<span>{esc(btn_lbl)}</span></button>'
            "</div>"
            for cid, lbl, cmd, btn_lbl in cli_rows
        )
        return (
            f"{head}"
            '<article class="m3-card">'
            "<h3>Commandes CLI (mode hors ligne)</h3>"
            '<p class="muted">Lancez le serveur local pour activer les contrôles interactifs '
            f"(v{esc(_cfg.VERSION)}).</p>"
            '<div class="pub-toolbar">'
            '<div class="pub-proj-wrap"><label for="pub-proj">Projet cible</label>'
            f'<select id="pub-proj" class="cfg-input">{proj_opts}</select></div></div>'
            f'<div class="pub-cli-list">{cmds_html}</div>'
            "</article></section>"
        )

    vis_opts = (
        f'<option value="public"{" selected" if def_vis != "private" else ""}>Public</option>'
        f'<option value="private"{" selected" if def_vis == "private" else ""}>Privé</option>'
    )
    meta_chk = " checked" if def_meta else ""
    watch_chk = " checked" if def_watch else ""

    card_preflight = (
        '<article class="m3-card">'
        "<h3>Sélecteur de projet et pré-vol universel</h3>"
        '<div class="pub-toolbar">'
        '<div class="pub-proj-wrap"><label for="pub-proj">Projet cible</label>'
        f'<select id="pub-proj" class="cfg-input">{proj_opts}</select></div>'
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" '
        'data-live-act="pub-preflight">Analyser Pré-vol</button>'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" '
        'data-live-act="pub-qa">Lancer QA (T0)</button>'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" '
        'data-live-act="pub-hygiene">Audit Hygiène Code &amp; Artefacts (APK / DEB / ZIP / PYZ)</button>'
        "</div>"
        '<div id="pub-gates" class="pub-gates" role="status" aria-live="polite">'
        '<span id="pub-g-git" class="pill muted">Git</span>'
        '<span id="pub-g-gh" class="pill muted">gh CLI</span>'
        '<span id="pub-g-gpg" class="pill muted">GPG</span>'
        '<span id="pub-g-cycles" class="pill muted">Cycles = 0</span>'
        '<span id="pub-g-pii" class="pill muted">PII = 0</span>'
        '<span id="pub-g-gitignore" class="pill muted">.gitignore</span>'
        '<span id="pub-g-div" class="pill muted">Divergence distant</span>'
        "</div>"
        '<div id="pub-alerts" class="pub-alerts" aria-live="polite"></div>'
        '<div id="pub-hygiene-out" class="pub-out" aria-live="polite" hidden></div>'
        '<div id="pub-qa-out" class="pub-out" aria-live="polite" hidden></div>'
        "</article>"
    )

    card_creds = (
        '<article class="m3-card">'
        '<div class="card-head"><h3>Identifiants Détectés (RAM seule / Masqués)</h3>'
        '<div class="sec-actions">'
        '<span id="pub-cred-summary" class="pill muted">Lecture seule</span>'
        '<button type="button" class="m3-btn m3-btn-tonal m3-btn-sm" '
        'data-live-act="pub-cred-probe">Tester accès GitHub</button>'
        "</div></div>"
        '<p class="muted">Les jetons restent uniquement en mémoire RAM (aucun stockage sur disque, aperçu masqué).</p>'
        '<div id="pub-creds-list" class="pub-gates" role="status" aria-live="polite">'
        '<span class="pill muted">GitHub (gh) : en attente</span>'
        '<span class="pill muted">GitHub (ENV) : en attente</span>'
        '<span class="pill muted">.git-credentials : en attente</span>'
        '<span class="pill muted">SSH : en attente</span>'
        '<span class="pill muted">GPG : en attente</span>'
        '<span class="pill muted">Clés LLM : en attente</span>'
        "</div>"
        '<div id="pub-creds-probe-out" class="pub-out" aria-live="polite" hidden></div>'
        "</article>"
    )

    card_build = (
        '<article class="m3-card">'
        "<h3>Build et packaging</h3>"
        '<div id="pub-builders" class="pub-builders" role="group" aria-label="Cibles de build détectées">'
        '<p class="muted">Lancez l\'analyse pré-vol pour détecter les cibles '
        "(.deb, .pyz, .zip, Windows Standalone, Cargo, npm, sync_all_installs.sh).</p>"
        "</div>"
        '<div class="card-foot">'
        '<button type="button" class="m3-btn m3-btn-outlined m3-btn-sm" '
        'data-live-act="pub-build-dry">Prévisualiser Build</button>'
        '<button type="button" class="m3-btn m3-btn-filled m3-btn-sm" '
        'data-live-act="pub-build-run">Construire &amp; SHA256SUMS</button>'
        "</div>"
        '<div id="pub-build-out" class="pub-out" aria-live="polite" hidden></div>'
        "</article>"
    )

    card_publish = (
        '<article class="m3-card">'
        "<h3>Publication Git et GitHub Release</h3>"
        f'<p class="muted">Cible par défaut : <code>{esc(def_owner)}/&lt;projet&gt;</code> '
        f'sur <code>{esc(def_branch)}</code> (aucun push forcé, garde dist/.env active).</p>'
        '<div class="pub-form-grid">'
        '<div class="cfg-field"><label for="pub-msg">Message de commit</label>'
        '<input type="text" id="pub-msg" class="cfg-input" '
        'placeholder="feat(release): publish v1.0.0" data-auto="1"></div>'
        '<div class="cfg-field"><label for="pub-tag">Tag SemVer</label>'
        '<input type="text" id="pub-tag" class="cfg-input" placeholder="v1.0.0"></div>'
        '<div class="cfg-field"><label for="pub-vis">Visibilité GitHub</label>'
        f'<select id="pub-vis" class="cfg-input">{vis_opts}</select></div>'
        '<div class="cfg-field"><label for="pub-desc">Description GitHub (optionnel)</label>'
        '<input type="text" id="pub-desc" class="cfg-input" maxlength="300" '
        'placeholder="Résumé court du dépôt"></div>'
        '<div class="cfg-field"><label for="pub-topics">Topics (séparés par virgule)</label>'
        '<input type="text" id="pub-topics" class="cfg-input" '
        'placeholder="python, cli, ai-tools"></div>'
        "</div>"
        '<div class="pub-toggles">'
        '<label class="cfg-chk" for="pub-meta">'
        f'<input type="checkbox" id="pub-meta"{meta_chk}>'
        "<span>Mettre à jour About/Topics</span></label>"
        '<label class="cfg-chk" for="pub-watch">'
        f'<input type="checkbox" id="pub-watch"{watch_chk}>'
        "<span>Suivre CI + Télécharger .exe/.deb</span></label>"
        "</div>"
        '<div class="card-foot">'
        '<button type="button" class="m3-btn m3-btn-filled" '
        'data-live-act="pub-dry">Prévisualiser Publication (Dry-Run)</button>'
        '<button type="button" class="m3-btn m3-btn-outlined" '
        'data-live-act="pub-ci-logs">Importer logs d\'échec CI</button>'
        '<a class="m3-btn m3-btn-tonal" href="#logs" data-view-jump="logs">Ouvrir Logs</a>'
        "</div>"
        '<div id="pub-run-out" class="pub-out" aria-live="polite" hidden></div>'
        "</article>"
    )

    return f"{head}{card_preflight}{card_creds}{card_build}{card_publish}</section>"


__all__ = ["build_publish_section"]
