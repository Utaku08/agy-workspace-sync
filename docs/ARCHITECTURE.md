# Architecture — Agy-Workspace-Sync (`v9.3.1`)

Agy-Workspace-Sync repose sur une architecture modulaire **100 % Python stdlib (`3.11–3.14+`)**, **31 modules** (`< 1 450` lignes/module), sans dépendance externe à l'exécution et sans cycle d'import (**DAG strict = `0` cycle**, zéro `from . import`).

## Graphe de dépendances strict (DAG)

```text
platform_compat
  <- config
    <- security
      <- audit_log
        <- credentials_bridge
          <- release_hygiene
            <- {agent_discovery, telemetry_agy}
              <- project_optimizer
                <- git_publisher
                  <- web_routes_ext
        <- web_lifecycle
          <- {forensics, updater}
            <- {radar_i18n, scanner}
              <- radar
                <- radar_installer
                  <- cleaner_rules
                    <- cleaner
                      <- remediator
                        <- toolchain
                          <- dashboard_assets
                            <- {dashboard_views, dashboard_publish}
                              <- dashboard
                                <- reports
                                  <- menu_views
                                    <- menu
                                      <- web_app
                                        <- __init__
```

> **Invariant :** aucun module bas niveau ne ré-importe le package racine ni un module de couche supérieure. `web_lifecycle.py` référence `config` via `from .config import CONFIG_MOD as _cfg`.

## Responsabilité des modules (`agy_sync/`)

| Module | Rôle principal |
| --- | --- |
| `platform_compat.py` | Abstraction Linux / Windows / macOS (`IS_WINDOWS`, verrous, exécution sans console, mode portable). |
| `agent_discovery.py` | Découverte dynamique de 12 agents IA, inventaire plugins/skills, racines dynamiques et `audit_install_parity()` (Source/CLI/`.pyz`/`.desktop`/`.deb`). |
| `config.py` | Constantes (`VERSION = "9.3.1"`, `SCHEMA_VERSION = "9.3"`), chemins XDG/portables, écritures atomiques, validation de config (10 catégories). |
| `telemetry_agy.py` | Télémétrie read-only (`?mode=ro`) Antigravity / AGY-Context / Context Mode, quotas, breakdown par projet, anomalies et anonymisation stricte. |
| `security.py` | Scan DLP/secrets, masquage PII (`redact_secrets`), audits MCP/stockage, sauvegardes atomiques. |
| `audit_log.py` | Journalisation interne structurée, requêtes `#logs`, exports `.md`/`.json`/`.jsonl`/`.txt`/`llm` anonymisés. |
| `credentials_bridge.py` | Pont d'identifiants RAM-only strictement masqué (`gh`, `ENV`, `hosts.yml`, `.git-credentials`, `.netrc`, `SSH`, GPG, clés LLM) et `GIT_TERMINAL_PROMPT=0`. |
| `release_hygiene.py` | Audit pré-publication des sources et artefacts compilés (`.apk`, `.deb`, `.zip`, `.pyz`, `.tar.gz`/`.tgz`) contre secrets, chemins personnels et `privacy_blocked_terms`. |
| `project_optimizer.py` | Détection multi-stacks (`python`/`rust`/`node`/`kotlin`/`shell`/`web_ui`) et génération idempotente à marqueurs `AGY-AUTO` (`AGENTS.md`, `.agent/*.md`, miroirs, `.git/info/exclude`, budget `HOT`). |
| `git_publisher.py` | QA T0 isolée, builders allowlistés, preflight strict (`.gitignore`, PII, cycles AST, `gh`/`gpg`), publication Git/GitHub sûre sans `--force` et logs CI anonymisés. |
| `web_routes_ext.py` | 6 endpoints HTTP/SSE authentifiés pour l'optimiseur IA, le QA T0, le preflight, le build, la publication et les logs CI. |
| `web_lifecycle.py` | `SSEBroker`, `pump_sse_stream` (détection EOF socket TCP), `AutoShutdownController`, `WebInstanceRegistry` (`web_instance.json` `0o600` + fallback Windows `tasklist`), `shutdown_signal_guard`. |
| `forensics.py` | Analyse statique 0-Token, détection de verrous fichiers, scores UI et intégration `unslop-anything`. |
| `updater.py` | Vérification de mises à jour GitHub avec allowlist d'hôtes, redirections sûres et état des skill packs. |
| `radar_i18n.py` | Traduction FR automatique et cache local pour les descriptions du Radar GitHub. |
| `scanner.py` | Découverte multi-projets, empreinte `SHA-256` profonde, détection Doc-Drift et génération des cartes. |
| `radar.py` | Profilage du workspace et recommandations contextuelles GitHub (`skill`/`plugin`/`mcp`/`cli`). |
| `radar_installer.py` | Planification et installation vérifiée des recommandations du Radar avec sauvegarde atomique. |
| `cleaner_rules.py` | Règles de classification (`SAFE` / `REVIEW` / `SYSTEM_RO`) et **Hard Sanctuary** Linux Mint / Windows. |
| `cleaner.py` | Exécution sûre du nettoyage de caches et maintenance non destructive SQLite (`wal_checkpoint` / `optimize`). |
| `remediator.py` | Auto-réparations internes ciblées (`chmod 0600`, MCP `disabled: true`, symlinks morts, Doc-Drift, SQLite WAL). |
| `toolchain.py` | Audit des répertoires importants et de la toolchain dev (`graphify`, `agy-fast`, `context-mode`, `unslop-anything`, `adb`, `rg`, `fd`, `uv`). |
| `dashboard_assets.py` | Assets embarqués Material Design 3 hors-ligne (CSS, icônes SVG, JS SSE + `sendBeacon`). |
| `dashboard_views.py` | Vues modulaires M3 (`#telemetry`, bannière nouveaux projets, section toolchain avec `<details id="absent-agents">`). |
| `dashboard_publish.py` | Vue modulaire M3 **`Release` (`#publish`)** : sélecteur de projet, 7 pilules preflight, QA T0, builders, formulaire de release et logs CI. |
| `dashboard.py` | Assemblage HTML autonome du tableau de bord M3 et ventilation du score de santé. |
| `reports.py` | Génération des rapports Markdown/JSON et intégration avec le dashboard. |
| `menu_views.py` | Vues interactives secondaires du menu TUI. |
| `menu.py` | Interface TUI plein écran (`Alt-Screen`, `SIGWINCH` Linux / `msvcrt` Windows) et orchestration des runs. |
| `web_app.py` | Serveur HTTP/SSE local `127.0.0.1` sécurisé (token 256 bits, `Host`/`Origin`, CSP, cap `64 KiB`, routes API REST). |
| `__init__.py` | Surface publique du package. |

Point d'entrée CLI : `agy_workspace_sync.py`.

## Architecture double-mode (HTML autonome & SSE temps réel)

- **Serveur local éphémère :** lié uniquement à `127.0.0.1:<port>`, authentifié par jeton 256 bits (`hmac.compare_digest`).
- **Rendu autonome :** `dashboard.py` + `dashboard_assets.py` livrent l'intégralité de l'UI Material Design 3 (4 palettes, Clair/Sombre) sans aucun CDN ni runtime Node/Electron.
- **Flux temps réel (`SSE`) :** `SSEBroker` diffuse les événements de progression vers les clients connectés (plafond borné de souscripteurs, keepalive `1.0s`, détection EOF non bloquante `0.25s`).
- **Cycle de vie desktop :** à la fermeture de la fenêtre (`X`), le frontend envoie `POST /api/client/bye` via `navigator.sendBeacon` (fallback `fetch(..., {keepalive: true})`). Si aucun client ni tâche active ne subsiste, `AutoShutdownController` arrête proprement le serveur après un court délai de grâce.

## Frontières de sécurité : Hard Sanctuary vs Auto-Réparation

- **Hard Sanctuary (`cleaner_rules.py`) :** barrière non négociable empêchant toute suppression de répertoires système, profils personnels, fichiers sensibles ou symlinks sortants. Les éléments `SYSTEM_RO` sont strictement en lecture seule.
- **Auto-Réparation (`remediator.py`) :** privilégie toujours les corrections réversibles et atomiques (sauvegarde préalable avant modification, `disabled: true` plutôt que suppression dans les configs MCP, durcissement `0o600` au lieu de réécrire les secrets).
