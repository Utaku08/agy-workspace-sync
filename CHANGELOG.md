# Changelog

Toutes les évolutions notables d'**Agy-Workspace-Sync** sont documentées ici (format SemVer).

## [9.3.1] - 2026-12-31
### Ajouté
- **Garde de parité docs (`scripts/release.sh` & `agy_sync/git_publisher.py`)** : vérification pré-publication que `README.md` (badge `VERSION`, badge tests, noms de fichiers release) et `CHANGELOG.md` (section `[X.Y.Z]` non vide) sont alignés avant tout commit/tag.
- **Extraction automatique du Changelog dans GitHub Releases** : `extract_changelog_section()` injectée automatiquement dans les notes de release (`scripts/release.sh`, `.github/workflows/build-portable.yml` et `git_publisher.py` via `gh` et API REST `urllib`).

### Corrigé
- **Anti-désync branche/tag (`scripts/release.sh` & `git_publisher.py`)** : `git fetch origin --tags` + réconciliation `git merge -X ours --no-edit` avant commit/tag, push de `main` **en premier** avec abandon immédiat en cas d'échec (jamais de push du tag si la branche échoue), vérification `HEAD == origin/main` et zéro `--force`.
- **Nettoyage `dist/` `--clean-old-dist` & table CI** : suppression des binaires non versionnés obsolètes avant build, ajout de `windows-standalone.zip` dans `.github/workflows/build-portable.yml` et commande `sudo apt install ./agy-workspace-sync_<ver>-1_all.deb`.

## [9.3.0] - 2026-12-31
### Ajouté
- **Pont d'identifiants RAM-seule (`agy_sync/credentials_bridge.py`)** : inventaire strictement masqué (`gh auth`, `ENV`, `hosts.yml`, `.git-credentials`, `.netrc`, `SSH`, GPG, clés LLM), résolution en RAM (`resolve_github_token_in_memory`), environnement sous-processus nettoyé (`GIT_TERMINAL_PROMPT=0`), CLI `--credentials` et route `GET /api/credentials?probe=0|1`.
- **Garde Hygiène Code & Artefacts (`agy_sync/release_hygiene.py`)** : blocage pré-publication des fichiers sensibles (`.env`, `*.jks`, `*.keystore`, etc.), secrets, chemins personnels et `privacy_blocked_terms` dans les sources et les artefacts compilés (`.apk`, `.deb`, `.zip`, `.pyz`, `.tar.gz`/`.tgz`), warnings non bloquants pour les fixtures `tests/test_*.py`, route `POST /api/publish/hygiene`.
- **UI `Release` & Paramètres (`SCHEMA_VERSION = "9.3"`)** : carte `Identifiants Détectés (RAM seule / Masqués)` avec `Tester accès GitHub`, bouton `Audit Hygiène Code & Artefacts (APK / DEB / ZIP / PYZ)` et champs `auto_detect_credentials`, `release_scan_artifacts`, `privacy_blocked_terms`.

### Corrigé
- **Synchronisation `Aperçu` / `Tokens` / `Synthèse`** : alignement exact des KPI (`Quota 7j`, `CM ... tok`, `X anom.`), suppression du bouton `Actualiser Télémétrie` en doublon, compteur `#tel-proj-cnt` exact, libellé modèle lisible (plus de `MODEL_PLACEHOLDER_*`), mise à jour de l'anneau santé `#top-hs-val` / `#top-hs-tag` sur SSE `done`.
- **DAG strict `0` cycle** : suppression du dernier `from . import` dans `telemetry_agy.py`, assertion ajoutée dans les tests AST.

## [9.2.0] - 2026-12-31
### Ajouté
- **Optimiseur de Projets pour Codeurs IA (`agy_sync/project_optimizer.py`)** : détection multi-stacks (`python`, `rust`, `node`, `kotlin`, `shell`, `web_ui`), génération non destructive idempotente à marqueurs `<!-- AGY-AUTO:START/END -->` (`AGENTS.md`, `.agent/{RULES,CONCEPT,ACTIVE_PLAN,TOOLING_BRIEF}.md`, miroirs `CLAUDE.md` / `GEMINI.md` / `.codex`, `.git/info/exclude`), budget `HOT <= 190L` et sauvegardes `.bak.<ts>` sous `WorkspaceLock`.
- **Pipeline QA, Build & Release GitHub (`agy_sync/git_publisher.py`)** : vérifications T0 isolées (`run_project_qa`), découverte et exécution de builders allowlistés (`detect_project_builders`, `run_project_build`), preflight strict (`preflight_publish` : `.gitignore`, PII/secrets, cycles AST, `gh`/`gpg`), publication sûre idempotente sans `--force` (`execute_publish`) et récupération de logs CI échoués anonymisés (`fetch_ci_failed_logs` -> `.agent/reports/ci_fail.log`).
- **Routes Web Extension & Vue `#publish` (`agy_sync/web_routes_ext.py`, `agy_sync/dashboard_publish.py`)** : 6 endpoints authentifiés (`POST /api/project/optimize`, `POST /api/project/qa`, `GET /api/publish/status`, `POST /api/publish/build`, `POST /api/publish/run`, `POST /api/publish/ci-logs`), onglet `Release` (`#publish`), actions Side Sheet `Optimiser pour Codeurs IA` / `Lancer QA (T0)` et 2 nouvelles catégories Paramètres (`optimizer`, `publish` — total 10 catégories, `SCHEMA_VERSION = "9.2"`).
- **CLI** : flags `--optimize-project`, `--qa-check`, `--publish-preflight` et `--selftest` `v9.2.0`.

## [9.1.0] - 2026-12-31
### Ajouté
- **Télémétrie Config / Tokens / Quotas Antigravity (`agy_sync/telemetry_agy.py`)** : collecte read-only (`?mode=ro`, `timeout=0.5`) sur `pricing_ledger_v1.sqlite` et `~/.context-mode/context.db`, ventilation `system_prompt` / `mcp` / `tools` / `messages`, quotas Gemini & Claude/GPT, économies Context Mode, breakdown par projet, détection d'anomalies (port debug désactivé, surcharge skills/plugins, quota `<= 30%`, budget `HOT > 190L`) et masquage strict des secrets/e-mails.
- **Vues `Tokens` (`#telemetry`) & `dashboard_views.py`** : extraction de `agy_sync/dashboard_views.py` (`< 400L`), barre de segments `.seg-bar`, table `#tel-proj-tbl`, KPI Quotas et CLI `--telemetry` (`--json` et tableau formaté) ainsi que `[TELEMETRY-SUMMARY]` sur `--audit-tools`.
- **Détection instantanée des nouveaux projets** : `detect_unindexed_projects()` (scandir superficiel, gated par `new_project_watch`), champ `new_projects` dans `GET /api/state`, bannière `#new-proj-banner`, endpoint `POST /api/projects/discover` (`index_now: true`) pour l'indexation incrémentale sans écraser les projets existants.
- **API authentifiée** : `GET /api/telemetry` et `POST /api/projects/discover` protégés par `Host`, `X-Agy-Token`, `Origin` (POST) et plafond `64 KiB`.
- Schéma de configuration `SCHEMA_VERSION = "9.1"`.

### Modifié
- **Toolchain & UX** : agents absents repliés par défaut dans `<details id="absent-agents">` ; contact mainteneur migré vers `agata.sensei@gmail.com` dans l'UI, la doc, les scripts de build et les tests.

### Corrigé
- **Garde Doc-Drift (`agy_sync/remediator.py`)** : `fix_doc_drift_ref` refuse désormais les remplacements croisés `src/ <-> test/` et les échanges impl/test (`manual_review`).
- **Journaux hérités (`agy_sync/audit_log.py`)** : `query_audit_logs()` propage correctement l'horodatage d'en-tête aux lignes `updates.log` sans timestamp.

## [9.0.0] - 2026-12-30
### Ajouté
- **Découverte multi-agents (`agy_sync/agent_discovery.py`)** : détection de 12 codeurs IA, inventaire unifié plugins/skills, racines projets dynamiques et audit de parité (`Source`, `CLI`, `Portable .pyz`, `.desktop`, `.deb`).
- **Radar v9.0 & bouton 1-clic `Installer`** : catégorie `Agent Skill`, filtrage anti-bruit (`awesome-*`, démos 0 étoile, doublons), miroir non destructif des skills, endpoint `POST /api/radar/quick-install` et filtre `Installables uniquement`.
- **Vue Synthèse Post-Scan (`#synthesis`)** : auto-ouverture après scan (`auto_redirect_synthesis`), ratio cache SHA-256, delta santé/drift/alertes et projets signalés.
- **Paquet natif `.deb` & Parity Sync** : `scripts/build_deb.py` (`dpkg-deb --build --root-owner-group`), `scripts/linux/sync_all_installs.sh` (zéro `sudo`), flags CLI `--parity-check` et `--agents`, intégration CI `.github/workflows/build-portable.yml` et `scripts/release.sh`.
- Schéma de configuration `SCHEMA_VERSION = "9.0"` (migration auto depuis `"8.0"`).

## [8.2.2] - 2026-12-29
### Corrigé
- `.github/workflows/build-portable.yml` : ajout explicite de `GH_REPO` / `--repo` (sans checkout dans `publish-release`), `GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}`, `set -euo pipefail`, et filtrage `-f` des binaires/sommes avant `sha256sum` et `gh release`.

## [8.2.1] - 2026-12-29
### Corrigé
- `agy_sync/cleaner_rules.py` : durcissement multi-OS de `is_sanctuary_path()` (racines système/lecteur `p == p.parent` & `C:\`, `/run/user/*`, `/tmp/rclone*`, `/data/antigravity-data/app/.context-mode`, ainsi que `mesa_shader_cache*` et `rclone*` sous `~/.cache` et les racines d'offload quel que soit `IS_WINDOWS`).
- `tests/test_cleaner.py` : alignement de la fixture Electron/Firefox de `test_active_process_guard_marks_busy_and_refuses_deletion` sur `%APPDATA%` / `%LOCALAPPDATA%` sous Windows.
- `tests/test_cross_platform_v6.py` : détection de Git Bash (hors stub WSL `system32\bash.exe`) dans `test_packaging_artifacts_exist_and_valid_syntax` et test unitaire `IS_WINDOWS=True` pour `is_sanctuary_path()`.
- `.gitignore` : ajout de `.agent/reports/`.

## [8.2.0] - 2026-12-29
### Ajouté
- Kit complet de publication GitHub (`README.md`, `LICENSE` MIT, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`).
- Workflow CI multi-OS (`.github/workflows/ci.yml`) pour `ubuntu-latest` et `windows-latest` (Python `3.12` & `3.13`).
- Génération d'un manifeste unifié `SHA256SUMS` et de notes de release FR/EN dans `.github/workflows/build-portable.yml`.
- Inclusion automatique de `README.md`, `LICENSE`, `SECURITY.md`, `CHANGELOG.md` et `assets/agy-workspace-sync.svg` dans les archives portables.
- Auto-synchronisation atomique du lanceur `~/.local/bin/agy-sync-portable-live` (`cmp -s`, `bash -n`, `install -m 755` + `mv -f`, garde `AGY_SYNC_REEXEC=1`).
- Fallback Windows `tasklist /FI "PID eq <pid>" /NH` dans `WebInstanceRegistry._is_pid_alive()`.

### Corrigé
- Suppression du dernier cycle d'import (`__init__ -> web_app -> web_lifecycle -> __init__`) en passant par `CONFIG_MOD as _cfg` depuis `.config` (**DAG strict à 0 cycle**).
- Élimination des chemins utilisateur codés en dur dans les scripts livrés (`$HOME` / `AGY_SYNC_SRC_DIR`).
- Durcissement de `.gitignore` (cache Python, builds, `.env*`, `graphify-out/`, état agent volatil, logs, SQLite, OS noise).

## [8.1.0] - 2026-12-29
### Ajouté
- Extraction de `agy_sync/web_lifecycle.py` (`SSEBroker`, `pump_sse_stream`, `AutoShutdownController`, `WebInstanceRegistry`, `shutdown_signal_guard`).
- Fermeture instantanée de l'application desktop à la croix `X` (`navigator.sendBeacon` + `fetch(..., {keepalive: true})` sur `POST /api/client/bye` + détection EOF socket TCP).
- Constructeur Windows standalone Python embarqué (`scripts/build_windows_standalone.py`, allowlist HTTPS `www.python.org`, vérification SHA-256, `Lancer-Agy-Workspace-Sync.vbs`).
- Option `--build-windows` dans `agy-sync-portable-live`.

### Corrigé
- Isolation complète de `web_lifecycle` dans `tests/conftest.py`.
- Prise en charge de `--no-browser` / `--keep-alive` pour désactiver l'auto-shutdown.

## [8.0.0] - 2026-12-28
### Ajouté
- Module d'audit interne (`agy_sync/audit_log.py`) avec vue `#logs`, modes Standard/Verbose et exports anonymisés (`.md`, `.json`, `.jsonl`, `.txt`, `llm`).
- Moteur d'auto-réparation (`agy_sync/remediator.py`) : `chmod 0600`, désactivation sûre MCP (`disabled: true`), symlinks morts, Doc-Drift et maintenance SQLite WAL.
- Paramètres complets validés côté serveur (8 catégories, `schema_version = "8.0"`).

## [7.x] - 2026-12
### Ajouté
- Centre de contrôle web **Material Design 3** autonome hors-ligne (`agy_sync/web_app.py`, `agy_sync/dashboard.py`, `agy_sync/dashboard_assets.py`), 4 palettes, thèmes Clair/Sombre et SSE temps réel.
- Packaging multi-plateforme : `.pyz` Linux portable, `.exe` Windows (PyInstaller) et ZIP portables déterministes avec `.sha256`.

## [6.0.0] - 2026-12
### Ajouté
- Couche de compatibilité multi-plateforme (`agy_sync/platform_compat.py`) supportant Linux et Windows (TUI `msvcrt`, chemins portables `.portable` / `.agy-portable/`, scripts PowerShell et `.cmd`).

## [5.x] - 2026-11
### Ajouté
- Radar GitHub contextuel (`agy_sync/radar.py`), traduction FR auto (`agy_sync/radar_i18n.py`) et auto-installeur vérifié (`agy_sync/radar_installer.py`).
- Nettoyage PC/Dev ultra-sûr à 3 niveaux (`SAFE`/`REVIEW`/`SYSTEM_RO`) et Hard Sanctuary (`agy_sync/cleaner.py`, `agy_sync/cleaner_rules.py`).

## [4.0.0] - 2026-11
### Ajouté
- Première architecture modulaire Python stdlib-only : moteur forensique 0-Token, empreinte `SHA-256` profonde, scanner multi-projets, sécurité DLP et menu terminal TUI (`--menu`).
