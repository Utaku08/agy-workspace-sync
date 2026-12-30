# Changelog

Toutes les évolutions notables d'**Agy-Workspace-Sync** sont documentées ici (format SemVer).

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
