<div align="center">
  <img src="assets/agy-workspace-sync.svg" alt="Agy-Workspace-Sync Logo" width="112" height="112" />
  <h1>Agy-Workspace-Sync</h1>
  <p><strong>Centre de contrôle local, forensique 0-Token & maintenance PC/Dev — sans dépendance externe.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/version-9.0.0-0B57D0?style=flat-square" alt="Version 9.0.0" />
    <img src="https://img.shields.io/badge/python-3.11%E2%80%933.14%20stdlib--only-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11-3.14 stdlib-only" />
    <img src="https://img.shields.io/badge/IA-0--Token%20AST-146C2E?style=flat-square" alt="0-Token AST" />
    <img src="https://img.shields.io/badge/OS-Linux%20%26%20Windows%20Portable-444746?style=flat-square" alt="Linux & Windows Portable" />
    <img src="https://img.shields.io/badge/UI-Material%20Design%203-6750A4?style=flat-square" alt="Material Design 3" />
    <img src="https://img.shields.io/badge/license-MIT-5F6368?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## Pourquoi Agy-Workspace-Sync ?

Travailler avec des agents IA sur plusieurs dépôts expose vite aux mêmes problèmes :
- **Gaspillage de tokens** : relire des fichiers monolithes, des dépendances circulaires ou des docs obsolètes consomme du contexte inutilement.
- **Risques opérationnels** : fichiers sensibles (`.env`, clés SSH, configs MCP mal protégées) et caches système/dev qui saturent le disque.
- **Outillage lourd** : beaucoup d'outils exigent Electron, Node.js ou un cloud tiers.

**Agy-Workspace-Sync** résout ces problèmes en **pur Python stdlib (`3.11–3.14+`)**, 100 % local, hors-ligne et portable : il cartographie vos projets en **0 token**, détecte la dérive documentaire et les risques de sécurité avant de lancer un agent, nettoie les caches en zone sûre et fournit un centre de contrôle Material Design 3 autonome sur `127.0.0.1`.

---

## Fonctionnalités détaillées

### 1. Moteur Forensique 0-Token & Deep SHA-256
Analyse statique locale de vos dépôts sans appeler aucun LLM :
- Empreinte **`SHA-256` profonde** avec réutilisation de cache (`×5–8` plus rapide sur les relances).
- Extraction AST multi-langages : classes, fonctions, imports et graphe de dépendances.
- Détection des **monolithes** (`> 800L`), **cycles d'import**, **God Nodes** et **Doc-Drift flou** (docs désynchronisées du code réel).
- Génération de `REPO_MAP.md` et `FORENSIC_REPORT.md` prêts à être consommés par un agent.

### 2. Centre de Contrôle Material Design 3 (`--web --app-window`)
Interface locale à bord perdu servant un HTML autonome depuis `127.0.0.1` :
- **100 % hors-ligne** (aucun CDN, aucun Electron, aucun compte requis).
- **4 palettes** Material Design 3 et thèmes **Clair / Sombre** persistés localement.
- Flux **SSE temps réel** pour suivre les analyses, nettoyages et réparations en direct.
- **Fermeture instantanée à la croix `X`** (`navigator.sendBeacon` + `fetch(..., {keepalive: true})` + détection EOF socket TCP + `AutoShutdownController`).

### 3. Interface Terminal TUI auto-responsive (`--menu`)
Mode console natif en plein écran (`Alt-Screen`) compatible **Linux** et **Windows** (`msvcrt`) :
- Redimensionnement dynamique avec debounce (`SIGWINCH` sous POSIX).
- Navigation clavier complète vers l'audit, le nettoyage, le radar GitHub et les paramètres.

### 4. Nettoyage PC/Dev Ultra-Sûr & Maintenance SQLite
Purge déterministe classée en 3 niveaux stricts :
- **`SAFE`** : caches jetables (bytecode Python, caches de build, temporaires vérifiés).
- **`REVIEW`** : éléments volumineux soumis à validation explicite avant suppression.
- **`SYSTEM_RO`** : chemins système ou sensibles en lecture seule (jamais supprimés).
- **Hard Sanctuary** (Linux Mint & Windows) protégeant les répertoires système, profils personnels et dépôts critiques.
- Maintenance **SQLite** non destructive (`wal_checkpoint` et `PRAGMA optimize`).

### 5. Radar GitHub Contextuel, Traduction FR & Auto-Installeur
Découverte de briques utiles à partir du profil réel de votre workspace :
- Filtrage contextuel par catégorie : `skill`, `plugin`, `mcp`, `cli`.
- **Traduction FR automatique** des descriptions avec cache local.
- **Auto-installeur vérifié** (validation d'URL GitHub, sauvegardes atomiques, protection contre les chemins traversants et `zip/tar bomb`).

### 6. Audit Interne, Logs & Export LLM Anonymisé (`#logs`)
Traçabilité complète des actions effectuées par l'outil :
- Modes **Standard** et **Verbose**.
- **Masquage automatique des PII et secrets** (chemins `/home/<user>`, `C:\Users\<user>`, adresses IP locales, e-mails, tokens API/GitHub).
- Exports multi-formats : `.md`, `.json`, `.jsonl`, `.txt` et profil **`llm`** anonymisé prêt à coller dans un ticket ou une session IA.

### 7. Moteur d'Auto-Réparation Interne
Corrections ciblées et non destructives avec sauvegarde préalable :
- Durcissement des permissions de fichiers privés (`chmod 0600` sous POSIX).
- Désactivation sûre de serveurs MCP problématiques (`disabled: true`) au lieu de supprimer la configuration.
- Détection/nettoyage de **symlinks morts**.
- Signalement et resynchronisation **Doc-Drift**.
- Entretien **SQLite WAL**.

### 8. Découverte Multi-Agents, Synthèse Post-Scan & Parité (v9.0.0)
- **Découverte dynamique multi-codeurs** (`agy_sync/agent_discovery.py`) : détecte **12 agents IA** (`Antigravity`, `Gemini CLI`, `Claude Code`, `Codex CLI`, `Cursor`, `Windsurf`, `OpenCode`, `Cline`, `Roo Code`, `Continue`, `Aider`, `VS Code Copilot`), recense tous les plugins/skills installés et vérifie la parité (`Source`, `CLI`, `.pyz`, `.desktop`, `.deb`).
- **Radar 1-clic `Installer`** : prévisualisation `dry_run` puis installation vérifiée avec mise en miroir optionnelle des skills (`--radar-install`, `POST /api/radar/quick-install`).
- **Vue Synthèse Post-Scan (`#synthesis`)** : ouverture automatique après `Sync rapide` / `Audit profond` (ratio cache SHA-256, delta santé, drift/alertes, projets modifiés).
- **Paramètres validés** (`schema_version = "9.0"`) en **8 catégories** + suivi toolchain (`graphify`, `agy-fast`, `context-mode`, `unslop-anything`, `adb`, `rg`, `fd`, `uv`).

---

## Démarrage rapide (< 60s) & Installation

### Prérequis
- **Aucun** si vous utilisez les binaires/archives autonomes des Releases GitHub.
- Depuis les sources : **Python 3.11 à 3.14+** uniquement (aucun `pip install` requis pour l'exécution).

### Linux
```bash
# 1. Lancer directement depuis les sources
python3 agy_workspace_sync.py --web --app-window

# 2. Ou lancer le menu terminal TUI
python3 agy_workspace_sync.py --menu

# 3. Auto-test sans effet de bord
python3 agy_workspace_sync.py --selftest
```
Pour installer le paquet natif Debian/Ubuntu/Linux Mint (`.deb`) :
```bash
python3 scripts/build_deb.py --out-dir dist
sudo apt install ./dist/agy-workspace-sync_9.0.0-1_all.deb
```
Pour synchroniser toutes les installations locales sans `sudo` (Source ↔ CLI ↔ `.pyz` ↔ `.desktop`) :
```bash
bash scripts/linux/sync_all_installs.sh
agy-sync --parity-check
agy-sync --agents
```
Pour l'icône bureau auto-mise à jour (`.pyz` local) :
```bash
bash scripts/linux/install_portable_desktop.sh
```
Le lanceur `~/.local/bin/agy-sync-portable-live` se synchronise automatiquement avec le dépôt source (variable `AGY_SYNC_SRC_DIR` ou `${HOME}/Documents/Projet/agy-workspace-sync`) et prend en charge `--tui`, `--system-state`, `--rebuild-all` et `--build-windows`.

### Windows
Trois options au choix (sans droits administrateur / zéro UAC) :
1. **Releases GitHub (recommandé)** : téléchargez `agy-workspace-sync-v9.0.0-windows-portable.zip` (contient `Agy-Workspace-Sync.exe` + `.portable`) ou directement `Agy-Workspace-Sync.exe`.
2. **ZIP Standalone Python embarqué** (zéro installation) : générez ou ouvrez l'archive standalone et double-cliquez sur `Lancer-Agy-Workspace-Sync.vbs` (sans fenêtre console).
3. **Script PowerShell local** :
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\windows\install-windows.ps1
   ```

### Mode Portable (`--portable` / `.portable`)
En passant `--portable` (ou en plaçant un fichier `.portable` à côté de l'application), toute la configuration, le cache et les journaux sont confinés dans `.agy-portable/` à la racine de l'application.

---

## Compilation, Tests & Développement

```bash
# Vérification syntaxique rapide
python3 -m py_compile agy_workspace_sync.py agy_sync/*.py scripts/build_*.py

# Suite de tests
pytest -q tests/

# Auto-test CLI
python3 agy_workspace_sync.py --selftest

# Construire l'archive Linux portable (.pyz)
python3 scripts/build_portable_linux.py --out dist/agy-workspace-sync-linux-portable.pyz

# Construire le ZIP portable multi-plateforme (+ .sha256)
python3 scripts/build_portable_zip.py --portable-marker --include-pyz

# Construire le ZIP Windows Standalone avec Python officiel embarqué
python3 scripts/build_windows_standalone.py
```
Sous Windows (PowerShell), pour compiler l'exécutable PyInstaller :
```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\build_windows_exe.ps1
```
Vérifier l'intégrité d'un téléchargement avec `SHA256SUMS` :
```bash
# Linux
sha256sum -c SHA256SUMS --ignore-missing
```
```powershell
# Windows (PowerShell)
Get-FileHash -Algorithm SHA256 .\Agy-Workspace-Sync.exe
```

Documentation technique :
- [Architecture & DAG strict](docs/ARCHITECTURE.md)
- [Guide de contribution](CONTRIBUTING.md)
- [Historique des versions](CHANGELOG.md)
- [Politique de sécurité](SECURITY.md)

---

## Sécurité & Confidentialité

- Serveur web lié exclusivement à la boucle locale **`127.0.0.1`** (jamais exposé sur `0.0.0.0`).
- Jeton de session aléatoire **256 bits** validé en temps constant (`hmac.compare_digest`), vérification `Host` et `Origin`, plafond de payload `64 KiB` et en-têtes **CSP** stricts.
- **Zéro télémétrie**, zéro appel cloud caché, zéro élévation `sudo`/UAC.
- Masquage automatique des PII et secrets dans les exports d'audit LLM.
- Voir [SECURITY.md](SECURITY.md) pour le modèle de menace complet et le signalement de vulnérabilités.

---

## Auteur & Licence

- **Auteur :** Crokaert Johan — [github.com/Utaku08](https://github.com/Utaku08) — `crokaertjohan@gmail.com`
- **Licence :** [MIT](LICENSE)
