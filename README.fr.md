<div align="center">

<img src="assets/hero-banner.png" alt="Agy-Workspace-Sync — Cockpit local 0-Token, Forensique multi-projets & 12 codeurs IA" width="100%" />

<br />



# Agy-Workspace-Sync <img src="assets/agy-workspace-sync.svg" alt="Logo Agy-Workspace-Sync" width="84" height="84" />

**Cockpit local 0-Token, Material Design 3 à bord perdu, Forensique multi-projets & Inventaire Multi-Codeurs IA pour Linux et Windows**

<p>
  <a href="README.md">🌐 English</a> ·
  <strong>🇫🇷 Français</strong>
</p>

<p>
  <a href="https://github.com/Utaku08/agy-workspace-sync/releases/tag/v9.3.1"><img src="https://img.shields.io/badge/version-v9.3.1-1f6feb?style=flat-square" alt="Version v9.3.1" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%E2%80%933.14%20%C2%B7%20stdlib%20seule-3776ab?style=flat-square" alt="Python 3.11-3.14 stdlib seule" />
  <img src="https://img.shields.io/badge/d%C3%A9pendances-0%20externe-0ea5e9?style=flat-square" alt="0 dépendance externe" />
  <img src="https://img.shields.io/badge/tests-155%20PASS-2ea043?style=flat-square" alt="155 tests PASS" />
  <img src="https://img.shields.io/badge/DAG-0%20cycle-0969da?style=flat-square" alt="DAG 0 cycle" />
  <img src="https://img.shields.io/badge/Linux-.deb%20%7C%20.pyz%20%7C%20x64-f59e0b?style=flat-square" alt="Linux .deb / .pyz / x64" />
  <img src="https://img.shields.io/badge/Windows-.exe%20%7C%20Standalone-0078d4?style=flat-square" alt="Windows .exe / Standalone" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licence-MIT-6e7781?style=flat-square" alt="Licence MIT" /></a>
<a href="https://utaku08.github.io/agy-workspace-sync/"><img src="https://img.shields.io/badge/d%C3%A9mo-Cockpit%20Interactif-14b8a6?style=flat-square&logo=githubpages&logoColor=white" alt="Démo interactive en ligne" /></a>
</p>

<p>
  <a href="#nouveautes">Nouveautés</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#fonctionnalites">Fonctionnalités</a> ·
  <a href="#codeurs-ia">Codeurs IA</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#cli">CLI</a> ·
  <a href="#securite">Sécurité</a>
</p>

</div>

---

## Pourquoi `Agy-Workspace-Sync` ?

Les workflows de développement assistés par IA gaspillent des milliers de tokens à relire des dépôts entiers, laissent passer des dérives structurelles silencieuses et dispersent skills, plugins et serveurs MCP dans une douzaine d'outils locaux. **`Agy-Workspace-Sync`** fournit un **cockpit forensique 100 % local et sans dépendance** avant même le premier appel LLM.

| Pilier | Bénéfice concret |
| :--- | :--- |
| **Intelligence pré-session 0-Token** | Cartographie locale, détection des changements, `Doc-Drift`, cycles d'import, monolithes et God Nodes sans appeler aucun LLM : vos prompts démarrent avec un contexte exact. |
| **Forensique profonde 0-LLM** | Empreinte `SHA-256` multi-thread (`--forensic` / `--deep-hash`) pour détecter les mutations furtives à `mtime`/taille identiques, AST multi-langages et vérification UI `unslop-anything` (`detect.js` `0/0/0`). |
| **Hygiène système non destructive** | Nettoyage classé en 3 tiers (`SAFE` / `REVIEW` / `SYSTEM_RO`) protégé par **Hard Sanctuary** Linux Mint & Windows, plus maintenance SQLite sûre (`wal_checkpoint(PASSIVE)` + `optimize`) sans `sudo`. |
| **Zéro Electron, Zéro Cloud** | `100 %` Python stdlib (`3.11–3.14`), **0 dépendance externe** à l'exécution, serveur HTTP/SSE éphémère lié à `127.0.0.1`, UI Material Design 3 hors-ligne, **31 modules** (`< 1 450` lignes/module) et **0 cycle** dans le DAG. |

---
<a id="demo-interactive"></a>
## Démo interactive (sans installation)

Testez le cockpit Material Design 3 directement dans votre navigateur avec des données synthétiques 100 % anonymisées : aucun serveur, aucun compte et aucune installation requis.

<div align="center">
  <a href="https://utaku08.github.io/agy-workspace-sync/" target="_blank">
    <img src="assets/demo-preview.png" alt="Lancer la démo interactive Agy-Workspace-Sync" width="92%" />
  </a>
  <p>
    <a href="https://utaku08.github.io/agy-workspace-sync/">
      <img src="https://img.shields.io/badge/%E2%96%B6%20Ouvrir%20le%20Cockpit%20Interactif-0f766e?style=for-the-badge" alt="Ouvrir le Cockpit Interactif" />
    </a>
  </p>
</div>

**Ce que vous pouvez tester en direct :**
- **Les 10 vues Material Design 3** : Aperçu, Projets (avec Side Sheet forensique), Tokens & Quotas, Nettoyage, Outils & Agents, Radar GitHub, Build & Release, Logs, Paramètres et À propos.
- **Personnalisation temps réel** : bascule entre **4 palettes** (`Teal`, `Cobalt`, `Violet`, `Amber`), mode **Clair / Sombre** et interface **EN / FR**.
- **Filtres et exports interactifs** : filtrage des 12 codeurs IA, filtres du Radar GitHub, tri de la consommation de tokens par projet et aperçu des exports de logs anonymisés.
- **Utilisation hors-ligne** : clonez le dépôt et ouvrez directement `docs/index.html` dans votre navigateur, sans aucune dépendance externe.
<a id="nouveautes"></a>
## Nouveautés majeures (`v9.1` – `v9.3.1`)

> [!NOTE]
> **`v9.3.1`** durcit le pipeline de release de bout en bout avec parité `README`/`CHANGELOG` obligatoire, réconciliation `origin/main`, push ordonné (`main` avant `$TAG`, zéro `--force`) et injection automatique du Changelog dans GitHub Releases.

- **`v9.3.1` — Pipeline Release durci & Changelog auto** : parité `README.md`/`CHANGELOG.md` obligatoire avant commit/tag, réconciliation `origin/main`, push **`main` avant `$TAG`** (zéro `--force`) et injection automatique dans GitHub Releases.
- **`v9.3` — Pont d'identifiants RAM-only & Audit d'hygiène** : détection masquée en mémoire (`credentials_bridge.py`, `GIT_TERMINAL_PROMPT=0`) et garde pré-publication Source / APK / `.deb` / `.zip` / `.pyz` (`release_hygiene.py`, `privacy_blocked_terms`).
- **`v9.2` — Optimiseur IA multi-plugins & `Build & Release`** : génération idempotente `AGY-AUTO` par projet (`project_optimizer.py`), QA T0 isolée, panneau universel **`Build & Release`** (`git_publisher.py`, `dashboard_publish.py`) et **10 catégories Paramètres**.
- **`v9.1` — Télémétrie Antigravity / AGY-Context / Context-Mode** : collecte read-only (`?mode=ro`) sur `pricing_ledger_v1.sqlite` et `context.db`, KPI `Quota 7j` / `CM tok` / `anom.`, breakdown par projet et détection instantanée des nouveaux projets (`#new-proj-banner`).

---

<a id="architecture"></a>
## Vue d'ensemble de l'architecture

Chaque scan, audit ou nettoyage s'exécute localement dans un graphe de modules strictement acyclique (**31 modules**, **0 cycle d'import**) exposé via un pont loopback authentifié (`127.0.0.1`).

```mermaid
flowchart LR
    subgraph Local["Environnement Local (Découverte Read-Only)"]
        Repos["Dépôts Multi-Projets<br/>AST · Deep SHA-256 · Doc-Drift"]
        Agents["12 Codeurs IA<br/>Skills · Plugins · MCP"]
        DBs["Télémétrie SQLite Locale<br/>?mode=ro Lecture Seule"]
    end

    subgraph Engine["Cœur Agy-Workspace-Sync (Python 3.11–3.14 Stdlib · 0 Dep · 0 Cycle DAG)"]
        Forensics["Moteur Forensique & QA T0"]
        Sanctuary["Nettoyeur Hard Sanctuary<br/>SAFE / REVIEW / SYSTEM_RO"]
        Publish["Pipeline Build & Release<br/>Auth RAM-Only · Hygiène"]
    end

    subgraph UI["Interfaces Hors-Ligne (127.0.0.1 · Jeton 256 bits · CSP)"]
        Web["Application Web Material Design 3<br/>10 Vues · HTTP/SSE"]
        TUI["Terminal TUI Plein Écran<br/>--menu (Linux / Windows)"]
        CLI["CLI Scriptable<br/>Exports JSON / MD / LLM"]
    end

    Repos --> Forensics
    Agents --> Forensics
    DBs --> Forensics
    Forensics --> Web
    Forensics --> TUI
    Forensics --> CLI
    Sanctuary --> Web
    Publish --> Web
```

---

<a id="benchmarks"></a>
## Benchmarks & Empreinte Ressources

### Empreinte architecturale comparée

| Critère | `Agy-Workspace-Sync` | Cockpits Desktop Electron | Pré-indexation LLM brute |
| :--- | :---: | :---: | :---: |
| **Dépendances à l'exécution** | **0** (Python `3.11–3.14` stdlib) | Chromium + Node.js + arbre npm | SDK externes + API Cloud |
| **Coût en tokens pré-session** | **0 token** | 0 à élevé (si cloud) | Élevé (fenêtre complète) |
| **Intégrité architecturale** | **31 modules** (`< 1 450` L/mod) · **0 cycle DAG** | Bundle monolithique | N/A |
| **Surface réseau** | `127.0.0.1` seul · **HMAC 256 bits** · max `64 KiB` | Variable + télémétrie distante | Endpoints cloud requis |
| **Couverture de tests** | **155 PASS** + bac à sable `--selftest` | Variable | Non déterministe |
| **Mode hors-ligne** | **100 % hors-ligne** (`.deb`, `.pyz`, `.exe`, ZIP Standalone) | Partiel | Aucun |

### Performances mesurées

> [!TIP]
> Reproduisez ces mesures sur votre machine avec `python3 scripts/bench.py` (stdlib uniquement, zéro effet de bord).

| Scénario | Métrique | Résultat *(à remplir via `scripts/bench.py`)* | Notes |
| :--- | :--- | :---: | :--- |
| **Démarrage à froid CLI** (`--version` / `--help`) | Temps réel | `TBD ms` | Imports stdlib seuls, sans surcharge venv |
| **Auto-test isolé** (`--selftest`) | Temps réel | `TBD ms` | Vérification complète en bac à sable |
| **Détection des agents** (`--agents`) | Temps réel | `TBD ms` | Scan lecture seule des 12 codeurs IA |
| **Scan hygiène disque** (`--clean-scan`) | Temps réel | `TBD ms` | Classification `SAFE` / `REVIEW` / `SYSTEM_RO` |
| **Hachage forensique profond** (`--forensic`) | Débit | `TBD Mo/s` | `SHA-256` multi-thread (`×5–8` threads) |
| **Cockpit Web local au repos** (`--web`) | Pic RSS | `TBD Mio` | Serveur loopback HTTP/SSE sans Electron |

*Matériel de référence : `[CPU / RAM / OS / version Python — généré automatiquement par scripts/bench.py]`*

---

<a id="fonctionnalites"></a>
## Toutes les fonctionnalités (10 vues M3 + Terminal TUI)

| Vue / Module | Rôle | Actions clés |
| :--- | :--- | :--- |
| **1. `Aperçu`** | Tableau de bord synthétique du poste et des dépôts | Score de santé global + ventilation exacte, deltas inter-runs (`prev_report.json` vs `last_report.json`), KPI projets / alertes / cache. |
| **2. `Projets`** | Forensique multi-projets 0-Token | AST multi-langages, Deep `SHA-256` (`×5–8` threads), monolithes, cycles d'import, God Nodes, `Doc-Drift` flou, **Side Sheet** de détail + prompt Antigravity prêt à copier. |
| **3. `Nettoyage`** | Hygiène disque PC/Dev et bases SQLite | Tiers `SAFE` / `REVIEW` / `SYSTEM_RO`, **Hard Sanctuary** Linux Mint & Windows (racines, profils, symlinks sortants protégés), `wal_checkpoint` / `optimize` SQLite, Cargo offload. |
| **4. `Outils & Agents`** | Inventaire unifié de l'environnement IA & Dev | **12 codeurs IA** détectés dynamiquement, inventaire filtrable des plugins & skills installés, audit parité Portable / Installé / `.deb` en 1 clic, audit MCP + DLP. |
| **5. `Radar GitHub`** | Veille technique contextuelle 0-token | Découverte multi-codeurs équilibrée (catégorie `Agent Skill`), traduction FR automatique + cache local, bouton **`Installer` 1-clic** vérifié, filtre `Installables uniquement`, miroir multi-agents. |
| **6. `Synthèse`** (`#synthesis`) | Compte-rendu exécutif immédiat post-scan | Redirection automatique après `Sync rapide` ou `Audit profond` (`auto_redirect_synthesis`), deltas avant/après, ratio de cache `SHA-256`, actions immédiates. |
| **7. `Logs & Audit`** (`#logs`) | Observabilité interne structurée et partageable | Journal JSONL `0o600`, filtres par sévérité/module, mode `Verbose`, **anonymisation PII** pour partage LLM, exports `.md`, `.json`, `.jsonl`, `.txt` et `llm`. |
| **8. `Auto-Remediator`** | Corrections internes réversibles et atomiques | Sauvegarde `.bak.<ts>` préalable : `chmod 0600` sur `.env` / `mcp_config.json`, désactivation MCP optionnel (`disabled: true`), symlinks morts, `Doc-Drift`, SQLite WAL. |
| **9. `Build & Release`** (`#publish`) | QA T0, preflight & publication GitHub sans `--force` | 7 pilules preflight (`.gitignore`, PII, cycles, `gh`/`gpg`), builders allowlistés, dry-run, suivi CI et logs échoués anonymisés. |
| **10. `Paramètres` & `À propos`** | Configuration complète et diagnostic du cockpit | **10 catégories** validées côté serveur (`SCHEMA_VERSION = "9.3"`), migration auto depuis `"9.2"`, Reset, Export JSON, version et contrôle des mises à jour. |
| **Terminal TUI (`--menu`)** | Interface plein écran sans navigateur | Auto-responsive (`Alt-Screen`, `SIGWINCH` sous Linux / `msvcrt` sous Windows), raccourcis directs vers scans, nettoyage, outils, logs et réparations. |

---

<a id="codeurs-ia"></a>
## Écosystème Multi-Codeurs IA supportés (`12` agents)

Détection **100 % en lecture seule** par `agy_sync/agent_discovery.py`, sur Linux, Windows et macOS (sans `sudo`).

| Agent | Éléments audités |
| :--- | :--- |
| **Google Antigravity** | Skills, Plugins, MCP (`mcp_config.json`), sondes symlinks offload |
| **Gemini CLI** | Binaire CLI, paramètres, Extensions / Plugins |
| **Claude Code** | Skills, Plugins, Commandes, Agents, MCP (`~/.claude.json`) |
| **OpenAI Codex CLI** | Skills (`~/.codex/skills`, `~/.agents/skills`), MCP (`config.toml`) |
| **Cursor** | Rules / Skills (`~/.cursor/rules`), MCP (`mcp.json`) |
| **Windsurf** | MCP (`~/.codeium/windsurf/mcp_config.json`) |
| **OpenCode** | Binaire & configuration XDG / AppData |
| **Cline** | Extension VS Code & stockage global |
| **Roo Code** | Extension VS Code & stockage global |
| **Continue** | Configuration `~/.continue` & extension VS Code |
| **Aider** | Binaire & fichiers de session/config (`~/.aider*`) |
| **VS Code Copilot** | Détection extension VS Code |

<details>
<summary><strong>Afficher tous les chemins détectés (Linux & Windows — 12 agents)</strong></summary>

| Agent | Chemins / Points d'entrée détectés (Linux & Windows) |
| :--- | :--- |
| **Google Antigravity** | `agy`, `antigravity`, `~/.gemini`, `~/.gemini/config/mcp_config.json`, `$XDG_CONFIG_HOME/Antigravity`, `%APPDATA%\Antigravity`, `~/.gemini/{config,antigravity}/{skills,plugins}` |
| **Gemini CLI** | `gemini`, `~/.gemini/settings.json`, `~/.gemini/extensions` |
| **Claude Code** | `claude`, `~/.claude`, `~/.claude.json`, `~/.claude/{commands,agents,skills,plugins}` |
| **OpenAI Codex CLI** | `codex`, `~/.codex`, `~/.codex/config.toml`, `~/.codex/skills`, `~/.agents/skills` |
| **Cursor** | `cursor`, `~/.cursor`, `~/.cursor/rules`, `~/.cursor/mcp.json` |
| **Windsurf** | `windsurf`, `~/.codeium/windsurf`, `~/.codeium/windsurf/mcp_config.json` |
| **OpenCode** | `opencode`, `$XDG_CONFIG_HOME/opencode`, `$XDG_DATA_HOME/opencode`, `%APPDATA%\opencode`, `%LOCALAPPDATA%\opencode` |
| **Cline** | VS Code `globalStorage/saoudrizwan.claude-dev`, `~/.vscode/extensions/saoudrizwan.claude-dev-*` |
| **Roo Code** | VS Code `globalStorage/rooveterinaryinc.roo-cline`, `~/.vscode/extensions/rooveterinaryinc.roo-cline-*` |
| **Continue** | `~/.continue`, `~/.vscode/extensions/continue.continue-*` |
| **Aider** | `aider`, `~/.aider*` |
| **VS Code Copilot** | `~/.vscode/extensions/github.copilot-*` |

</details>

---

<a id="installation"></a>
## Installation & Démarrage rapide (`< 60s`)

### Quel fichier télécharger dans GitHub Releases ?

| Plateforme | Fichier | Détails |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Linux Mint** | `agy-workspace-sync_9.3.1-1_all.deb` | Paquet natif `.deb` (commandes `agy-sync`, `agy-sync-desktop`, entrée menu & icône SVG). |
| **Windows (portable `.exe`)** | `agy-workspace-sync-v9.3.1-windows-portable.zip` | Inclut `Agy-Workspace-Sync.exe`, le marqueur `.portable` et la documentation. |
| **Windows (zéro installation / AV-friendly)** | `agy-workspace-sync-v9.3.1-windows-standalone.zip` | Embarque Python `3.12.9` officiel (`www.python.org` + SHA-256), **0 faux positif antivirus**, lanceurs `.vbs` / `.bat`. |
| **Linux (portable `.pyz`)** | `agy-workspace-sync-linux-portable.pyz` | Zipapp stdlib-only exécutable sur Python `3.11–3.14+`. |
| **Linux (binaire x86_64)** | `agy-workspace-sync-linux-x64` | Binaire autonome compilé via PyInstaller. |
| **Vérification d'intégrité** | `SHA256SUMS` | Empreintes SHA-256 unifiées de tous les livrables de la release. |

### Debian / Ubuntu / Linux Mint

```bash
# 1. Installer le paquet natif .deb
sudo apt install ./agy-workspace-sync_9.3.1-1_all.deb
agy-sync-desktop

# 2. Ou synchroniser Source / CLI / .pyz / icône bureau portable sans sudo
bash scripts/linux/sync_all_installs.sh

# 3. Ou lancer directement depuis les sources
python3 agy_workspace_sync.py --web --app-window
```

### Windows

```powershell
# Portable (.exe) : décompresser le ZIP puis double-cliquer sur Agy-Workspace-Sync.exe
# Standalone (Python 3.12.9 embarqué) : décompresser puis double-cliquer sur Lancer-Agy-Workspace-Sync.vbs

# Ou installation PowerShell utilisateur (depuis le dépôt cloné)
powershell -ExecutionPolicy Bypass -File scripts/windows/install-windows.ps1
```

### Mode `100 %` Portable (`--portable` / `.portable`)

Placez un fichier vide nommé `.portable` à côté de l'application (ou passez `--portable`) : toute la configuration et le cache sont isolés dans `.agy-portable/{config,cache}` sans rien écrire dans le profil système.

```bash
python3 agy_workspace_sync.py --portable --web --app-window
```

---

<a id="cli"></a>
## Référence CLI essentielle

| Option | Rôle |
| :--- | :--- |
| `--web --app-window` | Lance l'application web M3 locale (`127.0.0.1` + SSE) dans une fenêtre dédiée sans barre d'outils. |
| `--keep-alive` | Maintient le serveur `--web` actif même après fermeture de la fenêtre. |
| `--menu` | Ouvre l'interface Terminal TUI plein écran auto-responsive. |
| `--forensic` *(alias `--deep-hash`)* | Force la relecture et le re-hachage `SHA-256` complet (détecte les mutations furtives). |
| `--agents` | Affiche les 12 agents codeurs IA détectés, leurs plugins et skills installés. |
| `--optimize-project NAME` | Optimise un projet pour codeurs IA (marqueurs `AGY-AUTO`, budget `HOT`, `.git/info/exclude`, respecte `--dry-run`). |
| `--qa-check NAME` | Exécute les portes QA T0 isolées du dépôt (syntaxe, tests, cycles AST, scan PII/secrets). |
| `--publish-preflight NAME` | Vérifie les prérequis de release en lecture seule (`.gitignore`, PII, cycles, `gh`/`gpg`, builders). |
| `--parity-check` | Vérifie la parité entre `Source`, `CLI`, `Portable .pyz`, `.desktop` et `.deb`. |
| `--radar` | Active le Radar GitHub contextuel 0-token (cache 24h, lecture seule). |
| `--radar-install OWNER/REPO` | Inspecte et installe un outil GitHub Radar vérifié (respecte `--dry-run` et `-y` / `--yes`). |
| `--clean-scan` | Scanne les caches PC/Dev en lecture seule (tableau ou `--json`). |
| `--clean-safe` | Nettoie les cibles `SAFE` et exécute la maintenance SQLite (respecte `--dry-run`). |
| `--logs-export FMT` | Exporte les logs d'audit (`md`, `json`, `jsonl`, `txt`, `llm` — anonymisés par défaut, `--out PATH`, `--verbose`, `--no-anonymize`). |
| `--remediate-list` | Liste les auto-réparations internes disponibles en lecture seule. |
| `--portable` | Active le mode portable autonome (`.agy-portable/{config,cache}`). |
| `--selftest` | Exécute l'auto-test intégré dans un bac à sable temporaire (aucun effet de bord). |

---

## Compilation, Tests & Développement

<details>
<summary><strong>Tests, scripts de packaging et orchestration de release</strong></summary>

```bash
# Tests unitaires & intégration (155 tests PASS)
PYTHONDONTWRITEBYTECODE=1 pytest -o cache_dir=/tmp/agy_sync_pytest_cache -q

# Auto-test autonome en bac à sable
python3 agy_workspace_sync.py --selftest

# Construire le paquet natif Debian/Ubuntu/Linux Mint (.deb + .sha256)
python3 scripts/build_deb.py

# Construire le zipapp Linux portable (.pyz)
python3 scripts/build_portable_linux.py --out dist/agy-workspace-sync-linux-portable.pyz

# Construire le ZIP portable multi-plateforme (+ .sha256)
python3 scripts/build_portable_zip.py

# Construire le ZIP Windows Standalone (Python 3.12.9 officiel embarqué)
python3 scripts/build_windows_standalone.py

# Vérifier l'intégrité des livrables téléchargés
sha256sum -c SHA256SUMS

# Orchestration complète de release (dry-run)
bash scripts/release.sh --dry-run
```

```powershell
# Windows : compiler Agy-Workspace-Sync.exe (PyInstaller)
powershell -ExecutionPolicy Bypass -File scripts/windows/build_windows_exe.ps1
```

</details>

Documentation technique : [Architecture & DAG strict](docs/ARCHITECTURE.md) · [Guide de contribution](CONTRIBUTING.md) · [Historique des versions](CHANGELOG.md)

---

<a id="securite"></a>
## Sécurité & Confidentialité

- **Surface réseau minimale** : serveur HTTP/SSE local lié uniquement à `127.0.0.1:<port>` (jamais `0.0.0.0`), authentifié par jeton **256 bits** (`hmac.compare_digest`), validation `Host`/`Origin`, en-têtes **CSP** stricts et corps de requête plafonné à `64 KiB`.
- **Hard Sanctuary** : aucune suppression possible de répertoires système, profils personnels, fichiers sensibles ou symlinks sortants ; les éléments `SYSTEM_RO` sont strictement en lecture seule.
- **Zéro télémétrie & anonymisation PII** : aucune donnée envoyée vers un tiers. Les exports `#logs` (`llm`, `.md`, `.json`, `.jsonl`, `.txt`) masquent automatiquement secrets et chemins personnels.
- Voir [SECURITY.md](SECURITY.md) pour le modèle de menace complet et la procédure de signalement.

---

## Licence & Auteur

- **Auteur** : [Utaku08](https://github.com/Utaku08)
- **Licence** : [MIT](LICENSE)
