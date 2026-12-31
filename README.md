<div align="center">

<img src="assets/agy-workspace-sync.svg" alt="Agy-Workspace-Sync Logo" width="96" height="96" />

# Agy-Workspace-Sync

**Cockpit local 0-Token, Material Design 3 à bord perdu, Forensique multi-projets &amp; Multi-Codeurs IA pour Linux et Windows**

<p>
  <a href="https://github.com/Utaku08/agy-workspace-sync/releases/tag/v9.3.0"><img src="https://img.shields.io/badge/version-v9.3.0-1f6feb?style=flat-square" alt="Version v9.3.0" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%E2%80%933.14%20%C2%B7%200%20d%C3%A9pendance-3776ab?style=flat-square" alt="Python 3.11-3.14 stdlib-only" />
  <img src="https://img.shields.io/badge/tests-147%20PASS-2ea043?style=flat-square" alt="147 tests PASS" />
  <img src="https://img.shields.io/badge/DAG-0%20cycle-0969da?style=flat-square" alt="DAG 0 cycle" />
  <img src="https://img.shields.io/badge/Linux-.deb%20%2F%20.pyz%20%2F%20x64-f59e0b?style=flat-square" alt="Linux .deb / .pyz / x64" />
  <img src="https://img.shields.io/badge/Windows-.exe%20%2F%20Standalone-0078d4?style=flat-square" alt="Windows .exe / Standalone" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licence-MIT-6e7781?style=flat-square" alt="Licence MIT" /></a>
</p>

<p>
  <a href="#nouveautes-v90">Nouveautés v9.0</a> ·
  <a href="#fonctionnalites">Fonctionnalités</a> ·
  <a href="#codeurs-ia">Codeurs IA</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#cli">CLI</a> ·
  <a href="#compilation">Compilation</a> ·
  <a href="#securite">Sécurité</a>
</p>

</div>

---

<a id="nouveautes-v90"></a>
> ### Nouveautés majeures `v9.3.0`
> 1. **Pont d'identifiants RAM-seule (`agy_sync/credentials_bridge.py`)** : détection masquée de GitHub Auth (`gh`, `ENV`, `hosts.yml`, `.git-credentials`, `.netrc`, `SSH`), GPG et clés LLM ; jetons strictement en mémoire RAM (`GIT_TERMINAL_PROMPT=0`), CLI `--credentials` et `GET /api/credentials?probe=0|1`.
> 2. **Garde Hygiène Code & Artefacts (`agy_sync/release_hygiene.py`)** : audit pré-publication source et paquets compilés (`.apk`, `.deb`, `.zip`, `.pyz`, `.tar.gz`), blocage secrets / chemins privés / `privacy_blocked_terms` et `POST /api/publish/hygiene`.
> 3. **UI `Aperçu` / `Tokens` / `Synthèse` / `Release` (`v9.3.0`)** : synchronisation exacte des KPI `Quota 7j` / `CM tok` / `anom.` et de l'anneau santé barre haute, bouton `Actualiser Télémétrie` unique, compteur `#tel-proj-cnt` exact, panneau `Identifiants Détectés` et `Audit Hygiène Code & Artefacts`.
> 4. **Socle `v9.0–v9.2` conservé** : optimiseur projets IA (`project_optimizer.py`), pipeline Build & Release (`git_publisher.py`), télémétrie `Tokens`, 12 codeurs IA, Radar 1-clic, Synthèse post-scan et `SCHEMA_VERSION = "9.3"`.

---

## Pourquoi `Agy-Workspace-Sync` ?

- **Économie massive de tokens IA avant chaque session** : cartographie locale, détection des changements et `Doc-Drift` sans appeler aucun LLM. Vos prompts démarrent avec un contexte exact au lieu de relire tout le dépôt.
- **Détection forensique 0-LLM** : empreinte `SHA-256` profonde (`--forensic` / `--deep-hash`) pour repérer les mutations furtives à `mtime`/taille identiques, AST multi-langages, cycles d'import, God Nodes et vérification UI `unslop-anything` (`detect.js` `0/0/0`).
- **Hygiène PC/Dev sans `sudo` ni risque** : nettoyage classé en 3 tiers (`SAFE` / `REVIEW` / `SYSTEM_RO`) protégé par **Hard Sanctuary** Linux Mint & Windows, plus maintenance SQLite non destructive (`wal_checkpoint(PASSIVE)` + `optimize`).
- **Autonomie totale, sans Electron ni cloud** : `100 %` Python stdlib (`3.11–3.14`), **0 dépendance externe** à l'exécution, serveur HTTP/SSE éphémère lié à `127.0.0.1`, interface Material Design 3 hors-ligne, **25 modules** (`< 1 500` lignes/module) et **0 cycle** dans le DAG.

---

<a id="fonctionnalites"></a>
## Toutes les fonctionnalités (9 vues M3 & moteur)

| Vue / Module | Rôle | Actions clés |
| :--- | :--- | :--- |
| **1. `Aperçu`** | Tableau de bord synthétique du poste et des dépôts. | Score de santé global + ventilation exacte, deltas inter-runs (`prev_report.json` vs `last_report.json`), KPI projets / alertes / cache. |
| **2. `Projets`** | Forensique multi-projets 0-Token. | AST multi-langages, Deep `SHA-256` (×5–8 threads), monolithes, cycles d'import, God Nodes, `Doc-Drift` flou, **Side Sheet** de détail + prompt Antigravity prêt à copier. |
| **3. `Nettoyage`** | Hygiène disque PC/Dev et bases SQLite. | Tiers `SAFE` / `REVIEW` / `SYSTEM_RO`, **Hard Sanctuary** Linux Mint & Windows (racines, profils, symlinks sortants protégés), `wal_checkpoint` / `optimize` SQLite, Cargo offload. |
| **4. `Outils & Agents`** | Inventaire unifié de l'environnement IA & Dev. | **12 codeurs IA** détectés dynamiquement, inventaire filtrable de tous les plugins & skills installés, audit parité Portable / Installé / `.deb` en 1 clic, audit MCP + DLP. |
| **5. `Radar GitHub`** | Veille technique contextuelle 0-token. | Découverte multi-codeurs équilibrée (catégorie `Agent Skill`), traduction FR automatique + cache local, bouton **`Installer` 1-clic** vérifié, filtre `Installables uniquement`, miroir multi-agents. |
| **6. `Synthèse`** (`#synthesis`) | Compte-rendu exécutif immédiat post-scan. | Redirection automatique après `Sync rapide` ou `Audit profond` (`auto_redirect_synthesis`), deltas avant/après, ratio de cache `SHA-256`, actions immédiates. |
| **7. `Logs & Audit`** (`#logs`) | Observabilité interne structurée et partageable. | Journal JSONL `0o600`, filtres par sévérité/module, mode `Verbose`, **anonymisation PII** pour partage LLM, exports `.md`, `.json`, `.jsonl`, `.txt` et `llm`. |
| **8. `Auto-Remediator`** | Corrections internes réversibles et atomiques. | Sauvegarde `.bak.<ts>` préalable : `chmod 0600` sur `.env` / `mcp_config.json`, désactivation MCP optionnel (`disabled: true`), symlinks morts, `Doc-Drift`, SQLite WAL. |
| **9. `Build & Release`** (`#publish`) | QA T0, preflight & publication GitHub sans `--force`. | 7 pilules preflight (`.gitignore`, PII, cycles, `gh`/`gpg`), builders allowlistés, dry-run, suivi CI et logs échoués anonymisés. |
| **10. `Paramètres` & `À propos`** | Configuration complète et diagnostic du cockpit. | **10 catégories** validées côté serveur (`SCHEMA_VERSION = "9.2"`), migration auto depuis `"9.1"`, Reset, Export JSON, version et contrôle des mises à jour. |
| **Terminal TUI (`--menu`)** | Interface plein écran sans navigateur. | Auto-responsive (`Alt-Screen`, `SIGWINCH` sous Linux / `msvcrt` sous Windows), raccourcis directs vers scans, nettoyage, outils, logs et réparations. |

---

<a id="codeurs-ia"></a>
## Écosystème Multi-Codeurs IA supportés (`12` agents)

Détection **100 % en lecture seule** par `agy_sync/agent_discovery.py`, sur Linux, Windows et macOS (sans `sudo`).

| Agent | Chemins / Points d'entrée détectés (Linux & Windows) | Audit Skills / Plugins / MCP |
| :--- | :--- | :--- |
| **Google Antigravity** | `agy`, `antigravity`, `~/.gemini`, `~/.gemini/config/mcp_config.json`, `$XDG_CONFIG_HOME/Antigravity`, `%APPDATA%\Antigravity` | Skills (`~/.gemini/{config,antigravity}/skills`), Plugins (`~/.gemini/{config,antigravity}/plugins`), MCP (`mcp_config.json`), sondes symlinks offload |
| **Gemini CLI** | `gemini`, `~/.gemini/settings.json`, `~/.gemini/extensions` | Extensions / Plugins (`~/.gemini/extensions`) |
| **Claude Code** | `claude`, `~/.claude`, `~/.claude.json`, `~/.claude/commands`, `~/.claude/agents` | Skills (`~/.claude/skills`), Plugins (`~/.claude/plugins`), MCP (`~/.claude.json`) |
| **OpenAI Codex CLI** | `codex`, `~/.codex`, `~/.codex/config.toml` | Skills (`~/.codex/skills`, `~/.agents/skills`), MCP (`~/.codex/config.toml`) |
| **Cursor** | `cursor`, `~/.cursor`, `~/.cursor/rules` | Rules / Skills (`~/.cursor/rules`), MCP (`~/.cursor/mcp.json`) |
| **Windsurf** | `windsurf`, `~/.codeium/windsurf` | MCP (`~/.codeium/windsurf/mcp_config.json`) |
| **OpenCode** | `opencode`, `$XDG_CONFIG_HOME/opencode`, `$XDG_DATA_HOME/opencode`, `%APPDATA%\opencode`, `%LOCALAPPDATA%\opencode` | Détection binaire & configuration |
| **Cline** | VS Code `globalStorage/saoudrizwan.claude-dev`, `~/.vscode/extensions/saoudrizwan.claude-dev-*` | Détection extension & stockage global |
| **Roo Code** | VS Code `globalStorage/rooveterinaryinc.roo-cline`, `~/.vscode/extensions/rooveterinaryinc.roo-cline-*` | Détection extension & stockage global |
| **Continue** | `~/.continue`, `~/.vscode/extensions/continue.continue-*` | Détection configuration & extension |
| **Aider** | `aider`, `~/.aider*` | Détection binaire & fichiers de session/config |
| **VS Code Copilot** | `~/.vscode/extensions/github.copilot-*` | Détection extension VS Code |

---

<a id="installation"></a>
## Installation & Démarrage rapide (`< 60s`)

### Quel fichier télécharger dans GitHub Releases ?

| Plateforme | Fichier | Détails |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Linux Mint** | `agy-workspace-sync_9.0.0-1_all.deb` | Paquet natif `.deb` (commandes `agy-sync`, `agy-sync-desktop`, entrée menu & icône SVG). |
| **Windows (portable `.exe`)** | `agy-workspace-sync-v9.0.0-windows-portable.zip` | Inclut `Agy-Workspace-Sync.exe`, le marqueur `.portable` et la documentation. |
| **Windows (zéro installation / AV-friendly)** | `agy-workspace-sync-v9.0.0-windows-standalone.zip` | Embarque Python `3.12.9` officiel (téléchargé depuis `www.python.org` + SHA-256), **0 faux positif antivirus**, lanceurs `.vbs` / `.bat`. |
| **Linux (portable `.pyz`)** | `agy-workspace-sync-linux-portable.pyz` | Zipapp stdlib-only exécutable sur Python `3.11–3.14+`. |
| **Linux (binaire x86_64)** | `agy-workspace-sync-linux-x64` | Binaire autonome compilé via PyInstaller. |
| **Vérification d'intégrité** | `SHA256SUMS` | Empreintes SHA-256 unifiées de tous les livrables de la release. |

### Debian / Ubuntu / Linux Mint

```bash
# 1. Installer le paquet natif .deb
sudo apt install ./agy-workspace-sync_9.0.0-1_all.deb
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
| `--forensic` (alias `--deep-hash`) | Force la relecture et le re-hachage `SHA-256` complet (détecte les mutations furtives). |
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

<a id="compilation"></a>
## Compilation, Tests & Développement

```bash
# Tests unitaires & intégration (147 tests PASS)
PYTHONDONTWRITEBYTECODE=1 pytest -o cache_dir=/tmp/agy_sync_pytest_cache -q

# Auto-test autonome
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
```

```powershell
# Windows : compiler Agy-Workspace-Sync.exe (PyInstaller)
powershell -ExecutionPolicy Bypass -File scripts/windows/build_windows_exe.ps1
```

Orchestration complète de release (builds, vérifications, tag & publication GitHub) :

```bash
bash scripts/release.sh --dry-run
```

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

- **Auteur** : Johan Crokaert — [github.com/Utaku08](https://github.com/Utaku08) — `agata.sensei@gmail.com`
- **Licence** : [MIT](LICENSE)
