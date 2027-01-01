<div align="center">

<img src="assets/hero-banner.png" alt="Agy-Workspace-Sync — 0-Token Local Cockpit, Multi-Project Forensics & 12 AI Coders" width="100%" />

<br />

# Agy-Workspace-Sync <img src="assets/agy-workspace-sync.svg" alt="Agy-Workspace-Sync Logo" width="84" height="84" />

**0-Token Local Cockpit, Edge-to-Edge Material Design 3 UI, Multi-Project Forensics & Multi-Agent AI Inventory for Linux and Windows**

<p>
  <strong>🌐 English</strong> ·
  <a href="README.fr.md">🇫🇷 Français</a>
</p>

<p>
  <a href="https://github.com/Utaku08/agy-workspace-sync/releases/tag/v9.3.1"><img src="https://img.shields.io/badge/version-v9.3.1-1f6feb?style=flat-square" alt="Version v9.3.1" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%E2%80%933.14%20%C2%B7%20stdlib%20only-3776ab?style=flat-square" alt="Python 3.11-3.14 stdlib only" />
  <img src="https://img.shields.io/badge/dependencies-0%20runtime-0ea5e9?style=flat-square" alt="0 runtime dependencies" />
  <img src="https://img.shields.io/badge/tests-155%20PASS-2ea043?style=flat-square" alt="155 tests PASS" />
  <img src="https://img.shields.io/badge/DAG-0%20cycles-0969da?style=flat-square" alt="DAG 0 cycles" />
  <img src="https://img.shields.io/badge/Linux-.deb%20%7C%20.pyz%20%7C%20x64-f59e0b?style=flat-square" alt="Linux .deb / .pyz / x64" />
  <img src="https://img.shields.io/badge/Windows-.exe%20%7C%20Standalone-0078d4?style=flat-square" alt="Windows .exe / Standalone" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6e7781?style=flat-square" alt="MIT License" /></a>
<a href="https://utaku08.github.io/agy-workspace-sync/"><img src="https://img.shields.io/badge/demo-Interactive%20Cockpit-14b8a6?style=flat-square&logo=githubpages&logoColor=white" alt="Live Interactive Demo" /></a>
</p>

<p>
  <a href="#whats-new">What's New</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#features">Features</a> ·
  <a href="#ai-coders">AI Coders</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#security">Security</a>
</p>

</div>

---

## Why `Agy-Workspace-Sync`?

Modern AI coding workflows waste thousands of tokens re-reading entire repositories, miss subtle structural decay, and scatter skills, plugins, and MCP servers across a dozen local tools. **`Agy-Workspace-Sync`** replaces guesswork with a **100% local, zero-dependency forensic cockpit** before a single LLM call is made.

| Pillar | What It Solves |
| :--- | :--- |
| **Zero-Token Pre-Session Intelligence** | Maps repositories, detects `Doc-Drift`, import cycles, monoliths, and God Nodes completely offline—so every AI prompt starts with exact context instead of re-indexing your codebase. |
| **True 0-LLM Deep Forensics** | Multi-threaded deep `SHA-256` hashing (`--forensic` / `--deep-hash`) catches stealth file mutations even when `mtime` and file size are unchanged, paired with multi-language AST analysis and `unslop-anything` UI checks (`detect.js` `0/0/0`). |
| **Non-Destructive System Hygiene** | Three-tier cleanup (`SAFE` / `REVIEW` / `SYSTEM_RO`) guarded by **Hard Sanctuary** on Linux Mint & Windows, plus safe SQLite maintenance (`wal_checkpoint(PASSIVE)` + `optimize`) without `sudo`. |
| **Zero Electron, Zero Cloud** | `100%` Python standard library (`3.11–3.14`), **0 external runtime dependencies**, ephemeral loopback-only HTTP/SSE server (`127.0.0.1`), offline Material Design 3 UI, **31 modules** (`< 1,450` lines/module), and **0 DAG cycles**. |

---
<a id="interactive-demo"></a>
## Interactive Demo (Zero Install)

Test the Material Design 3 cockpit directly in your browser using 100% synthetic, anonymized telemetry—no backend, no account, and no installation required.

<div align="center">
  <a href="https://utaku08.github.io/agy-workspace-sync/" target="_blank">
    <img src="assets/demo-preview.png" alt="Launch Agy-Workspace-Sync Interactive Demo" width="92%" />
  </a>
  <p>
    <a href="https://utaku08.github.io/agy-workspace-sync/">
      <img src="https://img.shields.io/badge/%E2%96%B6%20Launch%20Interactive%20Cockpit-0f766e?style=for-the-badge" alt="Launch Interactive Cockpit" />
    </a>
  </p>
</div>

**What you can explore live:**
- **All 10 Material Design 3 views**: Overview, Projects (with interactive forensic Side Sheet), Tokens & Quotas, Cleanup, Tools & Agents, GitHub Radar, Build & Release, Logs, Settings, and About.
- **Live UI controls**: switch between **4 color palettes** (`Teal`, `Cobalt`, `Violet`, `Amber`), **Light / Dark mode**, and **EN / FR** language in real time.
- **Interactive filters & exports**: filter the 12 AI coders, test GitHub Radar category toggles, sort token consumption per project, and inspect PII-redacted log exports.
- **Offline fallback**: clone the repo and open `docs/index.html` directly in any browser—zero external dependencies.
<a id="whats-new"></a>
## What's New (`v9.1` – `v9.3.1`)

> [!NOTE]
> **`v9.3.1`** hardens the end-to-end release pipeline with strict `README`/`CHANGELOG` parity gates, `origin/main` reconciliation, push-order enforcement (`main` before `$TAG`, zero `--force`), and automated GitHub Release changelog injection.

- **`v9.3.1` — Hardened Release Pipeline & Auto-Changelog**: Enforces `README.md`/`CHANGELOG.md` parity before commit/tag, reconciles `origin/main`, guarantees non-destructive push order (`main` before `$TAG`), and injects release notes automatically into GitHub Releases.
- **`v9.3` — RAM-Only Credentials Bridge & Release Hygiene Audit**: Masked in-memory credential detection (`credentials_bridge.py`, `GIT_TERMINAL_PROMPT=0`) and pre-publish hygiene gates across Source, APK, `.deb`, `.zip`, and `.pyz` artifacts (`release_hygiene.py`, `privacy_blocked_terms`).
- **`v9.2` — Multi-Plugin AI Optimizer & `Build & Release`**: Idempotent `AGY-AUTO` project optimization (`project_optimizer.py`), isolated T0 QA gates, universal **`Build & Release`** panel (`git_publisher.py`, `dashboard_publish.py`), and **10 validated Settings categories**.
- **`v9.1` — Antigravity / AGY-Context / Context-Mode Telemetry**: Read-only SQLite collection (`?mode=ro`) over `pricing_ledger_v1.sqlite` and `context.db`, surfacing `7d Quota`, `CM tok`, anomaly KPIs, per-project breakdowns, and instant new-project banners (`#new-proj-banner`).

---

<a id="architecture"></a>
## Architecture Overview

Every scan, audit, and cleanup operation runs locally inside a strict acyclic module graph (**31 modules**, **0 import cycles**) with an authenticated loopback bridge (`127.0.0.1`).

```mermaid
flowchart LR
    subgraph Local["Local Environment (Read-Only Discovery)"]
        Repos["Multi-Project Workspaces<br/>AST · Deep SHA-256 · Doc-Drift"]
        Agents["12 AI Coding Agents<br/>Skills · Plugins · MCP"]
        DBs["Local SQLite Telemetry<br/>?mode=ro Read-Only"]
    end

    subgraph Engine["Agy-Workspace-Sync Core (Python 3.11–3.14 Stdlib · 0 Deps · 0 DAG Cycles)"]
        Forensics["Forensics & T0 QA Engine"]
        Sanctuary["Hard Sanctuary Cleaner<br/>SAFE / REVIEW / SYSTEM_RO"]
        Publish["Build & Release Pipeline<br/>RAM-Only Auth · Hygiene Gates"]
    end

    subgraph UI["Offline Interfaces (127.0.0.1 · 256-bit Token · CSP)"]
        Web["Material Design 3 Web App<br/>10 Views · HTTP/SSE"]
        TUI["Fullscreen Terminal TUI<br/>--menu (Linux / Windows)"]
        CLI["Scriptable CLI<br/>JSON / MD / LLM Exports"]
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
## Benchmarks & Resource Footprint

### Architectural Footprint vs. Alternatives

| Dimension | `Agy-Workspace-Sync` | Electron-Based Dev Cockpits | Raw LLM Repo Pre-Indexing |
| :--- | :---: | :---: | :---: |
| **Runtime Dependencies** | **0** (Python `3.11–3.14` stdlib) | Chromium + Node.js + npm tree | External SDKs + Cloud API |
| **Pre-Session LLM Token Cost** | **0 tokens** | 0 – High (if cloud-backed) | High (full repo context window) |
| **Architecture Integrity** | **31 modules** (`< 1,450` LOC/mod) · **0 DAG cycles** | Monolithic bundle | N/A |
| **Network Exposure** | `127.0.0.1` only · **256-bit HMAC** · `64 KiB` body cap | Variable + remote telemetry | Cloud endpoints required |
| **Test Suite** | **155 PASS** + isolated `--selftest` sandbox | Varies | Non-deterministic |
| **Offline Capability** | **100% offline** (`.deb`, `.pyz`, `.exe`, Standalone ZIP) | Partial | None |

### Measured Runtime Performance

> [!TIP]
> Reproduce these measurements on your own hardware using `python3 scripts/bench.py` (stdlib-only, zero side effects).

| Workload | Target Metric | Result *(replace via `scripts/bench.py`)* | Notes |
| :--- | :--- | :---: | :--- |
| **CLI Cold Start** (`--version` / `--help`) | Wall time | `TBD ms` | Stdlib imports only, no venv overhead |
| **Isolated Self-Test** (`--selftest`) | Wall time | `TBD ms` | Full sandbox verification |
| **Agent Discovery** (`--agents`) | Wall time | `TBD ms` | Read-only scan across 12 AI coder paths |
| **Disk Hygiene Scan** (`--clean-scan`) | Wall time | `TBD ms` | Read-only tier classification (`SAFE`/`REVIEW`/`SYSTEM_RO`) |
| **Deep Forensic Hash** (`--forensic`) | Throughput | `TBD MB/s` | Multi-threaded `SHA-256` (`×5–8` threads) |
| **Local Web Cockpit Idle** (`--web`) | Peak RSS | `TBD MiB` | Loopback HTTP/SSE server without Electron |

*Reference hardware: `[CPU / RAM / OS / Python version — auto-filled by scripts/bench.py]`*

---

<a id="features"></a>
## Features (10 Material Design 3 Views + Fullscreen TUI)

| View / Module | Purpose | Key Capabilities |
| :--- | :--- | :--- |
| **1. `Overview`** | Executive dashboard of host & repositories | Global health score + exact breakdown, inter-run deltas (`prev_report.json` vs `last_report.json`), project/alert/cache KPIs. |
| **2. `Projects`** | 0-Token multi-project forensics | Multi-language AST, deep `SHA-256` (`×5–8` threads), monoliths, import cycles, God Nodes, fuzzy `Doc-Drift`, detail **Side Sheet** + copy-ready Antigravity prompt. |
| **3. `Cleanup`** | PC/Dev disk & SQLite hygiene | `SAFE` / `REVIEW` / `SYSTEM_RO` tiers, Linux Mint & Windows **Hard Sanctuary** (roots, profiles, escaping symlinks locked), SQLite `wal_checkpoint` / `optimize`, Cargo offload. |
| **4. `Tools & Agents`** | Unified AI & Dev environment inventory | Dynamic detection of **12 AI coders**, filterable inventory of installed plugins & skills, 1-click Portable / Installed / `.deb` parity audit, MCP + DLP audit. |
| **5. `GitHub Radar`** | 0-Token contextual tech watch | Balanced multi-coder discovery (`Agent Skill` category), local translation cache, verified **1-click `Install`**, `Installable only` filter, multi-agent mirroring. |
| **6. `Synthesis`** (`#synthesis`) | Immediate post-scan executive brief | Auto-redirect after `Quick Sync` or `Deep Audit` (`auto_redirect_synthesis`), before/after deltas, `SHA-256` cache hit ratio, actionable next steps. |
| **7. `Logs & Audit`** (`#logs`) | Structured, shareable observability | `0o600` JSONL audit log, severity/module filters, `Verbose` mode, automatic **PII anonymization** for LLM sharing, `.md` / `.json` / `.jsonl` / `.txt` / `llm` exports. |
| **8. `Auto-Remediator`** | Reversible atomic self-healing | Mandatory `.bak.<ts>` backups before action: `chmod 0600` on `.env` / `mcp_config.json`, optional MCP disable (`disabled: true`), dead symlinks, `Doc-Drift`, SQLite WAL. |
| **9. `Build & Release`** (`#publish`) | T0 QA, preflight & zero-`--force` publishing | 7 preflight pills (`.gitignore`, PII, cycles, `gh`/`gpg`), allowlisted builders, dry-run mode, CI tracking, and anonymized failed CI logs. |
| **10. `Settings` & `About`** | Full cockpit configuration & diagnostics | **10 server-validated categories** (`SCHEMA_VERSION = "9.3"`), automatic migration from `"9.2"`, Reset, JSON Export, version & update checks. |
| **Terminal TUI (`--menu`)** | Browserless fullscreen cockpit | Auto-responsive (`Alt-Screen`, `SIGWINCH` on Linux / `msvcrt` on Windows) with direct shortcuts to scans, cleanup, tools, logs, and remediation. |

---

<a id="ai-coders"></a>
## Supported AI Coding Agents (`12` Agents)

**100% read-only** detection via `agy_sync/agent_discovery.py` across Linux, Windows, and macOS (no `sudo` required).

| Agent | Audited Components |
| :--- | :--- |
| **Google Antigravity** | Skills, Plugins, MCP (`mcp_config.json`), offload symlink probes |
| **Gemini CLI** | CLI binary, settings, Extensions / Plugins |
| **Claude Code** | Skills, Plugins, Commands, Agents, MCP (`~/.claude.json`) |
| **OpenAI Codex CLI** | Skills (`~/.codex/skills`, `~/.agents/skills`), MCP (`config.toml`) |
| **Cursor** | Rules / Skills (`~/.cursor/rules`), MCP (`mcp.json`) |
| **Windsurf** | MCP (`~/.codeium/windsurf/mcp_config.json`) |
| **OpenCode** | Binary & XDG / AppData configuration |
| **Cline** | VS Code extension & global storage |
| **Roo Code** | VS Code extension & global storage |
| **Continue** | `~/.continue` config & VS Code extension |
| **Aider** | Binary & session/config files (`~/.aider*`) |
| **VS Code Copilot** | VS Code extension detection |

<details>
<summary><strong>Inspect all detected Linux & Windows paths (12 agents)</strong></summary>

| Agent | Detected Paths / Entry Points (Linux & Windows) |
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
## Installation & Quick Start (`< 60s`)

### Release Artifacts

| Platform | Artifact | Highlights |
| :--- | :--- | :--- |
| **Debian / Ubuntu / Linux Mint** | `agy-workspace-sync_9.3.1-1_all.deb` | Native `.deb` package (`agy-sync`, `agy-sync-desktop`, app menu entry & SVG icon). |
| **Windows (Portable `.exe`)** | `agy-workspace-sync-v9.3.1-windows-portable.zip` | Includes `Agy-Workspace-Sync.exe`, `.portable` marker, and docs. |
| **Windows (Zero-Install / AV-Friendly)** | `agy-workspace-sync-v9.3.1-windows-standalone.zip` | Bundles official Python `3.12.9` from `www.python.org` (SHA-256 verified), **0 AV false positives**, `.vbs` / `.bat` launchers. |
| **Linux (Portable `.pyz`)** | `agy-workspace-sync-linux-portable.pyz` | Stdlib-only zipapp executable on Python `3.11–3.14+`. |
| **Linux (`x86_64` Binary)** | `agy-workspace-sync-linux-x64` | Standalone PyInstaller binary. |
| **Integrity Checksums** | `SHA256SUMS` | Unified SHA-256 checksums for every release artifact. |

### Debian / Ubuntu / Linux Mint

```bash
# 1. Install the native .deb package
sudo apt install ./agy-workspace-sync_9.3.1-1_all.deb
agy-sync-desktop

# 2. Or sync Source / CLI / .pyz / portable desktop icon without sudo
bash scripts/linux/sync_all_installs.sh

# 3. Or run directly from source
python3 agy_workspace_sync.py --web --app-window
```

### Windows

```powershell
# Portable (.exe): extract ZIP and double-click Agy-Workspace-Sync.exe
# Standalone (embedded Python 3.12.9): extract ZIP and double-click Lancer-Agy-Workspace-Sync.vbs

# Or per-user PowerShell install from cloned repository
powershell -ExecutionPolicy Bypass -File scripts/windows/install-windows.ps1
```

### 100% Portable Mode (`--portable` / `.portable`)

Place an empty `.portable` file next to the binary (or pass `--portable`) to isolate all config and cache inside `.agy-portable/{config,cache}` without touching your OS user profile:

```bash
python3 agy_workspace_sync.py --portable --web --app-window
```

---

<a id="cli-reference"></a>
## CLI Reference

| Flag | Description |
| :--- | :--- |
| `--web --app-window` | Launch the local M3 web app (`127.0.0.1` + SSE) in a dedicated chromeless window. |
| `--keep-alive` | Keep the `--web` server running after closing the window. |
| `--menu` | Open the auto-responsive fullscreen Terminal TUI. |
| `--forensic` *(alias `--deep-hash`)* | Force full file reads and deep `SHA-256` re-hashing (detects stealth mutations). |
| `--agents` | List all 12 detected AI coding agents along with installed plugins and skills. |
| `--optimize-project NAME` | Optimize a repository for AI coders (`AGY-AUTO` markers, `HOT` budget, `.git/info/exclude`, honors `--dry-run`). |
| `--qa-check NAME` | Run isolated T0 QA gates on a repository (syntax, tests, AST cycles, PII/secret scan). |
| `--publish-preflight NAME` | Run read-only release readiness checks (`.gitignore`, PII, cycles, `gh`/`gpg`, builders). |
| `--parity-check` | Verify parity across `Source`, `CLI`, `Portable .pyz`, `.desktop`, and `.deb`. |
| `--radar` | Run the 0-token contextual GitHub Radar (24h local cache, read-only). |
| `--radar-install OWNER/REPO` | Inspect and install a verified GitHub Radar tool (honors `--dry-run` and `-y` / `--yes`). |
| `--clean-scan` | Scan PC/Dev caches in read-only mode (table or `--json`). |
| `--clean-safe` | Clean `SAFE` targets and run SQLite maintenance (honors `--dry-run`). |
| `--logs-export FMT` | Export audit logs (`md`, `json`, `jsonl`, `txt`, `llm` — PII-anonymized by default; supports `--out PATH`, `--verbose`, `--no-anonymize`). |
| `--remediate-list` | List available internal self-healing remediations in read-only mode. |
| `--portable` | Enable standalone portable mode (`.agy-portable/{config,cache}`). |
| `--selftest` | Run the built-in self-test suite inside a temporary sandbox (zero side effects). |

---

## Building, Testing & Development

<details>
<summary><strong>Test suite, package builders & release orchestration commands</strong></summary>

```bash
# Unit & integration test suite (155 tests PASS)
PYTHONDONTWRITEBYTECODE=1 pytest -o cache_dir=/tmp/agy_sync_pytest_cache -q

# Built-in sandboxed self-test
python3 agy_workspace_sync.py --selftest

# Build native Debian/Ubuntu/Linux Mint package (.deb + .sha256)
python3 scripts/build_deb.py

# Build Linux portable zipapp (.pyz)
python3 scripts/build_portable_linux.py --out dist/agy-workspace-sync-linux-portable.pyz

# Build cross-platform portable ZIP (+ .sha256)
python3 scripts/build_portable_zip.py

# Build Windows Standalone ZIP (embedded official Python 3.12.9)
python3 scripts/build_windows_standalone.py

# Verify artifact integrity
sha256sum -c SHA256SUMS

# Full release orchestration (dry-run)
bash scripts/release.sh --dry-run
```

```powershell
# Windows: build Agy-Workspace-Sync.exe (PyInstaller)
powershell -ExecutionPolicy Bypass -File scripts/windows/build_windows_exe.ps1
```

</details>

Technical Documentation: [Architecture & Strict DAG](docs/ARCHITECTURE.md) · [Contributing Guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

---

<a id="security"></a>
## Security & Privacy

- **Minimal Attack Surface**: Local HTTP/SSE server binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`), secured with a **256-bit token** (`hmac.compare_digest`), strict `Host`/`Origin` validation, **CSP** headers, and a `64 KiB` request body cap.
- **Hard Sanctuary Protection**: System roots, user profiles, sensitive config files, and escaping symlinks are structurally locked against deletion; `SYSTEM_RO` entries are strictly read-only.
- **Zero Telemetry & PII Anonymization**: Zero outbound analytics. All `#logs` exports (`llm`, `.md`, `.json`, `.jsonl`, `.txt`) automatically redact secrets and personal filesystem paths.
- See [SECURITY.md](SECURITY.md) for the complete threat model and disclosure policy.

---

## License & Author

- **Author**: [Utaku08](https://github.com/Utaku08)
- **License**: [MIT](LICENSE)
