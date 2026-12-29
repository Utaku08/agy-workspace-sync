# RELEASE CHECKLIST — agy-workspace-sync v8.2.0

**Date:** 2026-12-29 · **Schema:** `8.0` · **State:** **V8_2_0_READY_FOR_HOST_PUSH**

| Gate / Item | Status | Evidence |
| --- | --- | --- |
| **Syntax (`py_compile` / `bash -n`)** | **PASS** | All `.py`, 4 shell scripts & `scripts/release.sh` valid |
| **Unit & Integration Tests** | **PASS** | `131 passed` in `17.68s` (`0` failed) |
| **Strict Import DAG** | **PASS** | `graphify cycles` -> `No circular import dependencies detected.` (`0` cycles; `1126 nodes, 3743 edges, 35 communities`) |
| **Module Size Budget** | **PASS** | Max: `toolchain.py` = `1,383L` (all `.py` `< 1,450L`) |
| **CLI Selftest** | **PASS** | `SELFTEST_OK (v8.2.0)` (both host launcher & `.pyz`) |
| **UI Quality (`detect.js`)** | **PASS** | **0 critical, 0 noticeable, 0 minor** |
| **PII / Secrets Hygiene** | **PASS** | `0 leaks` in `agy_workspace_sync.py`, `agy_sync/`, `scripts/`, `packaging/`, `.github/`, `docs/`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |
| **`.gitignore` Hardening** | **PASS** | All volatile/private patterns excluded |
| **GitHub Publication Kit** | **PASS** | `README.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `.github/workflows/ci.yml`, `.github/workflows/build-portable.yml` |
| **Local `dist/` & `SHA256SUMS`** | **PASS** | `agy-workspace-sync-linux-portable.pyz` (24 entries), `agy-workspace-sync-v8.2.0-portable.zip` (36 entries), `dist/SHA256SUMS` |
| **GPG Signature (`SHA256SUMS.asc`)** | **HOST_PENDING** | No GPG secret key in sandbox (`SHA256SUMS`-only fallback active) |
| **GitHub Repo / Tag `v8.2.0` / Push** | **HOST_PENDING** | Sandbox lacks git identity & `gh auth` |
| **Windows `.exe` ZIP + Standalone ZIP + Linux x64** | **HOST_PENDING** | Run `bash scripts/release.sh` outside sandbox (triggers `build-portable.yml`, downloads `.exe` ZIP, uploads `windows-standalone.zip`) |

## Finish on Host Terminal
```bash
bash scripts/release.sh
```
