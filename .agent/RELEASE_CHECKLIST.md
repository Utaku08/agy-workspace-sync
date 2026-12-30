# Release Checklist — agy-workspace-sync v9.0.0

- [x] Version bumped to `9.0.0`, `SCHEMA_VERSION = "9.0"`, `RADAR_CACHE_SCHEMA = "9.0"`
- [x] Zero AST import cycles across `agy_sync/` (`0` cycles)
- [x] Every `agy_sync/*.py` module `< 1,500L` (max: `radar.py` 1,439L)
- [x] `python3 -m py_compile agy_workspace_sync.py agy_sync/*.py scripts/build_*.py` -> PASS
- [x] `bash -n scripts/release.sh scripts/linux/agy-sync-portable-live scripts/linux/install_portable_desktop.sh scripts/linux/sync_all_installs.sh` -> PASS
- [x] `pytest -o cache_dir=/tmp/agy_sync_pytest_cache -q tests/` -> `137 passed`
- [x] `python3 agy_workspace_sync.py --selftest` -> `SELFTEST_OK (v9.0.0)`
- [x] `detect.js --platform web` on exported `dashboard.html` -> `0 / 0 / 0`
- [x] PII/Secret grep gate -> `0 leaks`
- [x] `dist/agy-workspace-sync_9.0.0-1_all.deb` built & verified (`dpkg-deb --info`/`--contents`, 0 excluded files)
- [x] `dist/agy-workspace-sync-linux-portable.pyz` built & selftest -> `SELFTEST_OK (v9.0.0)`
- [x] `dist/agy-workspace-sync-v9.0.0-portable.zip` built & `.sha256` written
- [ ] Run on host: `chmod +x scripts/build_deb.py scripts/linux/sync_all_installs.sh && bash scripts/linux/sync_all_installs.sh`
- [ ] Run on host: `sudo apt install ./dist/agy-workspace-sync_9.0.0-1_all.deb` (optional system install)
- [ ] Run on host: `bash scripts/release.sh` (commit, tag `v9.0.0`, push, CI watch)
