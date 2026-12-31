# Release Checklist — agy-workspace-sync v9.3.0

- [x] Version bumped to `9.3.0`, `SCHEMA_VERSION = "9.3"`
- [x] Zero AST import cycles across `agy_sync/` (`0` cycles, `0` `from . import`)
- [x] Every `agy_sync/*.py` module `< 1,500L` (max: `radar.py` 1,444L, 31 modules, `MONO=0`)
- [x] `python3 -m py_compile agy_workspace_sync.py agy_sync/*.py scripts/build_*.py` -> PASS
- [x] `bash -n scripts/release.sh scripts/linux/*.sh scripts/linux/agy-sync-portable-live` -> PASS
- [x] `pytest -o cache_dir=/tmp/agy_sync_pytest_cache -q tests/` -> `151 passed`
- [x] `python3 agy_workspace_sync.py --selftest` -> `SELFTEST_OK (v9.3.0)`
- [x] `detect.js` on exported `dashboard.html` -> `0 / 0 / 0`
- [x] `dist/agy-workspace-sync_9.3.0-1_all.deb` built & verified (`Version: 9.3.0-1`, `Maintainer: Johan Crokaert <agata.sensei@gmail.com>`, 0 excluded files)
- [x] `dist/agy-workspace-sync-linux-portable.pyz` built & `--portable --selftest` -> `SELFTEST_OK (v9.3.0)`
- [x] `dist/agy-workspace-sync-v9.3.0-portable.zip` built & `.sha256` written
- [ ] Run on host: `bash scripts/linux/sync_all_installs.sh`
- [ ] Run on host: `sudo apt install ./dist/agy-workspace-sync_9.3.0-1_all.deb` (optional system install)
- [ ] Run on host: rebuild `graphify-out/` and run `bash scripts/release.sh` (commit, tag `v9.3.0`, push, CI watch)
