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

## v9.3.1 (2026-12-31)
- [x] `agy_sync/config.py`: `VERSION = "9.3.1"` (`SCHEMA_VERSION = "9.3"`)
- [x] `scripts/release.sh`: docs parity gate, `--clean-old-dist` unversioned binaries, `origin/main` `-X ours` merge, `main`-before-tag push, `HEAD == origin/main` verify, Block D repo description + auto Changelog notes
- [x] `.github/workflows/build-portable.yml`: `actions/checkout@v4` + auto `CHANGELOG.md` extraction in `publish-release` + `windows-standalone.zip` + `sudo apt install`
- [x] `agy_sync/git_publisher.py`: `extract_changelog_section()`, `preflight_publish()` docs parity warnings, `execute_publish()` branch-first push & auto Changelog injection (`gh` + `urllib`)
- [x] `README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md` aligned to `v9.3.1` (`155 PASS`)
- [x] Verification: `py_compile` OK, `bash -n` OK, `pytest` `155 passed`, `--selftest` `SELFTEST_OK (v9.3.1)`, `31` modules, max `radar.py` (`1444L`), `0` cycles, `0` PII/email hits
- [ ] Run `bash scripts/release.sh --clean-old-dist` on host
