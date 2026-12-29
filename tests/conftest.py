"""Global pytest isolation fixtures for agy-workspace-sync tests."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import agy_workspace_sync as cli
from agy_sync import (
    audit_log,
    cleaner,
    config,
    menu,
    radar,
    radar_i18n,
    radar_installer,
    remediator,
    reports,
    toolchain,
    updater,
    web_app,
    web_lifecycle,
)


@pytest.fixture(autouse=True)
def _isolate_agy_sync_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Redirect all config/cache/report/state paths to tmp_path so tests never touch real $HOME."""
    cfg_dir = tmp_path / "agy_config"
    cache_dir = tmp_path / "agy_cache"
    local_bin_dir = tmp_path / "agy_local_bin"
    runtime_dir = tmp_path / "runtime"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    local_bin_dir.mkdir(parents=True, exist_ok=True)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

    path_map: dict[str, Path] = {
        "CONFIG_DIR": cfg_dir,
        "CONFIG_PATH": cfg_dir / "config.json",
        "SKILL_PACKS_STATE_PATH": cfg_dir / "skill_packs_state.json",
        "CACHE_DIR": cache_dir,
        "LOCAL_BIN_DIR": local_bin_dir,
        "REPORT_MD": cache_dir / "last_report.md",
        "REPORT_JSON": cache_dir / "last_report.json",
        "PREV_REPORT_JSON": cache_dir / "prev_report.json",
        "DASHBOARD_HTML": cache_dir / "dashboard.html",
        "GITHUB_CACHE_PATH": cache_dir / "github_updates_cache.json",
        "RADAR_CACHE_PATH": cache_dir / "github_radar_cache.json",
        "RADAR_I18N_CACHE_PATH": cache_dir / "radar_i18n_cache.json",
        "UPDATER_LOG_PATH": cache_dir / "updates.log",
        "UPDATER_STATUS_PATH": cache_dir / "last_update_status.json",
        "CLEANUP_LOG_PATH": cache_dir / "cleanup.log",
        "APP_AUDIT_LOG_PATH": cache_dir / "app_audit.jsonl",
    }

    modules = (
        config, audit_log, remediator, reports, toolchain, updater,
        radar_i18n, radar, radar_installer, menu, cleaner, web_lifecycle, web_app, cli,
    )
    for mod in modules:
        for attr, target in path_map.items():
            if hasattr(mod, attr):
                monkeypatch.setattr(mod, attr, target)

    return path_map
