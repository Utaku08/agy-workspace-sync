"""Unit & security verification suite for agy_sync.cleaner (Option [7])."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from unittest import mock

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import agy_workspace_sync as entry
from agy_sync import cleaner

HOME = Path.home()

_SANCTUARY_CASES = [
    str(HOME / ".cache" / "mesa_shader_cache"),
    str(HOME / ".cache" / "mesa_shader_cache_db"),
    str(HOME / ".cache" / "rclone"),
    "/tmp/rclone_vfs",
    "/run/user/1000/foo",
    str(HOME / ".gemini" / "antigravity" / "skills"),
    str(HOME / ".gemini" / "config" / "mcp_config.json"),
    "/tmp/sample_proj/graphify-out",
    "/tmp/sample_proj/.agent",
    "/tmp/sample_proj/.venv",
    "/tmp/sample_proj/node_modules",
    "/tmp/sample_proj/target/debug/deps",
    "/tmp/sample_proj/vault.kdbx",
    "/tmp/sample_proj/.env",
    "/",
    str(HOME),
]


# ---------------------------------------------------------------------------
# 1. Hard Sanctuary enforcement
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw_path", _SANCTUARY_CASES)
def test_is_sanctuary_path_refuses_all_protected(raw_path: str) -> None:
    assert cleaner.is_sanctuary_path(raw_path) is True


@pytest.mark.parametrize("raw_path", _SANCTUARY_CASES)
def test_execute_cleanup_refuses_sanctuary_items(raw_path: str, tmp_path: Path) -> None:
    item = cleaner.CleanupItem(
        id=f"test:sanctuary:{raw_path}",
        tier=cleaner.TIER_SAFE,
        category="cache",
        label="sanctuary probe",
        action="rmtree",
        paths=[Path(raw_path)],
        size_bytes=1234,
        item_count=1,
    )
    res = cleaner.execute_cleanup(
        [item],
        dry_run=False,
        acquire_lock=False,
        log_path=tmp_path / "cleanup.log",
    )
    assert res["freed_bytes"] == 0
    assert res["cleaned_count"] == 0
    assert res["results"][0]["status"] == "skipped_sanctuary"


# ---------------------------------------------------------------------------
# 2. Symlink escape guard
# ---------------------------------------------------------------------------

def test_symlink_escape_not_followed_or_deleted(tmp_path: Path) -> None:
    external_dir = tmp_path / "external_keep"
    external_dir.mkdir()
    external_file = external_dir / "precious.txt"
    external_file.write_bytes(b"A" * 2048)

    sanctuary_file = tmp_path / "vault.kdbx"
    sanctuary_file.write_bytes(b"SECRET_DB")

    cache_dir = tmp_path / "cache_dir"
    cache_dir.mkdir()
    (cache_dir / "disposable.bin").write_bytes(b"B" * 512)
    escape_link = cache_dir / "escape_link"
    escape_link.symlink_to(external_file)
    sanctuary_link = cache_dir / "sanctuary_link"
    sanctuary_link.symlink_to(sanctuary_file)

    item = cleaner.CleanupItem(
        id="test:symlink_escape",
        tier=cleaner.TIER_SAFE,
        category="cache",
        label="cache with escaping symlinks",
        action="dir_contents",
        paths=[cache_dir],
        size_bytes=512,
        item_count=1,
    )
    res = cleaner.execute_cleanup(
        [item],
        dry_run=False,
        acquire_lock=False,
        log_path=tmp_path / "cleanup.log",
    )

    assert external_file.exists(), "External symlink target must NOT be deleted"
    assert external_file.read_bytes() == b"A" * 2048
    assert sanctuary_file.exists(), "Sanctuary symlink target must NOT be deleted"
    assert sanctuary_file.read_bytes() == b"SECRET_DB"
    assert not (cache_dir / "disposable.bin").exists(), "Real disposable file should be cleaned"
    assert escape_link.is_symlink(), "Escaping symlink itself must be skipped"
    assert sanctuary_link.is_symlink(), "Sanctuary symlink itself must be skipped"
    assert res["results"][0]["status"] == "cleaned"


# ---------------------------------------------------------------------------
# 3. Dry-run invariance
# ---------------------------------------------------------------------------

def test_dry_run_deletes_zero_bytes_and_estimates_size(tmp_path: Path) -> None:
    cache_dir = tmp_path / "fixture_cache"
    cache_dir.mkdir()
    payload_a = cache_dir / "a.bin"
    payload_b = cache_dir / "b.bin"
    payload_a.write_bytes(b"x" * 1024)
    payload_b.write_bytes(b"y" * 2048)
    expected_bytes = 3072

    log_file = tmp_path / "cleanup.log"
    item = cleaner.CleanupItem(
        id="test:dry_run",
        tier=cleaner.TIER_SAFE,
        category="cache",
        label="fixture cache",
        action="rmtree",
        paths=[cache_dir],
        size_bytes=0,
        item_count=1,
    )
    res = cleaner.execute_cleanup(
        [item],
        dry_run=True,
        acquire_lock=False,
        log_path=log_file,
    )

    assert res["dry_run"] is True
    assert res["freed_bytes"] == expected_bytes
    assert res["results"][0]["status"] == "dry_run"
    assert res["results"][0]["freed_bytes"] == expected_bytes
    assert payload_a.exists() and payload_a.stat().st_size == 1024
    assert payload_b.exists() and payload_b.stat().st_size == 2048
    assert not log_file.exists(), "Dry-run must not write audit log"


# ---------------------------------------------------------------------------
# 4. Selective Rust target cleanup
# ---------------------------------------------------------------------------

def test_selective_rust_target_cleanup_preserves_debug_deps(tmp_path: Path) -> None:
    proj = tmp_path / "rust_app"
    proj.mkdir()
    (proj / "Cargo.toml").write_text('[package]\nname = "rust_app"\n', encoding="utf-8")

    rel_dir = proj / "target" / "release"
    doc_dir = proj / "target" / "doc"
    debug_deps = proj / "target" / "debug" / "deps"
    for d in (rel_dir, doc_dir, debug_deps):
        d.mkdir(parents=True)

    (rel_dir / "app_bin").write_bytes(b"R" * 4096)
    (doc_dir / "index.html").write_bytes(b"D" * 1024)
    dep_file = debug_deps / "libcore.rlib"
    dep_file.write_bytes(b"C" * 2048)

    items = cleaner._scan_safe_rust([proj], excludes=[])
    target_items = [i for i in items if i.id == "safe:rust_project_targets"]
    assert len(target_items) == 1
    scanned = target_items[0]
    assert rel_dir in scanned.paths
    assert doc_dir in scanned.paths
    assert all("debug" not in p.parts for p in scanned.paths)

    res = cleaner.execute_cleanup(
        target_items,
        dry_run=False,
        acquire_lock=False,
        log_path=tmp_path / "cleanup.log",
    )
    assert res["results"][0]["status"] == "cleaned"
    assert not rel_dir.exists()
    assert not doc_dir.exists()
    assert debug_deps.is_dir()
    assert dep_file.exists() and dep_file.read_bytes() == b"C" * 2048


# ---------------------------------------------------------------------------
# 5. Active process guard (Electron / Firefox)
# ---------------------------------------------------------------------------

def test_active_process_guard_marks_busy_and_refuses_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    fake_home = tmp_path / "home"
    if sys.platform == "win32":
        appdata = fake_home / "AppData" / "Roaming"
        localappdata = fake_home / "AppData" / "Local"
        monkeypatch.setenv("APPDATA", str(appdata))
        monkeypatch.setenv("LOCALAPPDATA", str(localappdata))
        electron_cache = appdata / "Code" / "Cache" / "Cache_Data"
        ff_cache = localappdata / "Mozilla" / "Firefox" / "Profiles" / "default-release" / "cache2"
    else:
        electron_cache = fake_home / ".config" / "Code" / "Cache" / "Cache_Data"
        ff_cache = fake_home / ".cache" / "mozilla" / "firefox" / "default-release" / "cache2"
    electron_cache.mkdir(parents=True)
    e_file = electron_cache / "entry.bin"
    e_file.write_bytes(b"E" * 1024)

    ff_cache.mkdir(parents=True)
    f_file = ff_cache / "entry.bin"
    f_file.write_bytes(b"F" * 1024)

    running = ({"code", "firefox"}, {"/usr/bin/code", "/usr/bin/firefox"}, True)

    with (
        mock.patch.object(cleaner, "HOME", fake_home),
        mock.patch.object(cleaner, "_get_running_processes", return_value=running),
        mock.patch.object(cleaner, "_has_open_handles_under", return_value=False),
    ):
        review_items = cleaner._scan_review_targets([], excludes=[], running_procs=running)
        by_id = {i.id: i for i in review_items}

        assert "review:electron:code" in by_id
        assert "review:firefox_cache2" in by_id
        assert by_id["review:electron:code"].busy is True
        assert by_id["review:firefox_cache2"].busy is True
        assert "BUSY" in (by_id["review:electron:code"].busy_reason or "")
        assert "BUSY" in (by_id["review:firefox_cache2"].busy_reason or "")

        res = cleaner.execute_cleanup(
            [by_id["review:electron:code"], by_id["review:firefox_cache2"]],
            dry_run=False,
            acquire_lock=False,
            log_path=tmp_path / "cleanup.log",
        )

    assert res["freed_bytes"] == 0
    assert res["cleaned_count"] == 0
    assert all(r["status"] == "skipped_busy" for r in res["results"])
    assert e_file.exists() and f_file.exists()


# ---------------------------------------------------------------------------
# 6. Python 3.14 argparse %% check
# ---------------------------------------------------------------------------

def test_argparse_help_strings_py314_no_value_error() -> None:
    captured: list[argparse.ArgumentParser] = []
    real_init = argparse.ArgumentParser.__init__

    def _capture_init(self: argparse.ArgumentParser, *args, **kwargs) -> None:
        real_init(self, *args, **kwargs)
        captured.append(self)

    with mock.patch.object(argparse.ArgumentParser, "__init__", _capture_init):
        with mock.patch.object(argparse.ArgumentParser, "parse_args", side_effect=SystemExit(0)):
            with pytest.raises(SystemExit):
                entry.main(["--help"])

    assert captured
    parser = captured[0]
    help_text = parser.format_help()
    assert "--clean-scan" in help_text
    assert "--clean-safe" in help_text

    for action in parser._actions:
        if isinstance(action.help, str) and action.help is not argparse.SUPPRESS:
            bad = re.search(r"(?<!%)%(?![%(])", action.help)
            assert bad is None, f"Unescaped '%' in {action.option_strings}: {action.help!r}"
            _ = action.help % {}
