"""Cycle 3 verification suite for agy-workspace-sync v4.0.0."""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import agy_workspace_sync as entry
from agy_sync import config, menu, reports, scanner, security, toolchain, updater


class _HTMLValidityChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.external_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag.lower())
        for k, v in attrs:
            if k in {"src", "href"} and v and re.match(r"^https?://", v.strip(), re.I):
                self.external_urls.append(v.strip())


# ---------------------------------------------------------------------------
# 1. Python 3.14 argparse %% help-string validation
# ---------------------------------------------------------------------------

def test_argparse_help_strings_py314_safe() -> None:
    captured: list[argparse.ArgumentParser] = []
    real_init = argparse.ArgumentParser.__init__

    def _capture_init(self: argparse.ArgumentParser, *args, **kwargs) -> None:
        real_init(self, *args, **kwargs)
        captured.append(self)

    with mock.patch.object(argparse.ArgumentParser, "__init__", _capture_init):
        with mock.patch.object(argparse.ArgumentParser, "parse_args", side_effect=SystemExit(0)):
            with pytest.raises(SystemExit):
                entry.main(["--help"])

    assert captured, "Expected ArgumentParser to be instantiated"
    parser = captured[0]
    help_text = parser.format_help()
    assert "--menu" in help_text
    assert "--selftest" in help_text

    # Every action help string must survive %-interpolation as Python 3.14 _check_help does.
    for action in parser._actions:
        if isinstance(action.help, str) and action.help is not argparse.SUPPRESS:
            bad = re.search(r"(?<!%)%(?![%(])", action.help)
            assert bad is None, f"Unescaped '%' in {action.option_strings}: {action.help!r}"
            _ = action.help % {}


# ---------------------------------------------------------------------------
# 2. Regression tests
# ---------------------------------------------------------------------------

def test_option6_preserves_last_report_ui_scores(tmp_path: Path) -> None:
    fake_report = tmp_path / "last_report.json"
    original = {
        "generated_at": "2026-12-25T12:00:00+00:00",
        "health_score": 92,
        "projects": [{"name": "DemoApp", "ui_score": 88}],
        "toolchain": {},
    }
    fake_report.write_text(json.dumps(original, indent=2), encoding="utf-8")

    with (
        mock.patch.object(reports, "REPORT_JSON", fake_report),
        mock.patch.object(
            menu,
            "check_global_toolchain",
            return_value={"important_dirs": [], "skills_count": 10, "untracked_skills": []},
        ),
    ):
        tc, elapsed = menu.execute_toolchain_only_run(
            {},
            check_updates=False,
            force_update_refresh=False,
            auto_update=False,
            auto_install_missing=False,
            dry_run=True,
        )

    assert isinstance(tc, dict)
    assert elapsed >= 0.0
    after = json.loads(fake_report.read_text(encoding="utf-8"))
    assert after["projects"][0]["ui_score"] == 88
    assert after["health_score"] == 92


def test_reconcile_updater_status_clears_resolved_security_hold() -> None:
    last_bg = {
        "outcomes": [
            {"tool": "uv", "status": "security_hold", "target_version": "0.9.0"},
            {"tool": "ruff", "status": "security_hold", "target_version": "0.15.0"},
        ]
    }
    local_versions = {"uv": "0.9.5", "ruff": "0.14.0"}

    updated, cleared = toolchain.reconcile_updater_status(last_bg, local_versions, dry_run=True)

    assert updated is not None
    assert len(cleared) == 1
    assert "uv" in cleared[0]
    remaining_tools = [o["tool"] for o in updated["outcomes"]]
    assert remaining_tools == ["ruff"]


def test_dot_agent_excluded_from_code_delta(tmp_path: Path) -> None:
    proj = tmp_path / "sample_proj"
    (proj / ".agent").mkdir(parents=True)
    (proj / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
    (proj / ".agent" / "helper.py").write_text("SECRET_TOOL = 1\n", encoding="utf-8")

    tree = scanner.scan_source_tree(proj, {}, {}, forensic=False, deep_hash=False)
    rel_paths = set(tree["files_meta"].keys())

    assert "app.py" in rel_paths
    assert not any(p.startswith(".agent/") or p == ".agent" for p in rel_paths)


def test_workspace_lock_contention(tmp_path: Path) -> None:
    with config.WorkspaceLock("pytest-lock", lock_dir=tmp_path) as lock1:
        assert lock1.acquired is True
        with config.WorkspaceLock("pytest-lock", lock_dir=tmp_path) as lock2:
            assert lock2.acquired is False

    with config.WorkspaceLock("pytest-lock", lock_dir=tmp_path) as lock3:
        assert lock3.acquired is True


def test_menu_T_and_0_alignment(capsys: pytest.CaptureFixture[str]) -> None:
    with (
        mock.patch.object(menu, "_clear_screen"),
        mock.patch.object(menu, "load_or_init_config", return_value={}),
        mock.patch.object(menu, "REPORT_JSON", Path("/nonexistent/last_report.json")),
        mock.patch.object(menu, "UPDATER_STATUS_PATH", Path("/nonexistent/last_bg.json")),
        mock.patch("builtins.input", return_value="0"),
    ):
        rc = menu.run_interactive_menu()

    assert rc == 0
    out = capsys.readouterr().out
    plain_lines = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in out.splitlines()]
    tagged = {
        tag: next(line for line in plain_lines if f"[{tag}]" in line)
        for tag in ("1", "9", "M", "0")
    }
    cols = {tag: line.index(f"[{tag}]") for tag, line in tagged.items()}
    assert cols["M"] == cols["1"] == cols["9"] == cols["0"], f"Misaligned menu columns: {cols}"


def test_symlinked_important_dir_size_resolution(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    (real_dir / "payload.bin").write_bytes(b"x" * (256 * 1024))
    link_dir = tmp_path / "sym_link"
    link_dir.symlink_to(real_dir)

    size_mb = toolchain._fast_dir_size_mb(link_dir)
    assert size_mb is not None
    assert size_mb > 0.0


# ---------------------------------------------------------------------------
# 3. Security tests
# ---------------------------------------------------------------------------

def _make_tarball(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


def test_anti_path_traversal_tarball_extraction(tmp_path: Path) -> None:
    tar_path = tmp_path / "pack.tar.gz"
    stage = tmp_path / "stage"
    stage.mkdir()
    _make_tarball(
        tar_path,
        {
            "owner-repo-sha/skills/good-skill/SKILL.md": b"---\nname: good-skill\ndescription: ok\n---\n",
            "owner-repo-sha/skills/good-skill/../../evil.txt": b"pwned",
            "owner-repo-sha/skills/../escape/SKILL.md": b"---\nname: escape\n---\n",
            "/etc/passwd": b"root:x:0:0",
        },
    )

    staged = updater._extract_skill_pack_from_tar_gz(tar_path, stage, subdir="skills")

    assert list(staged.keys()) == ["good-skill"]
    assert not (tmp_path / "evil.txt").exists()
    assert not (stage / "escape").exists()
    assert (stage / "good-skill" / "SKILL.md").is_file()


def test_symlink_preservation_on_skill_swap(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    gemini_root = fake_home / ".gemini"
    canonical = gemini_root / "external_skills" / "demo-skill"
    canonical.mkdir(parents=True)
    (canonical / "SKILL.md").write_text("old", encoding="utf-8")

    ag_skills = gemini_root / "antigravity" / "skills"
    ag_skills.mkdir(parents=True)
    ag_link = ag_skills / "demo-skill"
    ag_link.symlink_to(canonical)

    cfg_skills = gemini_root / "config" / "skills"
    cfg_skills.mkdir(parents=True)

    staged = tmp_path / "staged"
    staged.mkdir()
    (staged / "SKILL.md").write_text("new", encoding="utf-8")

    with mock.patch.object(updater, "HOME", fake_home):
        updated_path = updater._apply_skill_dir_atomic("demo-skill", staged, ag_skills, cfg_skills)

    assert Path(updated_path) == canonical.resolve()
    assert ag_link.is_symlink()
    assert ag_link.resolve() == canonical.resolve()
    assert (canonical / "SKILL.md").read_text(encoding="utf-8") == "new"


def test_dlp_redaction_never_leaks_secret() -> None:
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    fake_oai = "sk-" + "proj-" + "x9Y8z7W6v5U4t3S2r1Q0p9O8n7M6l5K4"
    sample = f"TOKEN={fake_gh}\nOPENAI_API_KEY={fake_oai}\n"

    redacted = security.redact_secrets(sample)

    assert fake_gh not in redacted
    assert fake_oai not in redacted
    assert security.REDACTED_MASK in redacted


def test_zero_byte_mcp_config_detection_and_dry_run_repair(tmp_path: Path) -> None:
    cfg_root = tmp_path / "cfg"
    cfg_root.mkdir()
    mcp_file = cfg_root / "mcp_config.json"
    mcp_file.write_bytes(b"")

    audit = security.audit_mcp_configs(config_roots=[cfg_root])
    assert str(mcp_file) in audit["empty_configs"]

    plan = security.build_repair_plan([], {"mcp_audit": audit, "important_dirs": []})
    mcp_actions = [a for a in plan if a["category"] == "mcp_config"]
    assert mcp_actions, "Expected repair plan action for 0-byte mcp_config.json"
    assert mcp_actions[0]["requires_sudo"] is False
    assert ".bak." in mcp_actions[0]["backup_path"]

    dry_bak = security.atomic_backup_file(mcp_file, dry_run=True)
    assert dry_bak is not None
    assert not dry_bak.exists(), "Dry-run backup must not write to disk"


# ---------------------------------------------------------------------------
# 4. HTML dashboard generation
# ---------------------------------------------------------------------------

def test_html_dashboard_valid_and_no_external_cdn(tmp_path: Path) -> None:
    out_html = tmp_path / "dashboard.html"
    results = [
        {
            "name": "DemoApp",
            "code_files": 42,
            "graph": {"nodes": 10, "edges": 20, "cycles": 0},
            "ui_score": 91,
            "doc_drift_count": 0,
            "warnings": [],
            "security": {"scanned": True, "findings_count": 0, "findings": []},
            "advisor": {"model_routing": "DIRECT HYDROGEN", "priority_actions": [{"tag": "OK"}]},
        }
    ]
    toolchain_data = {
        "skills_count": 12,
        "untracked_skills": [],
        "mcp_audit": {"status": "OK", "empty_configs": [], "invalid_configs": [], "missing_commands": []},
        "storage_breakdown": {},
        "security_summary": {"dlp_findings_total": 0},
    }

    written = reports.write_html_dashboard(results, toolchain_data, 95, out_path=out_html, dry_run=False)
    assert written == out_html
    content = out_html.read_text(encoding="utf-8")

    assert content.startswith("<!DOCTYPE html>")
    assert "</html>" in content
    sanitized = content.replace("https://github.com/Utaku08", "").replace("https://github.com/", "")
    assert not re.search(r"https?://", sanitized, re.I), "Dashboard must contain zero external http(s) URLs"

    checker = _HTMLValidityChecker()
    checker.feed(content)
    assert "html" in checker.tags
    assert "body" in checker.tags
    assert "table" in checker.tags
    assert [u for u in checker.external_urls if u != "https://github.com/Utaku08"] == []
