"""Cycle 3 verification tests for agy-workspace-sync v5.0.0."""

from __future__ import annotations

import argparse
import io
import json
import os
import sqlite3
import tarfile
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

import agy_workspace_sync as cli
from agy_sync import cleaner, config, menu, radar, reports, security, toolchain, updater


# ---------------------------------------------------------------------------
# Cycle 1 P0 regressions
# ---------------------------------------------------------------------------


def test_version_and_schema_single_source_of_truth() -> None:
    assert config.VERSION == "9.3.0"
    assert config.SCHEMA_VERSION == "9.3"
    assert cli.VERSION == config.VERSION
    assert cli.SCHEMA_VERSION == config.SCHEMA_VERSION


def test_no_legacy_render_html_report() -> None:
    assert hasattr(reports, "write_html_dashboard")
    assert not hasattr(reports, "_render_html_report")


def test_write_global_report_rotates_prev_and_last(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    base_r = {
        "name": "alpha",
        "project": "alpha",
        "path": str(tmp_path / "alpha"),
        "code_files": 2,
        "todos": 1,
        "issues": [],
        "graphify_ok": True,
        "graphify_status": "OK",
        "ponytail_debt": 0,
        "doc_drift_count": 0,
        "monoliths": 0,
        "monoliths_split": 0,
        "dbs_count": 0,
        "ui_files": 0,
        "ui_score": None,
        "home_links": "N/A",
        "linked_dirs_count": 0,
        "desktop_count": 0,
        "warnings": [],
        "graph": {"nodes": 1, "edges": 0, "cycles": [], "action": "skip", "reason": "ok"},
    }
    results_1 = [dict(base_r)]
    results_2 = [dict(base_r, code_files=5, todos=0, graph={"nodes": 3, "edges": 2, "cycles": [], "action": "skip", "reason": "ok"})]
    tc = {
        "summary": {"health_score": 90},
        "tools": {},
        "graphify_ok": True,
        "agy_fast_ok": True,
        "agy_fast_version": "1.0.0",
        "skills_count": 0,
    }

    with (
        mock.patch.object(reports, "REPORT_JSON", cache_dir / "last_report.json"),
        mock.patch.object(reports, "PREV_REPORT_JSON", cache_dir / "prev_report.json"),
        mock.patch.object(reports, "REPORT_MD", cache_dir / "last_report.md"),
    ):
        reports.write_global_report(results_1, tc, 90, dry_run=False)
        last_path = cache_dir / "last_report.json"
        prev_path = cache_dir / "prev_report.json"
        assert last_path.is_file()

        reports.write_global_report(results_2, tc, 92, dry_run=False)
        assert prev_path.is_file()
        assert json.loads(prev_path.read_text(encoding="utf-8")) != json.loads(
            last_path.read_text(encoding="utf-8")
        )


def test_cleaner_hard_sanctuary_blocks_context_mode(tmp_path: Path) -> None:
    home_ctx = config.HOME / ".context-mode"
    data_ctx = Path("/data/antigravity-data/app/.context-mode")
    assert cleaner.is_sanctuary_path(home_ctx) is True
    assert cleaner.is_sanctuary_path(data_ctx) is True


def test_cleaner_offload_cache_symlink_blocked(tmp_path: Path) -> None:
    offload_root = tmp_path / "offload_cache"
    offload_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    for name in ("mesa_shader_cache_test", "rclone_test"):
        link = offload_root / name
        link.symlink_to(outside)
        assert cleaner.is_sanctuary_path(link, extra_excludes=[offload_root]) is True or cleaner._symlink_escapes(
            link, offload_root
        )


def test_cleaner_safe_rmtree_checked_does_not_unlink_escaping_dir_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "keep.txt"
    sentinel.write_text("safe", encoding="utf-8")
    link = root / "escape_dir"
    link.symlink_to(outside)

    if hasattr(cleaner, "_safe_rmtree_checked"):
        try:
            cleaner._safe_rmtree_checked(link, allowed_root=root)
        except Exception:
            pass
    assert sentinel.is_file()
    assert link.is_symlink()


def test_cleaner_command_action_checks_sanctuary(tmp_path: Path) -> None:
    ctx_dir = config.HOME / ".context-mode"
    item = cleaner.CleanupItem(
        id="cmd-sanctuary",
        tier="T2",
        category="test",
        label="test cmd",
        action="command",
        paths=[ctx_dir],
        command=["echo", "should_not_run"],
    )
    res = cleaner.execute_cleanup([item], dry_run=False)
    assert isinstance(res, dict) and res.get("results")
    first = res["results"][0]
    status = first["status"] if isinstance(first, dict) else first.status
    assert status in ("skipped_sanctuary", "blocked", "skipped", "error")


def test_updater_no_auth_cross_host_redirect_strips_authorization() -> None:
    handler = updater._NoAuthCrossHostRedirectHandler()
    req = urllib.request.Request(
        "https://api.github.com/repos/foo/bar/releases/latest",
        headers={"Authorization": "Bearer secret-token", "Accept": "application/json"},
    )
    new_req = handler.redirect_request(
        req,
        None,
        302,
        "Found",
        {},
        "https://codeload.github.com/foo/bar/tar.gz/main",
    )
    assert new_req is not None
    assert not new_req.has_header("Authorization")
    assert "Authorization" not in new_req.unredirected_hdrs


def test_updater_apply_skill_dir_atomic_rejects_outside_gemini(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".gemini" / "antigravity" / "skills").mkdir(parents=True)
    (fake_home / ".gemini" / "config" / "skills").mkdir(parents=True)
    outside = tmp_path / "outside_skill"
    outside.mkdir()
    (outside / "SKILL.md").write_text("old", encoding="utf-8")

    ag_skills = fake_home / ".gemini" / "antigravity" / "skills"
    cfg_skills = fake_home / ".gemini" / "config" / "skills"
    (ag_skills / "bad-skill").symlink_to(outside)

    staged = tmp_path / "staged"
    staged.mkdir()
    (staged / "SKILL.md").write_text("new", encoding="utf-8")

    with mock.patch.object(updater, "HOME", fake_home):
        with pytest.raises(ValueError):
            updater._apply_skill_dir_atomic("bad-skill", staged, ag_skills, cfg_skills)


def test_updater_tar_bomb_member_cap_rejected(tmp_path: Path) -> None:
    tar_path = tmp_path / "bomb.tar.gz"
    stage = tmp_path / "stage"
    stage.mkdir()
    with tarfile.open(tar_path, "w:gz") as tf:
        for i in range(6000):
            data = b"x"
            info = tarfile.TarInfo(name=f"repo-1/skills/s/f_{i}.txt")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError):
        updater._extract_skill_pack_from_tar_gz(tar_path, stage, subdir="skills")


def test_config_wrappli_local_mode_persists(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    with mock.patch.object(config, "CONFIG_PATH", cfg_path):
        cfg = config.load_or_init_config([tmp_path])
        cfg.setdefault("skill_packs", {})["wrappli"] = {
            "repo": "arikw/wrappli",
            "mode": "local",
            "subdir": "",
        }
        config.atomic_write(cfg_path, json.dumps(cfg), dry_run=False)
        reloaded = config.load_or_init_config([tmp_path])
        assert reloaded["skill_packs"]["wrappli"]["mode"] == "local"


def test_reconcile_updater_status_preserves_target_latest() -> None:
    tc = {
        "updater_status": {
            "demo_tool": {"status": "hold", "target_ver": "latest"},
        },
        "tools": {},
        "github_updates": {},
    }
    toolchain.reconcile_updater_status(tc, {})
    assert "demo_tool" in tc.get("updater_status", {})


def test_security_redact_secrets_and_urls() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----"
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    uri = "https://user:supersecret@example.com/api?token=abcd1234"
    redacted_pem = security.redact_secrets(pem)
    redacted_jwt = security.redact_secrets(jwt)
    redacted_uri = security._redact_url(uri)
    assert "MIIEvQIBADAN" not in redacted_pem
    assert "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U" not in redacted_jwt
    assert "supersecret" not in redacted_uri


def test_security_collect_mcp_candidates_supports_dot_mcp_json(tmp_path: Path) -> None:
    mcp_file = tmp_path / ".mcp.json"
    mcp_file.write_text('// comment\n{"mcpServers": {}}\n', encoding="utf-8")
    found = security._collect_mcp_candidates(config_roots=[tmp_path])
    assert any(p.name == ".mcp.json" for p in found)


# ---------------------------------------------------------------------------
# Cycle 2 v5.0 features
# ---------------------------------------------------------------------------


def test_radar_extract_workspace_profile_anonymized() -> None:
    results = [
        {
            "project": "secret_proj_name",
            "path": "/home/testuser/Documents/Projet/secret_proj_name",
            "lang_counts": {"python": 10, "typescript": 5},
            "top_deps": ["pytest", "fastapi", "ghp_1234567890abcdefghijklmnop"],
        }
    ]
    tc = {"tools": {}, "skills": [], "plugins": []}
    profile = radar.extract_workspace_profile(results, tc, {})
    dumped = json.dumps(profile)
    assert "/home/testuser" not in dumped
    assert "secret_proj_name" not in dumped
    assert "ghp_1234567890" not in dumped


def test_radar_discover_parsing_dedup_cache_and_403_fallback(tmp_path: Path) -> None:
    cache_path = tmp_path / "github_radar_cache.json"
    profile = {
        "profile_hash": "abc123",
        "languages": ["python"],
        "mcp_keywords": ["sqlite"],
        "installed_repos": ["owner/already-installed"],
        "installed_tokens": ["already-installed"],
    }
    cfg = {
        "radar_enabled": True,
        "radar_cache_ttl_seconds": 86400,
        "radar_max_results": 10,
        "radar_ignored_repos": ["owner/ignored-repo"],
    }
    payload = {
        "items": [
            {
                "full_name": "owner/already-installed",
                "html_url": "https://github.com/owner/already-installed",
                "description": "dup",
                "stargazers_count": 500,
                "topics": ["antigravity-skill"],
                "pushed_at": "2026-12-01T00:00:00Z",
                "license": {"spdx_id": "MIT"},
                "archived": False,
                "fork": False,
                "disabled": False,
            },
            {
                "full_name": "owner/ignored-repo",
                "html_url": "https://github.com/owner/ignored-repo",
                "description": "ignored",
                "stargazers_count": 500,
                "topics": ["mcp-server"],
                "pushed_at": "2026-12-01T00:00:00Z",
                "license": {"spdx_id": "MIT"},
                "archived": False,
                "fork": False,
                "disabled": False,
            },
            {
                "full_name": "owner/cool-mcp",
                "html_url": "https://github.com/owner/cool-mcp",
                "description": "Great SQLite MCP server",
                "stargazers_count": 320,
                "topics": ["mcp-server", "sqlite"],
                "pushed_at": "2026-12-20T00:00:00Z",
                "license": {"spdx_id": "MIT"},
                "archived": False,
                "fork": False,
                "disabled": False,
            },
        ]
    }

    class _FakeResp:
        status = 200
        headers = {"X-RateLimit-Remaining": "50"}

        def __init__(self, body: bytes) -> None:
            self._buf = io.BytesIO(body)

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *args) -> bool:
            return False

    class _FakeOpener:
        def open(self, req, data=None, timeout=10):
            return _FakeResp(json.dumps(payload).encode("utf-8"))

    with (
        mock.patch.object(radar, "RADAR_CACHE_PATH", cache_path),
        mock.patch("urllib.request.build_opener", return_value=_FakeOpener()),
    ):
        res1 = radar.discover_github_recommendations(profile, cfg, force_refresh=True, dry_run=False)
        assert isinstance(res1, dict) and res1.get("recommendations")
        recs = res1.get("recommendations", [])
        slugs = [r.get("full_name") or r.get("repo") for r in recs]
        assert "owner/cool-mcp" in slugs
        assert "owner/already-installed" not in slugs
        assert "owner/ignored-repo" not in slugs
        score_1 = recs[0]["relevance_score"]

        # Cache hit within 24h TTL
        res2 = radar.discover_github_recommendations(profile, cfg, force_refresh=False, dry_run=False)
        assert res2.get("cached") is True or res2.get("status") == "cached"
        assert res2["recommendations"][0]["relevance_score"] == score_1

    # HTTP 403 rate-limit graceful fallback to stale cache
    class _RateLimitOpener:
        def open(self, req, timeout=10):
            raise urllib.error.HTTPError(
                req.full_url, 403, "rate limit exceeded", hdrs={"X-RateLimit-Remaining": "0"}, fp=io.BytesIO(b"")
            )

    with (
        mock.patch.object(radar, "RADAR_CACHE_PATH", cache_path),
        mock.patch("urllib.request.build_opener", return_value=_RateLimitOpener()),
    ):
        res3 = radar.discover_github_recommendations(profile, cfg, force_refresh=True, dry_run=False)
        assert res3.get("notice") or res3.get("stale_fallback") is True


def test_html_dashboard_v5_escapes_and_offline(tmp_path: Path) -> None:
    out_path = tmp_path / "dashboard.html"
    results = []
    tc = {
        "summary": {"health_score": 95},
        "tools": {
            "context-mode": {"version": "1.2.3", "db_size_mb": 4.2},
            "adb": {"version": "35.0.0"},
        },
        "github_radar": {
            "recommendations": [
                {
                    "repo": "evil/<script>alert(1)</script>",
                    "url": "https://github.com/evil/repo",
                    "description": '<img src=x onerror="alert(1)">',
                    "category": "MCP Server",
                    "stars": 100,
                    "relevance_score": 88,
                }
            ]
        },
    }
    reports.write_html_dashboard(results, tc, 95, out_path=out_path, dry_run=False)
    html_text = out_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "Context Mode" in html_text
    assert "ADB" in html_text
    assert "https://cdn." not in html_text


def test_argparse_percent_escaping() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0


def test_conftest_isolation_leaves_real_home_report_untouched() -> None:
    real_report = Path.home() / ".cache" / "agy-workspace-sync" / "last_report.json"
    assert config.REPORT_JSON != real_report
    assert reports.REPORT_JSON != real_report
    assert menu.REPORT_JSON != real_report


def test_write_global_report_rejects_non_int_health_score() -> None:
    for bad_score in ("90", 90.5, True, None):
        with pytest.raises(TypeError):
            reports.write_global_report([], {}, bad_score, dry_run=True)  # type: ignore[arg-type]


def test_menu_handles_malformed_report_json_health_score(capsys: pytest.CaptureFixture[str]) -> None:
    bad_json = '{"generated_at":"2026-12-29T10:00:00","health_score":"oops","projects":[],"toolchain":{}}'
    reports.REPORT_JSON.write_text(bad_json, encoding="utf-8")
    with (
        mock.patch.object(menu, "_clear_screen"),
        mock.patch.object(menu, "load_or_init_config", return_value={}),
        mock.patch.object(menu, "UPDATER_STATUS_PATH", Path("/nonexistent/last_bg.json")),
        mock.patch("builtins.input", return_value="0"),
    ):
        rc = menu.run_interactive_menu()
    assert rc == 0
    out = capsys.readouterr().out
    assert "N/A" in out


def test_single_pass_dlp_fixture_vs_real_secret(tmp_path: Path) -> None:
    proj = tmp_path / "dlp_proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "src").mkdir(parents=True)
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (proj / "tests" / "test_foo.py").write_text(f"TOKEN = '{fake_gh}'\n", encoding="utf-8")
    (proj / "src" / "app.py").write_text(f"TOKEN = '{fake_gh}'\n", encoding="utf-8")

    sec_res = security.scan_project_dlp(proj)
    assert sec_res["findings_count"] >= 1
    assert sec_res["test_fixture_count"] >= 1
    real_hits = [f for f in sec_res["findings"] if f.get("severity") != "test_fixture"]
    fix_hits = [f for f in sec_res["findings"] if f.get("severity") == "test_fixture"]
    assert any("src/app.py" in str(f.get("location", "")) for f in real_hits)
    assert any("tests/test_foo.py" in str(f.get("location", "")) for f in fix_hits)
    assert fake_gh not in json.dumps(sec_res)


def test_radar_queries_valid_and_filters_noise_repos() -> None:
    from datetime import datetime, timezone
    profile = {"languages": ["python", "rust", "typescript"], "topics": ["mcp"], "frameworks": ["fastapi"]}
    queries = radar._build_radar_queries(profile, datetime.now(timezone.utc))
    assert len(queries) == 4
    for q_item in queries:
        q = q_item[1] if isinstance(q_item, tuple) else q_item
        assert isinstance(q, str) and q.strip()
        assert "(" not in q or ")" in q

    noise_items = [
        {"full_name": "someone/viajante", "description": "Travel app", "stargazers_count": 500, "topics": ["travel"]},
        {"full_name": "org/texei-sfdx-plugin", "description": "Salesforce CLI plugin", "stargazers_count": 300, "topics": ["salesforce"]},
        {"full_name": "org/free-proxy-list", "description": "Free proxy list", "stargazers_count": 900, "topics": ["proxy"]},
        {"full_name": "org/cad-cae-copilot", "description": "CAD CAE copilot", "stargazers_count": 200, "topics": ["cad"]},
    ]
    now_dt = datetime.now(timezone.utc)
    stack_set = {"python", "rust", "typescript", "mcp", "fastapi"}
    for item in noise_items:
        assert radar._score_and_normalize_item(item, set(), stack_set, now_dt) is None


def test_canonical_dashboard_html_no_inline_slop_and_escaped(tmp_path: Path) -> None:
    out_path = config.DASHBOARD_HTML
    assert out_path.name == "dashboard.html"
    results = [
        {
            "name": "Proj<script>alert(1)</script>",
            "path": "/tmp/p",
            "code_files": 5,
            "graph": {"nodes": 3, "edges": 2, "cycles": 0},
            "ui_score": 90,
            "doc_drift_count": 0,
            "warnings": [],
            "security": {"scanned": True, "findings_count": 0, "test_fixture_count": 0, "findings": []},
            "advisor": {"model_routing": "DIRECT HYDROGEN", "priority_actions": [{"tag": "OK"}]},
        }
    ]
    reports.write_html_dashboard(results, {"mcp_audit": {"status": "OK"}, "storage_breakdown": {}}, 95, out_path=out_path, dry_run=False)
    html_text = out_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "onclick=" not in html_text.lower()
    assert "style=" not in html_text.lower()
    import re
    sanitized_html = html_text.replace("https://github.com/Utaku08", "").replace("https://github.com/", "")
    assert not re.search(r'https?://', sanitized_html, re.I)
