from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

import agy_workspace_sync as cli
from agy_sync import config, dashboard, menu, radar, radar_installer, reports

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
REPO_ROOT = Path(__file__).resolve().parent.parent


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def test_no_monoliths_in_reports_and_dashboard() -> None:
    reports_lines = (REPO_ROOT / "agy_sync" / "reports.py").read_text(encoding="utf-8").splitlines()
    dashboard_lines = (REPO_ROOT / "agy_sync" / "dashboard.py").read_text(encoding="utf-8").splitlines()
    assert len(reports_lines) < 2000, f"reports.py too large: {len(reports_lines)} lines"
    assert len(dashboard_lines) < 2000, f"dashboard.py too large: {len(dashboard_lines)} lines"


def test_radar_v52_schema_and_mini_desc_and_single_printout(tmp_path: Path) -> None:
    assert radar.RADAR_CACHE_SCHEMA == "9.0"
    cache_file = tmp_path / "github_radar_cache.json"
    # Simulate stale v5.0 cache
    cache_file.write_text(
        json.dumps(
            {
                "schema": "5.0",
                "profile_hash": "old",
                "items": [{"full_name": "stale/repo", "mini_desc": "old"}],
            }
        ),
        encoding="utf-8",
    )
    stale_payload = json.loads(cache_file.read_text(encoding="utf-8"))
    assert stale_payload["schema"] != radar.RADAR_CACHE_SCHEMA

    desc = radar._build_mini_desc(
        "Fast Python CLI toolkit for workspace analysis and deterministic dependency auditing.",
        category="Dev CLI",
        matched_stack=["python", "cli", "audit"],
        language="Python",
        topics={"python", "cli", "audit"},
    )
    assert isinstance(desc, str) and desc.strip()
    assert "…" not in desc[:40]

    strat_val = radar._classify_install_strategy(
        category="Antigravity Skill",
        topics={"antigravity", "skill"},
        lang_low="python",
        all_tokens={"antigravity", "skill", "python"},
    )
    assert strat_val in {
        "antigravity_skill",
        "agent_skill",
        "antigravity_plugin",
        "mcp_server",
        "cli_binary",
        "manual_only",
    }

    cli_src = (REPO_ROOT / "agy_workspace_sync.py").read_text(encoding="utf-8")
    assert cli_src.count('print("[RADAR]') <= 1


def test_radar_installer_plan_classification() -> None:
    def _mock_fetch_for(contents: list[dict[str, str]], releases: list[dict] | None = None):
        def _fake(url: str, headers: dict[str, str]):
            if url.endswith("/contents"):
                return contents, None
            if url.endswith("/releases/latest") or "/releases" in url:
                return releases or {}, None
            if url.endswith("/pyproject.toml") or url.endswith("/package.json"):
                return {}, "404"
            return {}, "404"

        return _fake

    # 1. antigravity_skill
    with mock.patch.object(
        radar_installer,
        "_fetch_github_json",
        side_effect=_mock_fetch_for([{"name": "SKILL.md", "type": "file"}]),
    ):
        plan = radar_installer.inspect_radar_install_plan({"full_name": "acme/cool-skill"})
    assert plan["strategy"] == "antigravity_skill"
    assert plan["supports_auto"] is True

    # 2. cli_binary (.tar.gz release)
    with mock.patch.object(
        radar_installer,
        "_fetch_github_json",
        side_effect=_mock_fetch_for(
            [{"name": "README.md", "type": "file"}],
            releases={"assets": [{"name": "tool-linux-x86_64.tar.gz", "browser_download_url": "https://github.com/acme/tool/releases/download/v1/tool-linux-x86_64.tar.gz"}]},
        ),
    ):
        plan = radar_installer.inspect_radar_install_plan({"full_name": "acme/tool"})
    assert plan["strategy"] in {"cli_binary", "manual_only"}

    # 3. manual_only on API error
    with mock.patch.object(
        radar_installer,
        "_fetch_github_json",
        return_value=(None, "offline"),
    ):
        plan = radar_installer.inspect_radar_install_plan({"full_name": "acme/offline-repo"})
    assert plan["strategy"] == "manual_only"
    assert plan["supports_auto"] is False

    # 4. Static safety: no sudo or shell=True in radar_installer.py
    src = (REPO_ROOT / "agy_sync" / "radar_installer.py").read_text(encoding="utf-8")
    assert "shell=True" not in src
    assert "sudo " not in src


def test_radar_installer_dry_run_and_manual() -> None:
    plan = {
        "repo": "acme/demo",
        "html_url": "https://github.com/acme/demo",
        "strategy": "manual_only",
        "command_preview": "",
        "target_path": "",
        "supports_auto": False,
        "notes": "manual",
    }
    res = radar_installer.install_radar_tool(plan, dry_run=True)
    assert res["status"] == "manual_only"


def test_responsive_tui_banner_and_widths(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report_file = tmp_path / "last_report.json"
    report_data = {
        "summary": {"projects": 3, "files": 100, "issues": 0},
        "toolchain": {
            "important_dirs": [
                {"label": f"dir{i}", "exists": True, "ok": True, "status": "OK"}
                for i in range(10)
            ]
        },
        "important_dirs": [
            {"label": f"dir{i}", "exists": True, "ok": True, "status": "OK"}
            for i in range(10)
        ],
    }
    report_file.write_text(json.dumps(report_data), encoding="utf-8")
    for width in (68, 95, 130):
        with (
            mock.patch.object(menu, "_clear_screen"),
            mock.patch.object(menu, "_term_width", return_value=width),
            mock.patch.object(menu, "load_or_init_config", return_value={}),
            mock.patch.object(menu, "REPORT_JSON", report_file),
            mock.patch.object(menu, "UPDATER_STATUS_PATH", Path("/nonexistent/last_bg.json")),
            mock.patch("builtins.input", return_value="0"),
        ):
            rc = menu.run_interactive_menu()
        assert rc == 0
        out = capsys.readouterr().out
        plain_lines = [_strip_ansi(line) for line in out.splitlines() if line.strip()]
        assert any("10/10 OK" in line for line in plain_lines), f"Missing 10/10 OK at width {width}"
        assert not any(" 0 OK" in line for line in plain_lines if "Dossiers" in line)
        assert not any(" 0/10 OK" in line for line in plain_lines if "Dossiers" in line)
        for line in plain_lines:
            assert len(line) <= width, f"Line overflow at width {width} (len={len(line)}): {line!r}"


def test_non_tty_menu_piped_exit() -> None:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "agy_workspace_sync.py"), "--menu"],
        input="0\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0


def test_responsive_dashboard_html_contract(tmp_path: Path) -> None:
    out_file = tmp_path / "dashboard.html"
    results = [
        {
            "name": "Demo<script>alert(1)</script>",
            "path": "/tmp/demo",
            "code_files": 12,
            "graph": {"nodes": 4, "edges": 3, "cycles": 0},
            "todos": 1,
            "ponytail_debt": 0,
            "ui_score": 85,
            "health_score": 92,
        }
    ]
    radar_items = [
        {
            "full_name": "acme/awesome-tool",
            "name": "awesome-tool",
            "html_url": "https://github.com/acme/awesome-tool",
            "stars": 123,
            "mini_desc": "Fast deterministic workspace auditing CLI tool.",
            "install_strategy": "cli_binary",
            "topics": ["python", "cli"],
        }
    ]
    toolchain_data = {
        "github_radar": {
            "status": "ok",
            "recommendations": radar_items,
            "count": len(radar_items),
        }
    }
    dashboard.write_html_dashboard(
        results,
        toolchain_data,
        health_score=92,
        out_path=out_file,
    )
    html_text = out_file.read_text(encoding="utf-8")
    assert "@media (max-width: 760px)" in html_text
    assert "data-label" in html_text
    assert "Copy Install Command" in html_text
    assert "--radar-install" in html_text
    assert 'style="' not in html_text.lower()
    assert 'onclick="' not in html_text.lower()
    assert "https://cdn." not in html_text.lower()
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_zero_circular_imports_in_agy_sync_package() -> None:
    import ast

    pkg_dir = REPO_ROOT / "agy_sync"
    mod_names = {p.stem for p in pkg_dir.glob("*.py")}
    graph: dict[str, set[str]] = {m: set() for m in mod_names}
    for py_file in pkg_dir.glob("*.py"):
        src_mod = py_file.stem
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level >= 1:
                if node.module:
                    target = node.module.split(".")[0]
                    if target in mod_names and target != src_mod:
                        graph[src_mod].add(target)
                else:
                    for alias in node.names:
                        if alias.name in mod_names and alias.name != src_mod:
                            graph[src_mod].add(alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("agy_sync."):
                        target = alias.name.split(".", 2)[1]
                        if target in mod_names and target != src_mod:
                            graph[src_mod].add(target)

    visiting: set[str] = set()
    visited: set[str] = set()
    cycles: list[list[str]] = []

    def dfs(u: str, path: list[str]) -> None:
        visiting.add(u)
        for v in sorted(graph[u]):
            if v in visiting:
                idx = path.index(v)
                cycles.append(path[idx:] + [v])
            elif v not in visited:
                dfs(v, path + [v])
        visiting.remove(u)
        visited.add(u)

    for m in sorted(mod_names):
        if m not in visited:
            dfs(m, [m])

    assert cycles == [], f"Circular imports detected: {cycles}"


def test_radar_v521_query_os_penalty_and_cjk_desc() -> None:
    from datetime import datetime, timezone

    now_dt = datetime(2026, 12, 29, tzinfo=timezone.utc)
    queries = dict(radar._build_radar_queries({"mcp_focus_keywords": ["sqlite"], "top_languages": ["python"]}, now_dt))
    ag_q = queries["antigravity_eco"]
    assert "antigravity" in ag_q

    base_item = {
        "stargazers_count": 120,
        "language": "Python",
        "license": {"spdx_id": "MIT"},
        "pushed_at": "2026-12-20T00:00:00Z",
        "topics": ["antigravity-plugin", "python", "cli"],
    }
    linux_item = {**base_item, "full_name": "acme/linux-cli", "name": "linux-cli", "description": "Python CLI workflow tool for Linux developers."}
    win_item = {**base_item, "full_name": "acme/win-studio", "name": "win-studio", "description": "Windows studio desktop app for workflow automation."}
    r_linux = radar._score_and_normalize_item(linux_item, {"antigravity_topics"}, {"python", "linux", "antigravity"}, now_dt)
    r_win = radar._score_and_normalize_item(win_item, {"antigravity_topics"}, {"python", "linux", "antigravity"}, now_dt)
    assert r_linux is not None and r_win is not None
    if sys.platform.startswith("linux"):
        assert r_win["relevance_score"] < r_linux["relevance_score"]

    cjk_desc = "这是一个中文工具 — Fast Python CLI for deterministic workspace audits."
    mini = radar._build_mini_desc(cjk_desc, "Dev CLI", ["python", "cli"], "Python", {"python", "cli"})
    assert "Fast Python CLI" in mini
    assert "这是一个" not in mini


def test_menu_wide_mode_no_ellipsis_and_non_tty_no_alt_screen(capsys: pytest.CaptureFixture[str]) -> None:
    with (
        mock.patch.object(menu, "_clear_screen"),
        mock.patch.object(menu, "_term_width", return_value=120),
        mock.patch.object(menu, "_is_interactive_tty", return_value=False),
        mock.patch.object(menu, "load_or_init_config", return_value={}),
        mock.patch.object(menu, "REPORT_JSON", Path("/nonexistent/last_report.json")),
        mock.patch.object(menu, "UPDATER_STATUS_PATH", Path("/nonexistent/last_bg.json")),
        mock.patch("builtins.input", return_value="0"),
    ):
        rc = menu.run_interactive_menu()
    assert rc == 0
    raw_out = capsys.readouterr().out
    assert "\033[?1049h" not in raw_out
    assert "\033[?1049l" not in raw_out
    action_lines = [_strip_ansi(line) for line in raw_out.splitlines() if "│" in line]
    assert action_lines, "Expected wide-mode 2-column action lines"
    for line in action_lines:
        assert "…" not in line, f"Unexpected ellipsis in wide mode cell: {line!r}"
