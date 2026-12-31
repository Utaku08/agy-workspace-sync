"""Tests for agy-workspace-sync v9.0.0: agent_discovery, Radar quick-install, Synthesis & .deb builder."""
from __future__ import annotations

import ast
import http.client
import json
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agy_sync import agent_discovery, config, dashboard, menu, radar, web_app  # noqa: E402


def _http_req(host: str, port: int, method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def _start_web_server():
    srv = web_app.create_web_server(host="127.0.0.1", port=0, auto_shutdown=False)
    host, port = srv.server_address[0], srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t, host, port, srv.api_token


def _stop_web_server(srv, t: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    t.join(timeout=3)


def test_agent_discovery_mocked_home_and_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".gemini" / "antigravity" / "skills" / "alpha-skill").mkdir(parents=True)
    (fake_home / ".gemini" / "antigravity" / "skills" / "alpha-skill" / "SKILL.md").write_text(
        "---\nname: alpha-skill\ndescription: Alpha test skill\n---\n# Alpha\n", encoding="utf-8"
    )
    (fake_home / ".gemini" / "antigravity" / "plugins" / "beta-plugin").mkdir(parents=True)
    (fake_home / ".gemini" / "antigravity" / "plugins" / "beta-plugin" / "package.json").write_text(
        json.dumps({"name": "beta-plugin", "version": "1.2.3"}), encoding="utf-8"
    )
    (fake_home / ".claude" / "skills" / "alpha-skill").mkdir(parents=True)
    (fake_home / ".claude" / "skills" / "alpha-skill" / "SKILL.md").write_text(
        "---\nname: alpha-skill\ndescription: Mirrored skill\n---\n", encoding="utf-8"
    )
    (fake_home / ".codex" / "skills" / "codex-helper").mkdir(parents=True)
    (fake_home / ".codex" / "skills" / "codex-helper" / "SKILL.md").write_text(
        "---\nname: codex-helper\ndescription: Codex helper\n---\n", encoding="utf-8"
    )
    (fake_home / ".cursor").mkdir(parents=True)
    (fake_home / ".cursor" / "mcp.json").write_text('{"mcpServers":{}}', encoding="utf-8")

    # Project root with agent marker files
    proj_root = fake_home / "Projects"
    proj_a = proj_root / "repo-a"
    proj_a.mkdir(parents=True)
    (proj_a / "CLAUDE.md").write_text("# Claude instructions\n", encoding="utf-8")
    proj_b = proj_root / "repo-b"
    proj_b.mkdir(parents=True)
    (proj_b / "AGENTS.md").write_text("# Agents instructions\n", encoding="utf-8")

    monkeypatch.setattr(config, "HOME", fake_home)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_home / ".local" / "share"))

    agents_info = agent_discovery.discover_coding_agents()
    detected = set(agents_info["detected_agents"])
    assert {"antigravity", "claude-code", "codex", "cursor"}.issubset(detected)

    inv = agent_discovery.discover_installed_plugins_and_skills(agents_info)
    assert inv["plugins_count"] >= 1
    assert inv["skills_count"] >= 3
    skill_names = {s["name"] for s in inv["skills"]}
    assert {"alpha-skill", "codex-helper"}.issubset(skill_names)
    assert any(p["name"] == "beta-plugin" and p["version"] == "1.2.3" for p in inv["plugins"])

    roots = agent_discovery.discover_dynamic_project_roots({"project_roots": [str(proj_root)]})
    assert any(Path(r) == proj_root for r in roots)
    marked = agent_discovery.discover_agent_marked_repos([proj_root])
    marked_names = {Path(m["path"]).name for m in marked}
    assert {"repo-a", "repo-b"}.issubset(marked_names)

    parity = agent_discovery.audit_install_parity(REPO_ROOT)
    assert parity["source_version"] == config.VERSION
    assert set(parity["targets"].keys()) >= {"source", "user_cli", "portable_pyz", "desktop_shortcut", "system_deb"}


def test_radar_v9_noise_filtering_and_quick_install_api() -> None:
    assert radar.RADAR_CACHE_SCHEMA == "9.0"
    assert radar._is_noise_or_curated_repo("awesome-mcp-list", "curated awesome list", {"awesome"})
    assert radar._is_noise_or_curated_repo("tiny-demo", "demo repo", {"demo"})

    srv, thread, host, port, token = _start_web_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        body = json.dumps({"repo": "owner/sample-skill", "dry_run": True}).encode("utf-8")

        # Missing token -> 401/403
        st_no_tok, _, _ = _http_req(host, port, "POST", "/api/radar/quick-install", headers={"Origin": origin, "Content-Type": "application/json"}, body=body)
        assert st_no_tok in {401, 403}

        # Bad Origin -> 403
        st_bad_orig, _, _ = _http_req(host, port, "POST", "/api/radar/quick-install", headers={"Origin": "https://evil.example", "X-Agy-Token": token, "Content-Type": "application/json"}, body=body)
        assert st_bad_orig == 403

        # manual_only -> 400
        manual_plan = {"repo": "owner/manual-tool", "strategy": "manual_only", "supports_auto": False, "notes": "Manual only"}
        with mock.patch.object(web_app, "inspect_radar_install_plan", return_value=manual_plan):
            st_man, _, raw_man = _http_req(
                host, port, "POST", "/api/radar/quick-install",
                headers={"Origin": origin, "X-Agy-Token": token, "Content-Type": "application/json"},
                body=json.dumps({"repo": "owner/manual-tool", "dry_run": True}).encode("utf-8"),
            )
        assert st_man == 400
        assert json.loads(raw_man.decode("utf-8"))["status"] == "manual_only"

        # Auto-installable skill dry_run=True -> 200
        auto_plan = {"repo": "owner/sample-skill", "strategy": "antigravity_skill", "supports_auto": True, "target_path": "/tmp/x", "commands": []}
        auto_res = {"status": "dry_run", "message": "Dry-run OK", "detail": "Dry-run OK", "installed_agents": ["antigravity"]}
        with (
            mock.patch.object(web_app, "inspect_radar_install_plan", return_value=auto_plan),
            mock.patch.object(web_app, "install_radar_tool", return_value=auto_res),
        ):
            st_ok, _, raw_ok = _http_req(
                host, port, "POST", "/api/radar/quick-install",
                headers={"Origin": origin, "X-Agy-Token": token, "Content-Type": "application/json"},
                body=body,
            )
        assert st_ok == 200
        data_ok = json.loads(raw_ok.decode("utf-8"))
        assert data_ok["ok"] is True and data_ok["dry_run"] is True
    finally:
        _stop_web_server(srv, thread)


def test_synthesis_and_dashboard_v9_html(tmp_path: Path) -> None:
    ns = menu._make_base_ns(root=[tmp_path], no_updates=True, sqlite_maintain=False)
    synth = menu._build_last_run_synthesis(
        ns,
        results=[{"name": "demo", "code_files": 4, "cache_hits": 2, "graph": {"action": "update", "cycles": 0}, "doc_drift_count": 1, "warnings": []}],
        toolchain={
            "agents_discovery": {"detected_count": 2, "plugins_count": 1, "skills_count": 3},
            "install_parity": {"outdated_targets": ["portable_pyz"]},
            "security_summary": {"dlp_findings_total": 0, "dlp_critical_total": 0, "cleanable_cache_mb": 120.0},
        },
        prev_report={"health_score": 82, "projects": [], "toolchain": {}},
        health_score=90,
        started_at="2026-12-30T10:00:00+00:00",
        finished_at="2026-12-30T10:00:02+00:00",
        elapsed_s=2.15,
    )
    assert synth["health_delta"] == 8
    assert synth["projects_total"] == 1
    assert synth["elapsed_s"] == 2.15

    out_html = tmp_path / "dashboard_v9.html"
    tc = {
        "last_run_synthesis": synth,
        "agents_discovery": {
            "agents": {"antigravity": {"name": "Google Antigravity", "installed": True, "config_paths": ["~/.gemini"]}},
            "by_agent": {"antigravity": {"plugins": 1, "skills": 1}},
            "plugins": [{"name": "demo-plugin", "version": "1.0.0", "agent": "antigravity", "path": "/x", "source": "local"}],
            "skills": [{"name": "demo-skill", "agent": "antigravity", "path": "/y"}],
        },
        "install_parity": {
            "in_sync": False,
            "outdated_targets": ["portable_pyz"],
            "targets": {
                "source": {"status": "synced", "version": "9.3.0", "path": str(REPO_ROOT)},
                "portable_pyz": {"status": "outdated", "version": "8.2.2", "path": "/tmp/app.pyz"},
            },
        },
        "github_radar": {
            "status": "ok",
            "recommendations": [
                {
                    "full_name": "acme/cool-skill",
                    "category": "Antigravity Skill",
                    "install_strategy": "antigravity_skill",
                    "relevance_score": 90,
                    "stars": 120,
                    "description": "Cool skill for testing",
                }
            ],
        },
    }
    dashboard.write_html_dashboard([], tc, 90, out_path=out_html, live_mode=True)
    html_text = out_html.read_text(encoding="utf-8")
    for marker in ('id="synthesis"', 'id="toolchain"', 'id="parity-card"', 'id="inv-card"', 'data-radar-quick-install="acme/cool-skill"', "Installer"):
        assert marker in html_text, f"Missing marker: {marker}"
    assert "style=" not in html_text.lower()
    assert "onclick=" not in html_text.lower()


@pytest.mark.skipif(not shutil.which("dpkg-deb"), reason="dpkg-deb not installed")
def test_build_deb_package_and_contents(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build_deb.py"), "--out-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    deb_path = tmp_path / f"agy-workspace-sync_{config.VERSION}-1_all.deb"
    sha_path = Path(f"{deb_path}.sha256")
    assert deb_path.is_file(), proc.stdout
    assert sha_path.is_file()

    info = subprocess.run(["dpkg-deb", "--info", str(deb_path)], capture_output=True, text=True, check=True).stdout
    assert "Package: agy-workspace-sync" in info
    assert f"Version: {config.VERSION}-1" in info
    assert "Architecture: all" in info

    contents = subprocess.run(["dpkg-deb", "--contents", str(deb_path)], capture_output=True, text=True, check=True).stdout
    for expected in (
        "/usr/bin/agy-sync",
        "/usr/lib/agy-workspace-sync/agy_sync/agent_discovery.py",
        "/usr/share/applications/agy-workspace-sync.desktop",
    ):
        assert expected in contents
    for forbidden in ("/.git/", "/.agent/", "/__pycache__/"):
        assert forbidden not in contents


def test_structural_zero_cycles_and_line_limits() -> None:
    pkg_dir = REPO_ROOT / "agy_sync"
    py_files = sorted(pkg_dir.glob("*.py"))
    mods = {p.stem for p in py_files}
    graph: dict[str, set[str]] = {m: set() for m in mods}
    for p in py_files:
        src = p.read_text(encoding="utf-8")
        assert len(src.splitlines()) < 1500, f"{p.name} exceeds 1500 lines"
        tree = ast.parse(src, filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and node.module in mods and node.module != p.stem:
                graph[p.stem].add(node.module)

    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(m: str) -> None:
        if m in visiting:
            raise AssertionError(f"Import cycle involving {m}")
        if m in visited:
            return
        visiting.add(m)
        for nxt in sorted(graph.get(m, ())):
            _dfs(nxt)
        visiting.remove(m)
        visited.add(m)

    for m in sorted(mods):
        _dfs(m)
