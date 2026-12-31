"""Tests for agy-workspace-sync v9.3.0: credentials_bridge, release_hygiene, UI & API fixes."""
from __future__ import annotations

import http.client
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from agy_sync import config, credentials_bridge, dashboard, release_hygiene, web_app
from agy_sync.web_routes_ext import handle_credentials_get, handle_publish_hygiene


def _http(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def test_credentials_bridge_masks_and_resolves_in_ram(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    gh_tok = "ghp_SUPERSECRETTOKENVALUE1234567890"
    netrc_tok = "ghp_NETRCSECRETTOKENVALUE0987654321"
    llm_key = "AIzaSyFAKEKEYFORUNITTESTS1234567890123"

    (fake_home / ".netrc").write_text(
        f"machine api.github.com login testuser password {netrc_tok}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(credentials_bridge, "HOME", fake_home)
    monkeypatch.setenv("GITHUB_TOKEN", gh_tok)
    monkeypatch.setenv("GEMINI_API_KEY", llm_key)

    cfg = {"github_token_env_var": "GITHUB_TOKEN", "auto_detect_credentials": True}
    inv = credentials_bridge.discover_credentials(cfg, probe_network=False)
    dumped = json.dumps(inv)

    assert gh_tok not in dumped
    assert netrc_tok not in dumped
    assert llm_key not in dumped
    assert inv["github_ready"] is True

    by_id = {e["id"]: e for e in inv["credentials"]}
    assert by_id["gh_env_github_token"]["available"] is True
    assert by_id["netrc_github"]["available"] is True
    assert by_id["api_gemini_gemini_api_key"]["available"] is True

    resolved, src = credentials_bridge.resolve_github_token_in_memory(cfg)
    assert resolved == gh_tok
    assert "GITHUB_TOKEN" in src


def test_release_hygiene_blocks_source_and_archives_but_warns_on_test_fixtures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "demo_proj"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "dist").mkdir(parents=True)

    # Blocked source files + privacy term
    (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (proj / "secret.jks").write_bytes(b"fake-keystore")
    (proj / "src" / "app.py").write_text('OWNER = "private@example.org"\n', encoding="utf-8")
    # Fixture in tests/ should be non-blocking warning, not hard blocker
    (proj / "tests" / "test_demo.py").write_text(
        'FAKE = "/home/testuser/demo"\n', encoding="utf-8"
    )

    monkeypatch.setattr(release_hygiene, "HOME", Path("/home/testuser"))
    cfg = {"privacy_blocked_terms": ["private@example.org"], "release_scan_artifacts": True}

    src_res = release_hygiene.audit_source_and_staged_hygiene(proj, cfg)
    assert src_res["ok"] is False
    assert len(src_res["blockers"]) >= 2
    assert any(b.get("file", b.get("path", "")).endswith(".env") or ".env" in str(b) for b in src_res["blockers"])
    assert any("private@example.org" in str(b) or "privacy" in str(b) for b in src_res["blockers"])
    assert not any("tests/test_demo.py" in str(b) for b in src_res["blockers"])

    # Synthetic dirty APK/ZIP archive containing API key + /home/testuser in assets/config.json
    dirty_apk = proj / "dist" / "app-dirty.apk"
    with zipfile.ZipFile(dirty_apk, "w") as zf:
        zf.writestr(
            "assets/config.json",
            json.dumps({"apiKey": "AIzaSyFAKEKEYFORUNITTESTS1234567890123", "home": "/home/testuser/work"}),
        )

    art_dirty = release_hygiene.audit_built_artifacts_hygiene(proj, [dirty_apk], cfg)
    assert art_dirty["ok"] is False
    assert len(art_dirty["blockers"]) >= 1

    # Sanitized ZIP archive passes cleanly
    clean_zip = proj / "dist" / "app-clean.zip"
    with zipfile.ZipFile(clean_zip, "w") as zf:
        zf.writestr("assets/config.json", json.dumps({"mode": "release", "version": "9.3.0"}))

    art_clean = release_hygiene.audit_built_artifacts_hygiene(proj, [clean_zip], cfg)
    assert art_clean["ok"] is True
    assert art_clean["blockers"] == []


def test_credentials_and_hygiene_api_auth_and_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "ghp_APIENDPOINTSECRET9876543210ABCDEF"
    monkeypatch.setenv("GITHUB_TOKEN", secret)

    code, data = handle_credentials_get(None, probe_network=False)
    assert code == 200
    assert data["ok"] is True
    assert secret not in json.dumps(data)

    # HTTP auth enforcement on /api/credentials
    srv = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False)
    host, port = srv.server_address[0], int(srv.server_address[1])
    import threading

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        st_no_tok, _, _ = _http(host, port, "GET", "/api/credentials")
        assert st_no_tok in (401, 403)
        st_ok, _, raw = _http(
            host, port, "GET", "/api/credentials?probe=0", headers={"X-Agy-Token": srv.api_token}
        )
        assert st_ok == 200
        assert secret not in raw.decode("utf-8")
    finally:
        srv.request_shutdown()
        t.join(timeout=3.0)
        srv.sse_broker.close_all()
        srv.server_close()

    # POST /api/publish/hygiene breakdown on known project
    proj = tmp_path / "hyg_proj"
    proj.mkdir()
    (proj / "main.py").write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setattr(
        "agy_sync.web_routes_ext._resolve_known_project",
        lambda _name: (proj, "", 200),
    )
    h_code, h_data = handle_publish_hygiene(None, {"project": "hyg_proj"})
    assert h_code == 200
    assert "source" in h_data and "artifacts" in h_data
    assert h_data["ok"] is True


def test_dashboard_html_v93_sync_and_controls(tmp_path: Path) -> None:
    out_html = tmp_path / "dashboard.html"
    toolchain: dict[str, Any] = {
        "health_score": 88,
        "mcp_status": "OK",
        "antigravity_telemetry": {
            "enabled": True,
            "model": "MODEL_PLACEHOLDER_123",
            "sources": ["AGY-Context", "Context Mode"],
            "context_window": {"total": 40000, "limit": 200000, "pct": 20.0, "live_calls": 3, "segments": {}},
            "context_mode": {"available": True, "saved_tokens": 597000, "saved_pct": 62.5, "cutoff_kb": 8},
            "quotas": {"gemini_7d": {"remaining_pct": 21.7}},
            "anomalies": [{"severity": "warn", "title": "A1"}, {"severity": "warn", "title": "A2"}, {"severity": "info", "title": "A3"}],
            "by_project": [
                {"project": "alpha", "total_tokens": 12000, "segments": {}, "saved_tokens_cm": 500, "hot_lines": 100, "hot_budget_ok": True},
                {"project": "beta", "total_tokens": 8000, "segments": {}, "saved_tokens_cm": 200, "hot_lines": 90, "hot_budget_ok": True},
            ],
        },
    }
    dashboard.write_html_dashboard(
        [{"name": "alpha", "path": "/tmp/alpha", "code_files": 5, "graph": {"nodes": 10, "edges": 8, "cycles": 0}, "security": {"scanned": True, "findings": []}}],
        toolchain,
        88,
        out_path=out_html,
        live_mode=True,
        api_token="tok-test",
    )
    html_txt = out_html.read_text(encoding="utf-8")

    # Overview Quota / CM / Anom sync
    assert "Quota 7j 21.7%" in html_txt
    assert "CM 597k tok" in html_txt
    assert "3 anom." in html_txt
    assert "MODEL_PLACEHOLDER_123" not in html_txt
    assert "Antigravity Model" in html_txt

    # Single telemetry refresh button & exact project count
    assert html_txt.count('data-live-act="telemetry-refresh"') == 1
    assert 'id="tel-proj-cnt" class="muted num">2 entrée(s)</span>' in html_txt

    # Top bar health score hooks & publish credentials/hygiene controls
    assert 'id="top-hs-val"' in html_txt
    assert 'id="top-hs-tag"' in html_txt
    assert 'data-live-act="pub-cred-probe"' in html_txt
    assert 'data-live-act="pub-hygiene"' in html_txt
    assert 'id="pub-creds-list"' in html_txt
    assert 'id="pub-hygiene-out"' in html_txt
    assert config.VERSION == "9.3.1"


def test_extract_changelog_section_exact(tmp_path: Path) -> None:
    from agy_sync.git_publisher import extract_changelog_section

    repo_root = Path(__file__).resolve().parent.parent
    sec = extract_changelog_section(repo_root, "9.3.1")
    assert sec
    assert "Garde de parité docs" in sec
    assert "[9.3.0]" not in sec
    assert extract_changelog_section(repo_root, "9.9.9") == ""
    assert extract_changelog_section(tmp_path, "9.3.1") == ""


def test_execute_publish_pushes_branch_before_tag_and_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agy_sync import git_publisher

    proj = tmp_path / "demo-proj"
    (proj / ".git").mkdir(parents=True)
    (proj / ".gitignore").write_text("dist/\n.env\n", encoding="utf-8")
    (proj / "README.md").write_text("# demo 1.2.3\n", encoding="utf-8")
    (proj / "CHANGELOG.md").write_text("## [1.2.3] - 2026-12-31\n- Fix push order\n", encoding="utf-8")
    (proj / "pyproject.toml").write_text('version = "1.2.3"\n', encoding="utf-8")

    push_calls: list[list[str]] = []

    def _fake_run_cmd(cmd: list[str], cwd: Path | None = None, timeout_s: float = 30.0) -> tuple[int, str, str]:
        if cmd[:3] == ["git", "config", "--get"]:
            return (0, "Test User\n", "")
        if cmd[:4] == ["git", "remote", "get-url", "origin"]:
            return (0, "https://github.com/Utaku08/demo-proj.git\n", "")
        if cmd[:3] == ["git", "rev-list", "--count"]:
            return (0, "0\n", "")
        if cmd[:3] == ["git", "diff", "--cached"] and "--quiet" in cmd:
            return (0, "", "")
        if cmd[:3] == ["git", "rev-parse", "-q"]:
            return (0, "abc123\n", "")
        if cmd[:2] == ["git", "rev-parse"]:
            return (0, "deadbeef\n", "")
        return (0, "", "")

    def _fake_run_cmd_env(
        cmd: list[str], cwd: Path | None = None, timeout_s: float = 30.0, env: dict[str, str] | None = None
    ) -> tuple[int, str, str]:
        if cmd[:2] == ["git", "push"]:
            push_calls.append(list(cmd))
            if "main" in cmd:
                return (1, "", "remote rejected main")
        return (0, "", "")

    class _DummyLock:
        acquired = True

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def __enter__(self) -> _DummyLock:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

    monkeypatch.setattr(git_publisher._cfg, "run_cmd", _fake_run_cmd)
    monkeypatch.setattr(git_publisher._cfg, "WorkspaceLock", _DummyLock)
    monkeypatch.setattr(git_publisher, "_run_cmd_env", _fake_run_cmd_env)
    monkeypatch.setattr(git_publisher, "_check_gh_auth", lambda _p: (True, False, "no auth"))
    monkeypatch.setattr(git_publisher, "_check_gpg_ready", lambda _p, _k: (False, "no gpg"))
    monkeypatch.setattr(git_publisher, "_check_cycles", lambda _p: (True, "ok"))
    monkeypatch.setattr(git_publisher, "_scan_pii_quick", lambda _p, _c: (True, []))

    cfg: dict[str, Any] = {
        "auto_detect_credentials": False,
        "release_update_repo_meta": False,
        "release_watch_ci": False,
        "release_download_assets": False,
        "release_scan_artifacts": False,
        "gpg_sign_tags": False,
        "release_block_on_cycles": True,
        "release_block_on_pii": True,
        "github_default_branch": "main",
        "github_default_visibility": "public",
    }
    res = git_publisher.execute_publish(proj, {"owner": "Utaku08", "repo_name": "demo-proj", "tag": "v1.2.3"}, cfg, dry_run=False)
    assert res["ok"] is False
    assert "aborted before pushing tag" in res["error"]
    assert push_calls == [["git", "push", "-u", "origin", "main"]]


def test_release_sh_hardening_guards() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    txt = (repo_root / "scripts" / "release.sh").read_text(encoding="utf-8")
    assert "Docs parity gate" in txt
    assert "CHANGELOG.md" in txt
    assert "README.md" in txt
    assert "git fetch origin --tags" in txt
    assert "git merge -X ours --no-edit origin/main" in txt
    assert 'git push -u origin main || die "Push of main failed' in txt
    assert 'git push origin "$TAG"' in txt
    assert "git rev-parse origin/main" in txt
    assert "Agy-Workspace-Sync.exe" in txt
    assert "agy-workspace-sync-linux-x64" in txt
    assert "git push --force" not in txt
    assert "git push -f " not in txt


def test_workflow_build_portable_changelog_and_apt() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    wf = (repo_root / ".github" / "workflows" / "build-portable.yml").read_text(encoding="utf-8")
    assert "actions/checkout@v4" in wf
    assert "CHANGELOG.md" in wf
    assert "Changements (" in wf
    assert "windows-standalone.zip" in wf
    assert "sudo apt install ./agy-workspace-sync_" in wf
    assert "sudo dpkg -i" not in wf
    assert "workflow_dispatch" in wf
    assert "publish-release:" in wf
