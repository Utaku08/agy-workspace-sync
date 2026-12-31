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
    assert config.VERSION == "9.3.0"
