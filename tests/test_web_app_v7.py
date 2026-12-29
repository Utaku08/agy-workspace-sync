"""Cycle 3 verification tests for agy-workspace-sync v7.0.0 web app & M3 dashboard."""

from __future__ import annotations

import argparse
import ast
import http.client
import json
import os
import re
import threading
import time
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from agy_sync import cleaner, config, dashboard, forensics, menu, radar_i18n, scanner, security, web_app


def _start_server() -> tuple[web_app.AgyWebServer, threading.Thread, str, int, str]:
    srv = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    host, port = srv.server_address[0], int(srv.server_address[1])
    return srv, thread, host, port, srv.api_token


def _stop_server(srv: web_app.AgyWebServer, thread: threading.Thread) -> None:
    srv.request_shutdown()
    thread.join(timeout=3.0)
    srv.sse_broker.close_all()
    srv.server_close()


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


def test_localhost_binding_and_security_headers() -> None:
    with pytest.raises(ValueError):
        web_app.create_web_server(host="0.0.0.0", port=0, open_browser=False)

    srv, thread, host, port, _token = _start_server()
    try:
        assert host == "127.0.0.1"
        assert port > 0

        status, hdrs, raw = _http(host, port, "GET", "/")
        assert status == 200
        html = raw.decode("utf-8")
        assert '<meta name="agy-token"' in html
        assert "content-security-policy" in hdrs
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
    finally:
        _stop_server(srv, thread)


@pytest.mark.parametrize(
    "endpoint",
    ["/api/sync", "/api/clean/run", "/api/radar/install", "/api/shutdown"],
)
def test_auth_and_csrf_reject_unauthorized(endpoint: str) -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        payload = json.dumps({}).encode("utf-8")

        # Missing token
        st, _, _ = _http(
            host,
            port,
            "POST",
            endpoint,
            headers={"Content-Type": "application/json", "Origin": origin},
            body=payload,
        )
        assert st in (401, 403)

        # Wrong token
        st, _, _ = _http(
            host,
            port,
            "POST",
            endpoint,
            headers={"Content-Type": "application/json", "Origin": origin, "X-Agy-Token": "bad-token"},
            body=payload,
        )
        assert st in (401, 403)

        # Evil origin with valid token
        st, _, _ = _http(
            host,
            port,
            "POST",
            endpoint,
            headers={
                "Content-Type": "application/json",
                "Origin": "https://evil.example",
                "X-Agy-Token": token,
            },
            body=payload,
        )
        assert st == 403
    finally:
        _stop_server(srv, thread)


def test_api_functional_checks() -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth_headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-Agy-Token": token,
        }

        # GET /api/state
        st, _, raw = _http(host, port, "GET", "/api/state", headers={"X-Agy-Token": token})
        assert st == 200
        state = json.loads(raw.decode("utf-8"))
        assert isinstance(state, dict)
        assert state.get("version") == "8.2.1"

        # GET /api/clean/scan
        st, _, raw = _http(host, port, "GET", "/api/clean/scan", headers={"X-Agy-Token": token})
        assert st == 200
        scan = json.loads(raw.decode("utf-8"))
        assert "items" in scan
        assert "counts" in scan

        # POST /api/clean/run dry_run=true deletes 0 bytes
        first_ids = [scan["items"][0]["id"]] if scan.get("items") else []
        st, _, raw = _http(
            host,
            port,
            "POST",
            "/api/clean/run",
            headers=auth_headers,
            body=json.dumps({"ids": first_ids, "dry_run": True}).encode("utf-8"),
        )
        if first_ids:
            assert st == 200
            clean_res = json.loads(raw.decode("utf-8"))
            assert clean_res.get("freed_bytes", 0) == 0 or clean_res.get("deleted_bytes", 0) == 0
        else:
            assert st in (200, 422)

        # Oversized body > 64 KiB -> 413
        big_body = b"{" + b" " * (65 * 1024) + b"}"
        st, _, _ = _http(
            host,
            port,
            "POST",
            "/api/clean/run",
            headers=auth_headers,
            body=big_body,
        )
        assert st == 413

        # POST /api/shutdown with valid token + localhost origin -> 200
        st, _, raw = _http(
            host,
            port,
            "POST",
            "/api/shutdown",
            headers=auth_headers,
            body=b"{}",
        )
        assert st == 200
        assert json.loads(raw.decode("utf-8")).get("ok") is True
        time.sleep(0.05)
    finally:
        _stop_server(srv, thread)


def test_dashboard_m3_and_payload_budget(tmp_path: Path) -> None:
    out = tmp_path / "dashboard.html"
    results = [
        {
            "name": "sample",
            "project": "sample",
            "path": str(tmp_path / "sample"),
            "code_files": 5,
            "todos": 1,
            "issues": [],
            "graphify_ok": True,
            "graphify_status": "OK",
            "ui_score": 92,
        }
    ]
    toolchain = {"tools": [], "updates_available": 0}
    dashboard.write_html_dashboard(results, toolchain, 90, out_path=out)
    html = out.read_text(encoding="utf-8")
    size_bytes = out.stat().st_size

    assert size_bytes < 130 * 1024
    assert "--md-surface" in html
    assert "100dvh" in html
    assert "<dialog" in html
    assert re.search(r'https?://(?:cdn|fonts\.googleapis|unpkg|jsdelivr)', html, re.I) is None
    assert "style=" not in html.lower()
    assert "onclick=" not in html.lower()


def test_structural_invariants_no_cycles_and_no_mono() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "agy_sync"
    py_files = sorted(pkg_dir.glob("*.py"))
    assert py_files

    modules: set[str] = {p.stem for p in py_files}
    graph: dict[str, set[str]] = {m: set() for m in modules}

    for p in py_files:
        src = p.read_text(encoding="utf-8")
        lines = src.splitlines()
        assert len(lines) < 1600, f"{p.name} exceeds 1600 lines ({len(lines)})"

        tree = ast.parse(src, filename=str(p))
        mod = p.stem
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                if node.module and node.module in modules and node.module != mod:
                    graph[mod].add(node.module)
                elif node.module is None:
                    for alias in node.names:
                        if alias.name in modules and alias.name != mod:
                            graph[mod].add(alias.name)

    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(node: str) -> None:
        if node in visiting:
            raise AssertionError(f"AST import cycle detected involving {node}")
        if node in visited:
            return
        visiting.add(node)
        for nxt in sorted(graph.get(node, ())):
            _dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for m in sorted(modules):
        _dfs(m)


def test_wide_mode_menu_has_w_and_no_ellipsis(capsys: pytest.CaptureFixture[str]) -> None:
    with (
        mock.patch.object(menu, "_term_width", return_value=120),
        mock.patch("builtins.input", side_effect=["q"]),
        mock.patch.object(menu, "_clear_screen"),
    ):
        try:
            menu.run_interactive_menu()
        except SystemExit:
            pass
    out = capsys.readouterr().out
    assert "[W]" in out
    assert "…" not in out


def test_deep_hash_fast_path_reuses_cache_and_detects_stealth_mutation(tmp_path: Path) -> None:
    proj = tmp_path / "demo_proj"
    proj.mkdir()
    src_file = proj / "app.py"
    src_file.write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
    cfg = config.load_or_init_config([str(proj)])

    res1 = scanner.scan_source_tree(proj, cfg, prev_files_cache={}, forensic=True, deep_hash=True, security_audit=True)
    assert res1["stealth_modified"] == []
    prev_cache = res1["files_meta"]
    assert "app.py" in prev_cache and prev_cache["app.py"].get("h")

    with mock.patch.object(
        scanner, "analyze_file_forensics", wraps=scanner.analyze_file_forensics
    ) as spy_forensics:
        res2 = scanner.scan_source_tree(
            proj, cfg, prev_files_cache=prev_cache, forensic=True, deep_hash=True, security_audit=True
        )
    assert spy_forensics.call_count == 0
    assert res2["cache_hits"] >= 1
    assert res2["stealth_modified"] == []

    # Same-size, same-mtime stealth byte mutation
    orig_st = src_file.stat()
    src_file.write_text("def greet():\n    return 'world'\n", encoding="utf-8")
    os.utime(src_file, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

    with mock.patch.object(
        scanner, "analyze_file_forensics", wraps=scanner.analyze_file_forensics
    ) as spy_stealth:
        res3 = scanner.scan_source_tree(
            proj, cfg, prev_files_cache=res2["files_meta"], forensic=True, deep_hash=True, security_audit=True
        )
    assert spy_stealth.call_count == 1
    assert "app.py" in res3["stealth_modified"]


def test_backend_fixes_god_nodes_advisor_mcp_and_cargo(tmp_path: Path) -> None:
    proj = tmp_path / "backend_proj"
    proj.mkdir()
    (proj / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    cfg = config.load_or_init_config([str(proj)])
    ns = argparse.Namespace(
        fast=False,
        deep_hash=False,
        forensic=False,
        security_audit=False,
        force=False,
        sync_global=False,
        dry_run=True,
        sqlite_maintain=False,
        sync_workflows=False,
        unslop=False,
        clean_caches=False,
    )
    fake_graph = {
        "action": "cached",
        "reason": "ok",
        "nodes": 10,
        "edges": 12,
        "communities": 2,
        "cycles": [],
        "god_nodes": [("core_hub", 7)],
        "graph_cached": True,
        "reflected": False,
        "global_synced": False,
        "graph_sig": "abc",
        "warning": None,
        "added": 0,
        "removed": 0,
        "modified": 0,
        "delta_files": {"added": [], "removed": [], "modified": []},
    }
    with mock.patch.object(menu, "run_graphify_step", return_value=fake_graph):
        proj_res = menu.process_project(proj, cfg, ns, installed_skills=set(), unslop_detector=None)
    assert proj_res["graph"]["god_nodes"] == [["core_hub", 7]]

    advisor = forensics.advise_project_optimization(
        "small",
        {"code_file_count": 3, "internal_edges_count": 4, "monoliths_split": [], "monoliths_warn": []},
        graph={"nodes": 12, "edges": 15, "cycles": []},
    )
    assert "Helium Med" in advisor["model_routing"]
    assert "Hydrogen" not in advisor["model_routing"]

    # ${PLUGIN_ROOT}/dist/mcp-server.mjs resolves cleanly for Server fast
    plugin_root = tmp_path / "agy-fast"
    dist_dir = plugin_root / "dist"
    dist_dir.mkdir(parents=True)
    server_script = dist_dir / "mcp-server.mjs"
    server_script.write_text("// stub\n", encoding="utf-8")
    mcp_cfg = plugin_root / "mcp_config.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fast": {
                        "command": "node",
                        "args": ["${PLUGIN_ROOT}/dist/mcp-server.mjs"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    with mock.patch("shutil.which", return_value="/usr/bin/node"):
        mcp_res = security.audit_mcp_configs(config_roots=[plugin_root])
    assert mcp_res["missing_commands"] == []
    assert any(s["name"] == "fast" and s["status"] == "OK" for s in mcp_res["servers"])

    # ~/.cargo registry/src aligned between security storage specs & cleaner
    cargo_specs = [rel for rel, _lbl in security._CLEANABLE_CACHE_SPECS["cargo"]]
    assert "registry/src" in cargo_specs
    fake_home = tmp_path / "fake_home"
    src_crate = fake_home / ".cargo" / "registry" / "src" / "idx"
    src_crate.mkdir(parents=True)
    (src_crate / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
    with (
        mock.patch.object(cleaner, "HOME", fake_home),
        mock.patch.object(cleaner, "_STATIC_PROTECTED_TREES", (fake_home / ".cargo" / "bin",)),
    ):
        rust_items = cleaner._scan_safe_rust([], [])
    assert any(it.id == "safe:cargo_registry_src" for it in rust_items)


def test_radar_fr_filtered_refresh_and_offline_fallback() -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth_headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-Agy-Token": token,
        }
        fake_rec = {
            "full_name": "acme/mcp-sqlite",
            "category": "MCP Server",
            "language": "Python",
            "matched_stack": ["mcp", "sqlite"],
            "mini_desc": "Fast SQLite MCP server.",
            "is_new": True,
        }
        fake_radar = {
            "status": "ok",
            "recommendations": [fake_rec],
            "recommendations_count": 1,
        }
        with (
            mock.patch.object(web_app, "discover_github_recommendations", return_value=fake_radar) as mock_disc,
            mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")),
        ):
            st, _, raw = _http(
                host,
                port,
                "POST",
                "/api/radar/refresh",
                headers=auth_headers,
                body=json.dumps({"category": "MCP Server", "only_new": True}).encode("utf-8"),
            )
        assert st == 200
        mock_disc.assert_called_once()
        assert mock_disc.call_args.kwargs.get("category") == "MCP Server"
        assert mock_disc.call_args.kwargs.get("only_new") is True
        data = json.loads(raw.decode("utf-8"))
        assert data["ok"] is True
        recs = data["recommendations"]
        assert len(recs) == 1
        assert recs[0]["is_new"] is True
        assert recs[0].get("mini_desc_fr")
    finally:
        _stop_server(srv, thread)

    offline_items = [
        {
            "category": "MCP Server",
            "language": "Rust",
            "matched_stack": ["rust", "sqlite"],
            "mini_desc": "Offline test server.",
        }
    ]
    with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
        out = radar_i18n.translate_radar_descriptions_fr(offline_items, enabled=True, dry_run=True)
    assert out[0]["mini_desc_fr"].startswith("Serveur MCP")


def test_settings_about_cancel_and_dashboard_hygiene(tmp_path: Path) -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth_headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-Agy-Token": token,
        }

        # Auth/CSRF enforcement on POST /api/config
        st_no_tok, _, _ = _http(
            host,
            port,
            "POST",
            "/api/config",
            headers={"Content-Type": "application/json", "Origin": origin},
            body=json.dumps({"ui_language": "fr"}).encode("utf-8"),
        )
        assert st_no_tok in (401, 403)
        st_bad_org, _, _ = _http(
            host,
            port,
            "POST",
            "/api/config",
            headers={
                "Content-Type": "application/json",
                "Origin": "https://evil.example",
                "X-Agy-Token": token,
            },
            body=json.dumps({"ui_language": "fr"}).encode("utf-8"),
        )
        assert st_bad_org == 403

        # Invalid patch -> 400
        st_bad, _, raw_bad = _http(
            host,
            port,
            "POST",
            "/api/config",
            headers=auth_headers,
            body=json.dumps({"unknown_setting_xyz": True}).encode("utf-8"),
        )
        assert st_bad == 400
        assert json.loads(raw_bad.decode("utf-8"))["ok"] is False

        # Valid patch persists via GET /api/config
        st_ok, _, raw_ok = _http(
            host,
            port,
            "POST",
            "/api/config",
            headers=auth_headers,
            body=json.dumps({"ui_language": "en"}).encode("utf-8"),
        )
        assert st_ok == 200
        assert json.loads(raw_ok.decode("utf-8"))["config"]["ui_language"] == "en"

        st_get, _, raw_get = _http(host, port, "GET", "/api/config", headers={"X-Agy-Token": token})
        assert st_get == 200
        assert json.loads(raw_get.decode("utf-8"))["config"]["ui_language"] == "en"

        # POST /api/sync/cancel responds cleanly
        st_cancel, _, raw_cancel = _http(
            host,
            port,
            "POST",
            "/api/sync/cancel",
            headers=auth_headers,
            body=b"{}",
        )
        assert st_cancel == 200
        assert json.loads(raw_cancel.decode("utf-8"))["ok"] is True
    finally:
        _stop_server(srv, thread)

    out_html = tmp_path / "dashboard_settings_about.html"
    dashboard.write_html_dashboard([], {"tools": [], "updates_available": 0}, 95, out_path=out_html)
    html = out_html.read_text(encoding="utf-8")
    for expected in (
        'id="settings"',
        'id="about"',
        "Crokaert Johan",
        "crokaertjohan@gmail.com",
        "0498/56.10.36",
        "https://github.com/Utaku08",
        ".radar-card[hidden]",
    ):
        assert expected in html
    html_low = html.lower()
    assert "style=" not in html_low
    assert "onclick=" not in html_low
    assert "innerhtml" not in html_low
