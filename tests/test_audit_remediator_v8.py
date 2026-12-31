"""Tests for agy-workspace-sync v8.0.1: audit_log, non-stubbed remediator, DLP dedup, auto-shutdown & DAG."""
from __future__ import annotations

import argparse
import ast
import http.client
import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agy_sync import audit_log, config, menu, remediator, security, web_app


def _http(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def _start_server():
    srv = web_app.create_web_server(port=0, host="127.0.0.1")
    host, port = srv.server_address[0], int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, thread, host, port, srv.api_token


def _stop_server(srv: Any, thread: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=3)


def test_audit_log_write_perms_rotation_filter_and_anonymize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_file = tmp_path / "app_audit.jsonl"
    monkeypatch.setattr(audit_log, "APP_AUDIT_LOG_PATH", log_file)
    monkeypatch.setattr(config, "APP_AUDIT_LOG_PATH", log_file)

    assert audit_log.record_audit_event("INFO", "scanner", "Scan started", code="SCAN_START")
    assert audit_log.record_audit_event("DEBUG", "scanner", "Verbose trace", detail="step=1")
    assert audit_log.record_audit_event("ERROR", "web_app", "Bad token", code="AUTH_FAIL", project="demo")
    assert log_file.is_file()
    if os.name != "nt":
        mode = stat.S_IMODE(log_file.stat().st_mode)
        assert (mode & 0o077) == 0, f"expected private log mode, got {oct(mode)}"

    std = audit_log.query_audit_logs(verbose=False, include_legacy_logs=False)
    assert std["total"] == 2
    assert all(e["level"] != "DEBUG" for e in std["entries"])

    verb = audit_log.query_audit_logs(verbose=True, include_legacy_logs=False)
    assert verb["total"] == 3

    only_err = audit_log.query_audit_logs(levels="ERROR", module="web_app", search="token", include_legacy_logs=False)
    assert only_err["total"] == 1
    assert only_err["entries"][0]["code"] == "AUTH_FAIL"

    # Rotation
    monkeypatch.setattr(audit_log, "_read_log_settings", lambda: {
        "log_level": "INFO",
        "log_verbose": False,
        "log_max_file_mb": 1,
        "llm_export_anonymize": True,
        "llm_export_max_lines": 120,
        "llm_target_model_hint": "test",
    })
    log_file.write_bytes(log_file.read_bytes() + b"x" * (1024 * 1024 + 64))
    audit_log.record_audit_event("WARN", "core", "rotate trigger")
    rotated = list(tmp_path.glob("app_audit.jsonl.*"))
    assert len(rotated) >= 1

    # PII + secret anonymization
    sample = (
        "Path /home/testuser/proj and C:\\Users\\johan\\app ip 192.168.129.213 "
        "mail user@example.com tel +32 498 56 10 36 tok ghp_1234567890abcdefghijklmnopqrstuv"
    )
    masked = audit_log.anonymize_for_llm(sample)
    for leak in ("/home/testuser", "C:\\Users\\johan", "192.168.129.213", "user@example.com", "498 56 10 36", "ghp_1234567890"):
        assert leak not in masked, f"PII leak detected: {leak!r} in {masked!r}"

    # Export formats
    entries = verb["entries"]
    for fmt in ("md", "json", "jsonl", "txt", "llm"):
        content, mime, fname = audit_log.export_audit_logs(entries, fmt=fmt, anonymize=True, verbose=True)
        assert content.strip()
        assert mime
        assert fname
        if fmt == "json":
            parsed = json.loads(content)
            assert isinstance(parsed, dict) and "entries" in parsed
        elif fmt == "jsonl":
            for line in content.strip().splitlines():
                json.loads(line)


def test_remediator_perms_mcp_sanctuary_and_drift(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    proj_root = fake_home / "proj"
    proj_root.mkdir(parents=True)
    cfg = config.load_or_init_config([proj_root])
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(remediator, "HOME", fake_home)

    # 1. REAL non-stubbed fix_weak_file_perms on project .env + ~/.gemini/config/mcp_config.json
    if os.name != "nt":
        env_file = proj_root / ".env"
        env_file.write_text("API_KEY=dummy\n", encoding="utf-8")
        os.chmod(env_file, 0o644)
        res_dry = remediator.execute_remediation("fix_weak_file_perms", {"path": str(env_file)}, cfg, dry_run=True)
        assert res_dry["ok"] is True and res_dry["status"] == "dry_run", res_dry
        assert "Hard Sanctuary" not in res_dry["message"]
        assert stat.S_IMODE(env_file.stat().st_mode) == 0o644
        res_ok = remediator.execute_remediation("fix_weak_file_perms", {"path": str(env_file)}, cfg, dry_run=False)
        assert res_ok["ok"] is True and res_ok["verified"] is True, res_ok
        assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

        # ~/.gemini/config/mcp_config.json
        gem_cfg = fake_home / ".gemini" / "config" / "mcp_config.json"
        gem_cfg.parent.mkdir(parents=True, exist_ok=True)
        gem_cfg.write_text(json.dumps({"mcpServers": {"s1": {"command": "node", "env": {"K": "V"}}}}), encoding="utf-8")
        os.chmod(gem_cfg, 0o644)
        rems = remediator.list_available_remediations(
            {
                "projects": [],
                "toolchain": {
                    "mcp_audit": {
                        "configs": [{"path": str(gem_cfg), "mode": "0o644"}],
                        "servers": [{"config": str(gem_cfg), "has_env": True}],
                        "warnings": ["MCP config lisible groupe/autres avec env (mcp_config.json:s1)"],
                    }
                },
            },
            cfg,
        )
        assert any(r["kind"] == "fix_weak_file_perms" and r["target"] == str(gem_cfg) for r in rems), rems
        res_gm_dry = remediator.execute_remediation("fix_weak_file_perms", {"path": str(gem_cfg)}, cfg, dry_run=True)
        assert res_gm_dry["ok"] is True and res_gm_dry["status"] == "dry_run", res_gm_dry
        res_gm_ok = remediator.execute_remediation("fix_weak_file_perms", {"path": str(gem_cfg)}, cfg, dry_run=False)
        assert res_gm_ok["ok"] is True and res_gm_ok["verified"] is True
        assert stat.S_IMODE(gem_cfg.stat().st_mode) == 0o600

        # Symlink .env & /etc/passwd strictly refused
        sym_env = proj_root / "sym.env"
        sym_env.symlink_to(env_file)
        res_sym = remediator.execute_remediation("fix_weak_file_perms", {"path": str(sym_env)}, cfg, dry_run=False)
        assert res_sym["ok"] is False and res_sym["status"] == "skipped"
        if Path("/etc/passwd").exists():
            res_etc = remediator.execute_remediation("fix_weak_file_perms", {"path": "/etc/passwd"}, cfg, dry_run=False)
            assert res_etc["ok"] is False and res_etc["status"] == "skipped"

    # 2. REAL non-stubbed fix_sqlite_maintain on project DB vs blocked ~/.context-mode/context.db
    app_db = proj_root / "app.db"
    conn = sqlite3.connect(str(app_db))
    conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, v TEXT)")
    conn.commit()
    conn.close()
    ctx_db = fake_home / ".context-mode" / "context.db"
    ctx_db.parent.mkdir(parents=True, exist_ok=True)
    conn_c = sqlite3.connect(str(ctx_db))
    conn_c.execute("CREATE TABLE IF NOT EXISTS c(id INTEGER PRIMARY KEY)")
    conn_c.commit()
    conn_c.close()

    res_db_dry = remediator.execute_remediation("fix_sqlite_maintain", {"project_path": str(proj_root)}, cfg, dry_run=True)
    assert res_db_dry["ok"] is True and res_db_dry["status"] == "dry_run", res_db_dry
    assert res_db_dry["details"]["db_count"] == 1
    res_db_ok = remediator.execute_remediation("fix_sqlite_maintain", {"project_path": str(proj_root)}, cfg, dry_run=False)
    assert res_db_ok["ok"] is True and res_db_ok["verified"] is True
    assert res_db_ok["details"]["maintained"] == 1

    res_ctx = remediator.execute_remediation("fix_sqlite_maintain", {"db_paths": [str(ctx_db)]}, cfg, dry_run=False)
    assert res_ctx["status"] == "noop" and res_ctx["details"]["maintained"] == 0

    # 3. fix_mcp_disable_server
    mcp_cfg = fake_home / ".gemini" / "config" / "mcp_disable.json"
    mcp_cfg.parent.mkdir(parents=True, exist_ok=True)
    mcp_cfg.write_text(json.dumps({"mcpServers": {"dart-mcp-server": {"command": "dart"}}}), encoding="utf-8")
    res_mcp = remediator.execute_remediation(
        "fix_mcp_disable_server",
        {"config_path": str(mcp_cfg), "server": "dart-mcp-server"},
        cfg,
        dry_run=False,
    )
    assert res_mcp["ok"] is True and res_mcp["verified"] is True
    data = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert data["mcpServers"]["dart-mcp-server"]["disabled"] is True
    assert list(mcp_cfg.parent.glob("mcp_disable.json.bak.*"))

    # 4. fix_broken_symlinks refuses Hard Sanctuary
    if os.name != "nt":
        sanctuary_link = tmp_path / ".ssh" / "dead_link"
        sanctuary_link.parent.mkdir(parents=True, exist_ok=True)
        sanctuary_link.symlink_to(tmp_path / "nonexistent")
        res_sanc = remediator.execute_remediation("fix_broken_symlinks", {"paths": [str(sanctuary_link)]}, cfg, dry_run=False)
        assert res_sanc["status"] in {"skipped", "noop"}
        assert sanctuary_link.is_symlink()

    # 5. fix_doc_drift_ref updates atomically with backup
    proj = tmp_path / "proj_drift"
    agent_dir = proj / ".agent"
    agent_dir.mkdir(parents=True)
    (proj / "new_name.py").write_text("# ok\n", encoding="utf-8")
    doc = agent_dir / "HANDOFF.md"
    doc.write_text("See `old_name.py` for details.\n", encoding="utf-8")
    res_drift = remediator.execute_remediation(
        "fix_doc_drift_ref",
        {"project_path": str(proj), "doc": "HANDOFF.md", "missing": "old_name.py", "suggestion": "new_name.py"},
        cfg,
        dry_run=False,
    )
    assert res_drift["ok"] is True and res_drift["verified"] is True
    assert "`new_name.py`" in doc.read_text(encoding="utf-8")
    assert list(agent_dir.glob("HANDOFF.md.bak.*"))


def test_dlp_canonical_deduplication(tmp_path: Path) -> None:
    real_dir = tmp_path / "root" / "sub"
    real_dir.mkdir(parents=True)
    real_env = real_dir / ".env"
    real_env.write_text("TOKEN=1\n", encoding="utf-8")
    finding = {
        "kind": "weak_permissions",
        "severity": "high",
        "rule": "weak_file_perms",
        "file": ".env",
        "line": 0,
        "location": ".env",
        "mode": "0o644",
    }
    results = [
        {"name": "parent", "path": str(tmp_path / "root"), "security": {"weak_permissions": [{**finding, "file": "sub/.env", "location": "sub/.env"}]}},
        {"name": "sub", "path": str(real_dir), "security": {"weak_permissions": [finding]}},
    ]
    dedup = security.deduplicate_workspace_dlp_findings(results)
    assert len(dedup["weak_permissions"]) == 1
    assert dedup["duplicates_removed"] == 1


def test_audit_export_project_tag_and_sync_dlp_dedup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    md_out, _, _ = audit_log.export_audit_logs(
        [{"ts": "2026-12-29T12:00:00Z", "level": "WARN", "module": "scanner", "code": "PROJECT_WARN", "project": "Compte Fam", "message": "2 cycle(s) d'import"}],
        fmt="md",
        anonymize=False,
    )
    assert "[Compte Fam]" in md_out
    llm_out, _, _ = audit_log.export_audit_logs(
        [{"ts": "2026-12-29T12:00:00Z", "level": "WARN", "module": "scanner", "code": "PROJECT_WARN", "project": "Compte Fam", "message": "2 cycle(s) d'import"}],
        fmt="llm",
        anonymize=False,
    )
    assert "[Compte Fam]" in llm_out

    parent = tmp_path / "root"
    sub = parent / "sub"
    sub.mkdir(parents=True)
    (sub / ".env").write_text("TOKEN=1\n", encoding="utf-8")
    shared_finding = {
        "kind": "weak_permissions", "severity": "high", "rule": "weak_file_perms",
        "file": ".env", "line": 0, "location": ".env", "mode": "0o644",
    }

    def _fake_process(proj: Path, *_a: Any, **_kw: Any) -> dict[str, Any]:
        is_sub = proj == sub
        f = shared_finding if is_sub else {**shared_finding, "file": "sub/.env", "location": "sub/.env"}
        return {
            "name": proj.name, "path": str(proj), "warnings": [],
            "security": {
                "scanned": True, "findings_count": 1, "critical_count": 0, "high_count": 1,
                "git_tracked_secrets": [], "hardcoded_secrets": [], "weak_permissions": [f],
                "test_fixture_findings": [], "findings": [f], "test_fixture_count": 0,
            },
            "graph": {"cycles": 0}, "dbs_count": 0, "dbs_maintained": 0,
            "doc_drift_count": 0, "monoliths_split": 0, "monoliths_warn": 0,
            "stealth_modified_count": 0, "ui_score": 100, "git": {"dirty": False},
        }

    monkeypatch.setattr(menu, "discover_projects", lambda _cfg, filter_name=None: [parent, sub])
    monkeypatch.setattr(menu, "process_project", _fake_process)
    monkeypatch.setattr(menu, "check_global_toolchain", lambda *_a, **_kw: {"mcp_audit": {"status": "OK", "warnings": []}, "storage_breakdown": {}})
    monkeypatch.setattr(menu, "get_installed_skill_names_fast", lambda: set())
    monkeypatch.setattr(menu, "find_unslop_detector", lambda: None)
    monkeypatch.setattr(menu, "write_global_report", lambda *_a, **_kw: None)

    ns = argparse.Namespace(
        root=[parent], project=None, dry_run=True, clean_caches=False, check_updates=False,
        no_updates=True, no_auto_update=True, no_auto_install=True, auto_update=False, auto_install=False, no_radar=True,
        radar=False, radar_refresh=False, repair_dry_run=False, export_html=None, workers=1,
    )
    results, tc, _hs, _t = menu.execute_sync_run(ns)
    assert tc["security_summary"]["dlp_findings_total"] == 1
    assert sum(r["security"]["findings_count"] for r in results) == 1


def test_web_app_v8_apis_and_security(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth = {"Content-Type": "application/json", "Origin": origin, "X-Agy-Token": token}

        # Auth/Origin enforcement on new v8 endpoints
        for method, ep, body in (
            ("GET", "/api/logs", None),
            ("POST", "/api/logs/export", b'{"fmt":"md"}'),
            ("POST", "/api/remediate", b'{"kind":"fix_weak_file_perms","params":{},"dry_run":true}'),
            ("POST", "/api/config/reset", b"{}"),
        ):
            st_no, _, _ = _http(host, port, method, ep, headers={"Origin": origin, "Content-Type": "application/json"}, body=body)
            assert st_no in (401, 403), f"{method} {ep} must reject missing token"
            if method == "POST":
                st_org, _, _ = _http(host, port, method, ep, headers={"Origin": "https://evil.example", "X-Agy-Token": token, "Content-Type": "application/json"}, body=body)
                assert st_org == 403, f"{method} {ep} must reject foreign Origin"

        # Logs get + export
        audit_log.record_audit_event("INFO", "web_test", "hello /home/testuser")
        st_l, _, raw_l = _http(host, port, "GET", "/api/logs", headers={"X-Agy-Token": token})
        assert st_l == 200 and json.loads(raw_l.decode("utf-8"))["ok"] is True
        st_e, _, raw_e = _http(host, port, "POST", "/api/logs/export", headers=auth, body=json.dumps({"fmt": "llm", "anonymize": True}).encode("utf-8"))
        assert st_e == 200
        exp = json.loads(raw_e.decode("utf-8"))
        assert exp["ok"] is True and "/home/testuser" not in exp["content"]

        # Remediate dry_run + apply (real non-stubbed guard)
        proj_root = tmp_path / "web_proj"
        proj_root.mkdir(parents=True, exist_ok=True)
        env_p = proj_root / ".env"
        env_p.write_text("X=1\n", encoding="utf-8")
        if os.name != "nt":
            config.update_config_validated({})
            cfg_cur = config.load_or_init_config([proj_root])
            cfg_cur["project_roots"] = [str(proj_root)]
            config.CONFIG_PATH.write_text(json.dumps(cfg_cur), encoding="utf-8")
            os.chmod(env_p, 0o644)
            st_rd, _, raw_rd = _http(host, port, "POST", "/api/remediate", headers=auth, body=json.dumps({"kind": "fix_weak_file_perms", "params": {"path": str(env_p)}, "dry_run": True}).encode("utf-8"))
            assert st_rd == 200 and json.loads(raw_rd.decode("utf-8"))["status"] == "dry_run"
            st_ra, _, raw_ra = _http(host, port, "POST", "/api/remediate", headers=auth, body=json.dumps({"kind": "fix_weak_file_perms", "params": {"path": str(env_p)}, "dry_run": False}).encode("utf-8"))
            assert st_ra == 200 and json.loads(raw_ra.decode("utf-8"))["verified"] is True

        # Config v8 + invalid github_token_env_var -> 400 + reset
        st_cb, _, _ = _http(host, port, "POST", "/api/config", headers=auth, body=json.dumps({"github_token_env_var": "bad-name!"}).encode("utf-8"))
        assert st_cb == 400
        st_co, _, raw_co = _http(host, port, "POST", "/api/config", headers=auth, body=json.dumps({"log_retention_days": 30, "github_token_env_var": "MY_GH_TOKEN"}).encode("utf-8"))
        assert st_co == 200 and json.loads(raw_co.decode("utf-8"))["config"]["log_retention_days"] == 30
        st_cr, _, raw_cr = _http(host, port, "POST", "/api/config/reset", headers=auth, body=json.dumps({"section": "logging"}).encode("utf-8"))
        assert st_cr == 200 and json.loads(raw_cr.decode("utf-8"))["config"]["log_retention_days"] == 14

        # MCP repair returns needs_repair: false when all valid
        monkeypatch.setattr(web_app, "audit_mcp_configs", lambda: {"configs": [], "empty_configs": [], "invalid_configs": []})
        st_m, _, raw_m = _http(host, port, "POST", "/api/mcp/repair", headers=auth, body=json.dumps({"dry_run": True}).encode("utf-8"))
        assert st_m == 200 and json.loads(raw_m.decode("utf-8"))["needs_repair"] is False
    finally:
        _stop_server(srv, thread)


def test_web_app_auto_shutdown_bye_reconnect_and_keep_alive() -> None:
    # 1. Auto-shutdown fires after /api/client/bye
    srv = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False, auto_shutdown=True, shutdown_grace_s=0.15)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port, tok = srv.server_address[0], int(srv.server_address[1]), srv.api_token
    auth = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}", "X-Agy-Token": tok}
    try:
        q = srv.sse_broker.subscribe("tab-1")
        assert q is not None
        st, _, raw = _http(host, port, "POST", "/api/client/bye", headers=auth, body=json.dumps({"client_id": "tab-1"}).encode("utf-8"))
        assert st == 200 and json.loads(raw.decode("utf-8"))["auto_shutdown_scheduled"] is True
        assert srv.stop_event.wait(timeout=1.0), "server did not auto-shutdown after /api/client/bye"
    finally:
        _stop_server(srv, t)

    # 2. Fast reconnect (F5 reload) cancels pending shutdown timer
    srv2 = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False, auto_shutdown=True, shutdown_grace_s=0.25)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    h2, p2, tok2 = srv2.server_address[0], int(srv2.server_address[1]), srv2.api_token
    auth2 = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{p2}", "X-Agy-Token": tok2}
    try:
        q2 = srv2.sse_broker.subscribe("tab-f5")
        assert q2 is not None
        st2, _, _ = _http(h2, p2, "POST", "/api/client/bye", headers=auth2, body=json.dumps({"client_id": "tab-f5"}).encode("utf-8"))
        assert st2 == 200
        # Simulate fast reload cancelling the timer
        q2_new = srv2.sse_broker.subscribe("tab-f5-reload")
        assert q2_new is not None
        srv2.cancel_auto_shutdown()
        time.sleep(0.35)
        assert not srv2.stop_event.is_set(), "server shut down despite reconnect"
    finally:
        _stop_server(srv2, t2)

    # 3. keep_alive / auto_shutdown=False stays alive after /api/client/bye
    srv3 = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False, auto_shutdown=False, shutdown_grace_s=0.1)
    t3 = threading.Thread(target=srv3.serve_forever, daemon=True)
    t3.start()
    h3, p3, tok3 = srv3.server_address[0], int(srv3.server_address[1]), srv3.api_token
    auth3 = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{p3}", "X-Agy-Token": tok3}
    try:
        q3 = srv3.sse_broker.subscribe("tab-ka")
        assert q3 is not None
        st3, _, raw3 = _http(h3, p3, "POST", "/api/client/bye", headers=auth3, body=json.dumps({"client_id": "tab-ka"}).encode("utf-8"))
        assert st3 == 200 and json.loads(raw3.decode("utf-8"))["auto_shutdown_scheduled"] is False
        time.sleep(0.25)
        assert not srv3.stop_event.is_set(), "keep-alive server shut down after /api/client/bye"
    finally:
        _stop_server(srv3, t3)


def test_web_app_bye_sendbeacon_sse_raw_close_and_config_toggle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    # 1. sendBeacon path: query token without custom header + Origin: null / empty Origin
    srv = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False, auto_shutdown=True, shutdown_grace_s=0.15)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    h, p, tok = srv.server_address[0], int(srv.server_address[1]), srv.api_token
    try:
        st_bad, _, _ = _http(h, p, "POST", "/api/client/bye?token=wrong-token&client_id=beacon-1", headers={"Origin": "null"})
        assert st_bad in (401, 403), f"wrong token must be rejected, got {st_bad}"
        assert srv.sse_broker.subscribe("beacon-1") is not None
        st_ok, _, raw_ok = _http(h, p, "POST", f"/api/client/bye?token={tok}&client_id=beacon-1", headers={"Origin": "null"})
        assert st_ok == 200 and json.loads(raw_ok.decode("utf-8"))["auto_shutdown_scheduled"] is True
        assert srv.stop_event.wait(timeout=1.0), "server did not shut down within 1.0s after sendBeacon bye"
    finally:
        _stop_server(srv, t)

    # 2. Raw TCP socket close on /api/events drops SSE loop & triggers auto-shutdown < 2.5s
    srv2 = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False, auto_shutdown=True, shutdown_grace_s=0.2)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    h2, p2, tok2 = srv2.server_address[0], int(srv2.server_address[1]), srv2.api_token
    try:
        with socket.create_connection((h2, p2), timeout=2.0) as sock:
            req = f"GET /api/events?token={tok2}&client_id=raw-sse HTTP/1.1\r\nHost: {h2}:{p2}\r\nConnection: close\r\n\r\n".encode("ascii")
            sock.sendall(req)
            buf = b""
            while b": connected" not in buf:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf += chunk
            assert b": connected" in buf
        # Socket closed without /api/client/bye; EOF peek + 1s heartbeat must shut server down cleanly.
        assert srv2.stop_event.wait(timeout=2.5), "server did not auto-shutdown within 2.5s after raw SSE socket close"
    finally:
        _stop_server(srv2, t2)

    # 3. auto_shutdown=None respects config web_auto_shutdown_on_close = False
    from agy_sync import web_lifecycle
    monkeypatch.setattr(web_lifecycle, "load_or_init_config", lambda _r: {"web_auto_shutdown_on_close": False})
    srv3 = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=True, auto_shutdown=None, shutdown_grace_s=0.1)
    try:
        assert srv3.auto_shutdown is False
    finally:
        srv3.server_close()


def test_v8_structural_invariants_zero_cycles_and_no_mono() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "agy_sync"
    py_files = sorted(pkg_dir.glob("*.py"))
    mods = {p.stem for p in py_files}
    graph: dict[str, set[str]] = {m: set() for m in mods}
    for p in py_files:
        src = p.read_text(encoding="utf-8")
        lines = len(src.splitlines())
        assert lines < 1500, f"{p.name} exceeds 1500L ({lines})"
        if p.name == "web_app.py":
            assert lines < 1450, f"web_app.py exceeds 1450L ({lines})"
        tree = ast.parse(src, filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and node.module in mods and node.module != p.stem:
                graph[p.stem].add(node.module)
    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(n: str) -> None:
        if n in visiting:
            raise AssertionError(f"AST cycle at {n}")
        if n in visited:
            return
        visiting.add(n)
        for nxt in sorted(graph[n]):
            _dfs(nxt)
        visiting.remove(n)
        visited.add(n)

    for m in sorted(mods):
        _dfs(m)
