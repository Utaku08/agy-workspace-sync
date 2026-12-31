"""Tests for agy-workspace-sync v9.1.0: telemetry_agy, instant project discovery, log fixes & DAG invariants."""

from __future__ import annotations

import ast
import http.client
import json
import sqlite3
import threading
from pathlib import Path
from unittest import mock

from agy_sync import audit_log, config, remediator, scanner, telemetry_agy, web_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http(host: str, port: int, method: str, path: str, *, headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _start_server() -> tuple[web_app.AgyWebServer, threading.Thread, str, int, str]:
    srv = web_app.create_web_server(host="127.0.0.1", port=0, open_browser=False)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    host, port = srv.server_address[0], int(srv.server_address[1])
    return srv, thread, str(host), int(port), srv.api_token


def _stop_server(srv: web_app.AgyWebServer, thread: threading.Thread) -> None:
    srv.request_shutdown()
    thread.join(timeout=3.0)
    srv.sse_broker.close_all()
    srv.server_close()


def test_telemetry_agy_sqlite_anomalies_and_redaction(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    ag_dir = fake_home / ".gemini" / "antigravity"
    cfg_dir = fake_home / ".gemini" / "config"
    cm_dir = fake_home / ".context-mode"
    proj_dir = tmp_path / "proj_alpha"
    agent_dir = proj_dir / ".agent"
    for d in (ag_dir, cfg_dir / "skills", cfg_dir / "plugins", cm_dir, agent_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Create HOT doc > 190 lines to trigger hot_budget anomaly
    (agent_dir / "HANDOFF.md").write_text("\n".join(f"line {i}" for i in range(205)) + "\n", encoding="utf-8")

    # Create > 25 skills to trigger skill_plugin_bloat anomaly
    for i in range(60):
        sd = cfg_dir / "skills" / f"sk_{i}"
        sd.mkdir(exist_ok=True)
        (sd / "SKILL.md").write_text("# skill\n" + ("x" * 200), encoding="utf-8")

    # Mock pricing_ledger_v1.sqlite (read-only) with low gemini 7d quota (<= 30%)
    ledger = ag_dir / "pricing_ledger_v1.sqlite"
    with sqlite3.connect(ledger) as conn:
        conn.execute(
            "CREATE TABLE quota_ledger_cursors (pool_key TEXT, window_key TEXT, last_fraction REAL, last_reset_at_ms INTEGER, last_ts_ms INTEGER)"
        )
        conn.execute(
            "INSERT INTO quota_ledger_cursors VALUES ('shared_gemini_main', 'weekly', 0.22, 1735700000000, 1735600000000)"
        )
        conn.execute(
            "INSERT INTO quota_ledger_cursors VALUES ('shared_3p_pool', '5h', 0.85, 1735700000000, 1735600000000)"
        )
        conn.execute(
            "CREATE TABLE calls (cascade_id_lower TEXT, input_tokens INTEGER, cache_read_tokens INTEGER, cache_write_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, cache_saved_usd REAL)"
        )
        conn.execute("INSERT INTO calls VALUES ('abc-1', 1200, 4000, 200, 300, 0.12, 0.05)")
        conn.commit()

    # Mock custom_plan_v1.json with secret/email to test redaction
    (ag_dir / "custom_plan_v1.json").write_text(
        json.dumps({"planLabel": "Pro user@secret.com ghp_1234567890abcdef", "contextScopeMode": "auto"}),
        encoding="utf-8",
    )

    # Mock context-mode context.db
    cm_db = cm_dir / "context.db"
    with sqlite3.connect(cm_db) as conn:
        conn.execute(
            "CREATE TABLE events (worktree TEXT, session_id TEXT, sandbox_bytes INTEGER, returned_bytes INTEGER, bytes INTEGER)"
        )
        conn.execute(
            "INSERT INTO events VALUES (?, 's1', 20000, 4000, 20000)",
            (str(proj_dir),),
        )
        conn.execute("CREATE TABLE sources (worktree TEXT, path TEXT)")
        conn.execute("INSERT INTO sources VALUES (?, 'README.md')", (str(proj_dir),))
        conn.commit()

    with mock.patch.object(config, "HOME", fake_home), mock.patch.object(
        telemetry_agy, "_inspect_debug_port", return_value={"enabled": False, "status": "disabled", "port": None}
    ):
        res = telemetry_agy.collect_antigravity_telemetry(
            projects=[{"name": "proj_alpha", "path": str(proj_dir)}],
            agents_info={"agents": [{"id": "antigravity"}]},
            mcp_audit={"broken": []},
            cfg={"telemetry_enabled": True},
        )

    assert res["enabled"] is True
    segs = res["context_window"]["segments"]
    assert set(segs.keys()) == {"system_prompt", "mcp", "tools", "messages"}
    assert segs["messages"] == 1500
    assert segs["tools"] == 400
    assert res["quotas"]["gemini_7d"]["remaining_pct"] == 22.0
    assert res["quotas"]["claude_gpt_5h"]["remaining_pct"] == 85.0
    assert res["context_mode"]["saved_tokens"] == 4000

    proj_names = {p["project"] for p in res["by_project"]}
    assert "proj_alpha" in proj_names
    assert "_global_unattributed" in proj_names
    alpha = next(p for p in res["by_project"] if p["project"] == "proj_alpha")
    assert alpha["saved_tokens_cm"] == 4000
    assert alpha["hot_budget_ok"] is False

    anom_ids = {a["id"] for a in res["anomalies"]}
    assert "debug_port_disabled" in anom_ids
    assert "skill_plugin_bloat" in anom_ids
    assert "quota_gemini_7d_low" in anom_ids
    assert "hot_budget_proj_alpha" in anom_ids

    dumped = json.dumps(res)
    assert "user@secret.com" not in dumped
    assert "ghp_1234567890abcdef" not in dumped


def test_instant_new_project_detection_and_api(tmp_path: Path) -> None:
    roots_dir = tmp_path / "roots"
    roots_dir.mkdir()
    existing = roots_dir / "existing_app"
    existing.mkdir()
    (existing / "main.py").write_text("print('ok')\n", encoding="utf-8")

    # Brand new folder with 1 file and NO .git
    brand_new = roots_dir / "brand_new_proj"
    brand_new.mkdir()
    (brand_new / "app.py").write_text("x = 1\n", encoding="utf-8")

    cfg = {"project_roots": [str(roots_dir)], "new_project_watch": True}
    detected = scanner.detect_unindexed_projects(cfg, {str(existing)})
    assert [d["name"] for d in detected] == ["brand_new_proj"]

    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth_headers = {"Content-Type": "application/json", "Origin": origin, "X-Agy-Token": token}

        # Telemetry auth enforced
        st_unauth, _ = _http(host, port, "GET", "/api/telemetry")
        assert st_unauth in (401, 403)
        st_tel, raw_tel = _http(host, port, "GET", "/api/telemetry", headers={"X-Agy-Token": token})
        assert st_tel == 200
        tel_payload = json.loads(raw_tel.decode("utf-8"))
        assert tel_payload.get("ok") is True
        assert "telemetry" in tel_payload

        fake_report = {"projects": [{"name": "existing_app", "path": str(existing)}], "toolchain": {}}
        with mock.patch.object(web_app, "load_or_init_config", return_value=cfg), mock.patch.object(
            web_app, "load_report_json", return_value=fake_report
        ):
            st_state, raw_state = _http(host, port, "GET", "/api/state", headers={"X-Agy-Token": token})
            assert st_state == 200
            state_data = json.loads(raw_state.decode("utf-8"))
            assert any(p["name"] == "brand_new_proj" for p in state_data.get("new_projects", []))

            # POST /api/projects/discover with index_now=true triggers incremental sync worker
            spawned: dict[str, object] = {}

            def _fake_spawn(self_h, mode="quick", project_names=None, task_name="", **kwargs):
                spawned["mode"] = mode
                spawned["project_names"] = project_names
                spawned["task_name"] = task_name
                return True

            with mock.patch.object(srv.RequestHandlerClass, "_spawn_sync_worker", _fake_spawn):
                st_disc, raw_disc = _http(
                    host,
                    port,
                    "POST",
                    "/api/projects/discover",
                    headers=auth_headers,
                    body=json.dumps({"index_now": True}).encode("utf-8"),
                )
            assert st_disc == 202
            disc_data = json.loads(raw_disc.decode("utf-8"))
            assert disc_data.get("ok") is True
            assert "brand_new_proj" in disc_data.get("indexed_targets", [])
            assert "existing_app" not in disc_data.get("indexed_targets", [])
            assert spawned.get("project_names") == ["brand_new_proj"]
    finally:
        _stop_server(srv, thread)


def test_doc_drift_guard_refuses_src_to_test(tmp_path: Path) -> None:
    proj = tmp_path / "demo_proj"
    (proj / ".agent").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / "tests" / "test_parsers.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (proj / ".agent" / "REPO_MAP.md").write_text("See `src/core/parsers.py`\n", encoding="utf-8")

    res = remediator._fix_doc_drift_ref(
        {
            "project_path": str(proj),
            "doc": "REPO_MAP.md",
            "missing": "src/core/parsers.py",
            "suggestion": "tests/test_parsers.py",
        },
        {},
        dry_run=False,
    )
    assert res["status"] == "manual_review"
    assert res["ok"] is False
    assert "`src/core/parsers.py`" in (proj / ".agent" / "REPO_MAP.md").read_text(encoding="utf-8")


def test_audit_log_propagates_header_timestamp_to_legacy_lines(tmp_path: Path) -> None:
    updates_log = tmp_path / "updates.log"
    cleanup_log = tmp_path / "cleanup.log"
    audit_jsonl = tmp_path / "app_audit.jsonl"
    updates_log.write_text(
        "=== 2026-12-30T11:22:33Z ===\n"
        "[OK] ruff (uv): updated 0.9.0 -> 0.9.1\n",
        encoding="utf-8",
    )
    cleanup_log.write_text("", encoding="utf-8")
    audit_jsonl.write_text("", encoding="utf-8")

    with mock.patch.object(audit_log, "UPDATER_LOG_PATH", updates_log), mock.patch.object(
        audit_log, "CLEANUP_LOG_PATH", cleanup_log
    ), mock.patch.object(audit_log, "APP_AUDIT_LOG_PATH", audit_jsonl):
        res = audit_log.query_audit_logs(include_legacy_logs=True)

    updater_entries = [e for e in res["entries"] if e["source"] == "updates.log"]
    assert updater_entries, "Expected legacy updates.log entries"
    assert updater_entries[0]["ts"] == "2026-12-30T11:22:33Z"


def test_structural_invariants_zero_cycles_and_no_monoliths() -> None:
    pkg_dir = REPO_ROOT / "agy_sync"
    py_files = sorted(pkg_dir.glob("*.py"))
    all_py = [REPO_ROOT / "agy_workspace_sync.py", *py_files]

    for p in all_py:
        lines = len(p.read_text(encoding="utf-8").splitlines())
        assert lines < 1500, f"Monolith violation: {p.name} has {lines} lines"

    graph: dict[str, set[str]] = {p.stem: set() for p in py_files}
    for p in py_files:
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                if node.module:
                    target = node.module.split(".")[0]
                    if target in graph:
                        graph[p.stem].add(target)
                else:
                    for alias in node.names:
                        if alias.name in graph:
                            graph[p.stem].add(alias.name)

    state: dict[str, int] = {}
    cycles: list[tuple[str, str]] = []

    def dfs(u: str) -> None:
        state[u] = 1
        for v in sorted(graph.get(u, ())):
            st = state.get(v, 0)
            if st == 1:
                cycles.append((u, v))
            elif st == 0:
                dfs(v)
        state[u] = 2

    for node_name in sorted(graph):
        if state.get(node_name, 0) == 0:
            dfs(node_name)

    assert not cycles, f"Import cycles detected: {cycles}"
