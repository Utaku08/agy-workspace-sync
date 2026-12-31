"""Tests for agy-workspace-sync v9.2.0: project_optimizer, git_publisher, web_routes_ext & invariants."""

from __future__ import annotations

import ast
import http.client
import json
import threading
from pathlib import Path
from unittest import mock

from agy_sync import audit_log, config, dashboard, git_publisher, project_optimizer, web_app

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes]:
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


def _opt_cfg() -> dict[str, object]:
    cfg = config.load_or_init_config([])
    cfg["opt_auto_generate_agents_md"] = True
    cfg["opt_mirror_agent_entrypoints"] = ["antigravity", "claude-code", "codex"]
    cfg["opt_hot_max_lines"] = 190
    cfg["opt_enabled_tools"] = ["graphify", "agy-fast", "context-mode", "unslop-anything", "ponytail"]
    cfg["opt_auto_exclude_git_info"] = True
    return cfg


def test_detect_project_stack_python_rust_node(tmp_path: Path) -> None:
    py_proj = tmp_path / "py_app"
    py_proj.mkdir()
    (py_proj / "pyproject.toml").write_text('[project]\nname = "py-app"\nversion = "0.1.0"\n', encoding="utf-8")
    (py_proj / "tests").mkdir()
    st_py = project_optimizer.detect_project_stack(py_proj)
    assert "python" in st_py["stacks"]

    rs_proj = tmp_path / "rs_app"
    rs_proj.mkdir()
    (rs_proj / "Cargo.toml").write_text('[package]\nname = "rs-app"\nversion = "0.1.0"\n', encoding="utf-8")
    st_rs = project_optimizer.detect_project_stack(rs_proj)
    assert "rust" in st_rs["stacks"]
    assert "CARGO_TARGET_DIR" in st_rs["cache_isolation"]["env"]

    js_proj = tmp_path / "js_app"
    js_proj.mkdir()
    (js_proj / "package.json").write_text('{"name": "js-app", "scripts": {"test": "node -e 1"}}', encoding="utf-8")
    (js_proj / "tsconfig.json").write_text("{}", encoding="utf-8")
    st_js = project_optimizer.detect_project_stack(js_proj)
    assert "node" in st_js["stacks"]
    assert any("tsc" in c for c in st_js["commands"]["node"])


def test_optimize_project_dry_run_apply_and_idempotence(tmp_path: Path) -> None:
    proj = tmp_path / "demo_py"
    proj.mkdir()
    (proj / ".git" / "info").mkdir(parents=True)
    (proj / ".git" / "info" / "exclude").write_text("# base\n", encoding="utf-8")
    (proj / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "1.0.0"\n', encoding="utf-8")
    cfg = _opt_cfg()

    res_dry = project_optimizer.optimize_project_for_ai(proj, cfg, dry_run=True)
    assert res_dry["ok"] is True
    assert res_dry["dry_run"] is True
    assert res_dry["applied_count"] == 0
    assert not (proj / "AGENTS.md").exists()
    assert not (proj / ".agent" / "RULES.md").exists()

    res_apply = project_optimizer.optimize_project_for_ai(proj, cfg, dry_run=False)
    assert res_apply["ok"] is True
    assert res_apply["applied_count"] > 0
    assert res_apply["hot_lines"] <= 190
    assert res_apply["hot_ok"] is True

    for rel in (
        "AGENTS.md",
        ".agent/RULES.md",
        ".agent/CONCEPT.md",
        ".agent/ACTIVE_PLAN.md",
        ".agent/TOOLING_BRIEF.md",
        "CLAUDE.md",
    ):
        assert (proj / rel).is_file(), f"Missing generated file: {rel}"

    excl = (proj / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert ".agent/" in excl and "graphify-out/" in excl

    # Idempotence: custom user lines outside AGY-AUTO markers must survive + .bak.<ts> created
    agents_p = proj / "AGENTS.md"
    custom_note = "USER_CUSTOM_MARKER_KEEP_ME_v92"
    orig_agents = agents_p.read_text(encoding="utf-8")
    mutated = f"{orig_agents}\n{custom_note}\n".replace("<!-- AGY-AUTO:END -->", "<!-- stale -->\n<!-- AGY-AUTO:END -->")
    agents_p.write_text(mutated, encoding="utf-8")

    res_re = project_optimizer.optimize_project_for_ai(proj, cfg, dry_run=False)
    assert res_re["ok"] is True
    updated_agents = agents_p.read_text(encoding="utf-8")
    assert custom_note in updated_agents
    assert "<!-- stale -->" not in updated_agents
    assert any(Path(b).name.startswith("AGENTS.md.bak.") for b in res_re["backups"])


def test_git_publisher_qa_builders_preflight_dry_run_and_ci_logs(tmp_path: Path) -> None:
    proj = tmp_path / "pub_proj"
    (proj / "scripts").mkdir(parents=True)
    (proj / "tests").mkdir(parents=True)
    (proj / ".gitignore").write_text("dist/\n.env\n.env.*\n*.log\n__pycache__/\n", encoding="utf-8")
    (proj / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (proj / "tests" / "test_ok.py").write_text("def test_ok() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (proj / "scripts" / "build_deb.py").write_text("# dummy builder\n", encoding="utf-8")
    (proj / "scripts" / "build_portable_linux.py").write_text("# dummy builder\n", encoding="utf-8")

    cfg = config.load_or_init_config([])

    # Builders discovery
    builders = git_publisher.detect_project_builders(proj)
    builder_ids = {b["id"] for b in builders}
    assert "deb" in builder_ids
    assert "portable_linux" in builder_ids

    # Clean QA pass
    qa_ok = git_publisher.run_project_qa(proj, cfg)
    assert qa_ok["ok"] is True

    # Syntax error causes QA fail
    (proj / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    qa_fail = git_publisher.run_project_qa(proj, cfg)
    assert qa_fail["ok"] is False
    (proj / "broken.py").unlink()

    # Preflight blocks on missing .gitignore
    gi_p = proj / ".gitignore"
    saved_gi = gi_p.read_text(encoding="utf-8")
    gi_p.write_text("*.pyc\n", encoding="utf-8")
    pre_gi = git_publisher.preflight_publish(proj, cfg)
    assert pre_gi["ready"] is False
    assert any(".gitignore" in b for b in pre_gi["blockers"])
    gi_p.write_text(saved_gi, encoding="utf-8")

    # Preflight blocks on PII/secret leak
    leak_p = proj / "leak.py"
    fake_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    leak_p.write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
    pre_pii = git_publisher.preflight_publish(proj, cfg)
    assert pre_pii["ready"] is False
    assert any("PII" in b or "secret" in b for b in pre_pii["blockers"])
    leak_p.unlink()

    # execute_publish dry_run=True mutates nothing and never invokes git push --force
    calls: list[list[str]] = []
    real_run_cmd = config.run_cmd

    def _spy_run_cmd(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
        calls.append(list(cmd))
        return real_run_cmd(cmd, **kwargs)

    with mock.patch.object(config, "run_cmd", side_effect=_spy_run_cmd):
        pub_dry = git_publisher.execute_publish(
            proj,
            {"tag": "v1.0.0", "visibility": "public", "commit_message": "feat: dry"},
            cfg,
            dry_run=True,
        )
    assert pub_dry["ok"] is True
    assert pub_dry["dry_run"] is True
    assert not (proj / ".git").exists()
    assert not any("push" in c and "--force" in c for c in calls)

    # fetch_ci_failed_logs redacts secrets and records audit event
    def _mock_gh(cmd: list[str], **kwargs: object) -> tuple[int, str, str]:
        if "view" in cmd:
            return 0, f"ERROR token={fake_tok}\nTraceback line 1\n", ""
        return 0, "[]", ""

    with (
        mock.patch("shutil.which", return_value="/usr/bin/gh"),
        mock.patch.object(config, "run_cmd", side_effect=_mock_gh),
        mock.patch.object(git_publisher, "record_audit_event") as spy_audit,
    ):
        ci_res = git_publisher.fetch_ci_failed_logs(proj, run_id="123456")
    assert ci_res["ok"] is True
    log_path = Path(ci_res["log_path"])
    assert log_path.is_file()
    log_txt = log_path.read_text(encoding="utf-8")
    assert fake_tok not in log_txt
    assert spy_audit.called
    assert spy_audit.call_args.kwargs.get("code") == "CI_FAIL"


def test_web_routes_ext_security_config_validation_and_html_invariants(tmp_path: Path) -> None:
    srv, thread, host, port, token = _start_server()
    try:
        origin = f"http://127.0.0.1:{port}"
        auth_headers = {
            "Content-Type": "application/json",
            "Origin": origin,
            "X-Agy-Token": token,
        }

        # Missing/bad token -> 401/403
        st, _ = _http(
            host,
            port,
            "POST",
            "/api/project/optimize",
            headers={"Content-Type": "application/json", "Origin": origin},
            body=json.dumps({"project": "agy-workspace-sync", "dry_run": True}).encode("utf-8"),
        )
        assert st in (401, 403)

        st, _ = _http(
            host,
            port,
            "POST",
            "/api/project/optimize",
            headers={"Content-Type": "application/json", "Origin": origin, "X-Agy-Token": "wrong-token"},
            body=json.dumps({"project": "agy-workspace-sync", "dry_run": True}).encode("utf-8"),
        )
        assert st in (401, 403)

        # Bad Origin -> 403
        st, _ = _http(
            host,
            port,
            "POST",
            "/api/project/optimize",
            headers={"Content-Type": "application/json", "Origin": "https://evil.example", "X-Agy-Token": token},
            body=json.dumps({"project": "agy-workspace-sync", "dry_run": True}).encode("utf-8"),
        )
        assert st == 403

        # Path traversal rejected
        st, _ = _http(
            host,
            port,
            "POST",
            "/api/project/optimize",
            headers=auth_headers,
            body=json.dumps({"project": "../evil", "dry_run": True}).encode("utf-8"),
        )
        assert st in (400, 422)

        st, _ = _http(
            host,
            port,
            "GET",
            "/api/publish/status?project=../evil",
            headers={"X-Agy-Token": token},
        )
        assert st in (400, 422)

        # POST /api/config rejects invalid Cat 9/10 fields & unknown secret fields
        for bad_payload in (
            {"github_default_visibility": "secret_mode"},
            {"gpg_key_id": "invalid!key;rm -rf /"},
            {"github_token": "ghp_should_be_rejected"},
        ):
            st, _ = _http(
                host,
                port,
                "POST",
                "/api/config",
                headers=auth_headers,
                body=json.dumps(bad_payload).encode("utf-8"),
            )
            assert st == 400, f"Expected 400 for {bad_payload}, got {st}"
    finally:
        _stop_server(srv, thread)

    # Rendered HTML invariants
    out_html = tmp_path / "dash_v92.html"
    results = [
        {
            "name": "demo",
            "project": "demo",
            "path": str(tmp_path),
            "code_files": 12,
            "todos": 0,
            "issues": [],
            "graphify_ok": True,
            "graphify_status": "OK",
            "ui_score": 95,
        }
    ]
    dashboard.write_html_dashboard(
        results, {"tools": [], "updates_available": 0}, 95, out_path=out_html, live_mode=True
    )
    html_txt = out_html.read_text(encoding="utf-8")
    assert 'id="publish"' in html_txt or 'href="#publish"' in html_txt
    assert "Optimiser pour Codeurs IA" in html_txt
    assert len(config.SETTINGS_SECTIONS) == 10
    assert "style=" not in html_txt
    assert "onclick=" not in html_txt
    assert "innerHTML" not in html_txt


def test_structural_invariants_zero_cycles_and_no_monoliths() -> None:
    pkg_dir = REPO_ROOT / "agy_sync"
    py_files = sorted(pkg_dir.glob("*.py"))
    assert py_files

    # File length invariant (< 1500 lines)
    for path in py_files:
        line_count = len(path.read_text(encoding="utf-8").splitlines())
        assert line_count < 1500, f"Monolith violation: {path.name} has {line_count} lines"

    # AST import cycle invariant (0 cycles)
    graph: dict[str, set[str]] = {}
    for path in py_files:
        mod = path.stem
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                target = node.module.split(".")[0]
                if target != mod and (pkg_dir / f"{target}.py").is_file():
                    deps.add(target)
        graph[mod] = deps

    visiting: set[str] = set()
    visited: set[str] = set()

    def _dfs(node: str, stack: list[str]) -> None:
        if node in visiting:
            cycle = " -> ".join(stack[stack.index(node) :] + [node])
            raise AssertionError(f"AST import cycle detected: {cycle}")
        if node in visited:
            return
        visiting.add(node)
        for dep in graph.get(node, ()):
            _dfs(dep, stack + [dep])
        visiting.remove(node)
        visited.add(node)

    for mod in sorted(graph):
        _dfs(mod, [mod])
