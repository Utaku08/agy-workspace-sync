"""agy_sync.web_routes_ext — Dedicated v9.2 localhost API handlers (optimizer, QA, publish)."""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from .agent_discovery import discover_agent_marked_repos
from .audit_log import record_audit_event
from .config import CONFIG_MOD as _cfg
from .credentials_bridge import discover_credentials
from .git_publisher import (
    _collect_release_artifacts,
    detect_project_builders,
    execute_publish,
    fetch_ci_failed_logs,
    preflight_publish,
    run_project_build,
    run_project_qa,
)
from .project_optimizer import optimize_project_for_ai
from .release_hygiene import (
    audit_built_artifacts_hygiene,
    audit_source_and_staged_hygiene,
)
from .security import redact_secrets

_MAX_NAME_LEN = 128
_MAX_TARGETS = 16


def _is_safe_name(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or len(s) > _MAX_NAME_LEN or "\x00" in s or "/" in s or "\\" in s or ".." in s:
        return None
    return s


def _resolve_known_project(raw_name: Any) -> tuple[Path | None, str | None, int]:
    name = _is_safe_name(raw_name)
    if name is None:
        return None, "Invalid project name", 422

    cfg = _cfg.load_or_init_config([])
    candidates: dict[str, Path] = {}

    report = _cfg.load_report_json(_cfg.REPORT_JSON)
    for item in report.get("projects") or []:
        if isinstance(item, dict) and item.get("name") and item.get("path"):
            p = Path(str(item["path"])).expanduser().resolve(strict=False)
            candidates[str(item["name"])] = p

    roots = cfg.get("project_roots") if isinstance(cfg.get("project_roots"), list) else []
    for repo in discover_agent_marked_repos(roots):
        rp = repo.get("path")
        rn = repo.get("name")
        if rn and rp and str(rn) not in candidates:
            candidates[str(rn)] = Path(str(rp)).expanduser().resolve(strict=False)

    app_root = Path(_cfg.APP_ROOT).resolve(strict=False)
    if app_root.name not in candidates and app_root.is_dir():
        candidates[app_root.name] = app_root

    target = candidates.get(name)
    if target is None or not target.is_dir():
        return None, f"Unknown or missing project: {name}", 404
    return target, None, 200


def _publish_sse(server: Any, payload: dict[str, Any]) -> None:
    broker = getattr(server, "sse_broker", None)
    if broker is not None:
        try:
            broker.publish(payload)
        except Exception:
            pass


def _spawn_worker(
    server: Any,
    task_name: str,
    project_name: str,
    fn: Any,
) -> tuple[int, dict[str, Any]]:
    if not server.try_claim_task(task_name):
        return 409, {"ok": False, "error": "Another background task is already running", "code": "CONFLICT"}

    t0 = time.monotonic()

    def _progress(step: str, msg: str) -> None:
        _publish_sse(
            server,
            {
                "type": "progress",
                "status": "running",
                "task": task_name,
                "project": project_name,
                "step": step,
                "progress": 50,
                "elapsed_s": round(time.monotonic() - t0, 1),
                "message": redact_secrets(f"[{project_name}] {msg}"),
                "done": False,
            },
        )

    def _runner() -> None:
        try:
            _publish_sse(
                server,
                {
                    "type": "progress",
                    "status": "running",
                    "task": task_name,
                    "project": project_name,
                    "progress": 5,
                    "elapsed_s": 0.0,
                    "message": f"{task_name} started for {project_name}",
                    "done": False,
                },
            )
            res = fn(_progress)
            ok = bool(res.get("ok")) if isinstance(res, dict) else False
            detail = redact_secrets(str((res or {}).get("error") or ("OK" if ok else "failed")))
            record_audit_event(
                "INFO" if ok else "WARN",
                "web_routes_ext",
                f"{task_name} {'done' if ok else 'failed'} ({project_name})",
                detail=detail,
                project=project_name,
                code=f"{task_name.upper()}_{'OK' if ok else 'FAIL'}",
            )
            _publish_sse(
                server,
                {
                    "type": "done" if ok else "error",
                    "status": "done" if ok else "error",
                    "task": task_name,
                    "project": project_name,
                    "progress": 100,
                    "elapsed_s": round(time.monotonic() - t0, 2),
                    "message": f"{task_name} ({project_name}): {detail}",
                    "result": res,
                    "done": True,
                },
            )
        except Exception as exc:
            err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")
            record_audit_event(
                "ERROR",
                "web_routes_ext",
                f"{task_name} crashed ({project_name})",
                project=project_name,
                code=f"{task_name.upper()}_ERROR",
                exc=exc,
            )
            _publish_sse(
                server,
                {
                    "type": "error",
                    "status": "error",
                    "task": task_name,
                    "project": project_name,
                    "progress": 0,
                    "message": err_msg,
                    "done": True,
                },
            )
        finally:
            server.release_task()

    threading.Thread(target=_runner, name=f"agy-{task_name}", daemon=True).start()
    return 202, {
        "ok": True,
        "status": "started",
        "task": task_name,
        "project": project_name,
        "message": f"{task_name} started for {project_name}",
    }


def handle_project_optimize(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/project/optimize — Non-destructive token-optimization docs & excludes."""
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    cfg = _cfg.load_or_init_config([])
    dry_run = bool(payload.get("dry_run", True))
    res = optimize_project_for_ai(proj, cfg, dry_run=dry_run)
    status = 200 if res.get("ok") else (409 if res.get("error") == "WorkspaceLock busy" else 500)
    return status, res


def handle_project_qa(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/project/qa — Run stack-aware T0 QA gates with SSE progress."""
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    cfg = _cfg.load_or_init_config([])
    if bool(payload.get("sync", False)):
        res = run_project_qa(proj, cfg)
        return 200, res
    return _spawn_worker(
        server,
        "project_qa",
        proj.name,
        lambda cb: run_project_qa(proj, cfg, progress_cb=cb),
    )


def handle_publish_status(server: Any, project_name: str) -> tuple[int, dict[str, Any]]:
    """GET /api/publish/status?project=... — Read-only preflight, builders & gh auth status."""
    proj, err, code = _resolve_known_project(project_name)
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    cfg = _cfg.load_or_init_config([])
    pre = preflight_publish(proj, cfg)
    builders = pre.get("builders") if isinstance(pre.get("builders"), list) else detect_project_builders(proj)
    return 200, {
        "ok": True,
        "project": proj.name,
        "project_path": str(proj),
        "preflight": pre,
        "builders": builders,
        "gh_ready": bool(pre.get("gh_ready", False)),
        "gpg_ready": bool(pre.get("gpg_ready", False)),
        "suggested_tag": str(pre.get("suggested_tag") or ""),
    }


def handle_publish_build(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/publish/build — Build allowlisted dist targets under WorkspaceLock."""
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, list) or not all(isinstance(t, str) for t in raw_targets):
        return 422, {"ok": False, "error": "targets must be a list of strings", "code": "VALIDATION_ERROR"}
    targets = [t.strip() for t in raw_targets if t.strip()][:_MAX_TARGETS]
    if not targets:
        return 422, {"ok": False, "error": "targets must not be empty", "code": "VALIDATION_ERROR"}
    cfg = _cfg.load_or_init_config([])
    dry_run = bool(payload.get("dry_run", True))
    if dry_run:
        res = run_project_build(proj, targets, dry_run=True, cfg=cfg)
        return (200 if res.get("ok") else 422), res
    return _spawn_worker(
        server,
        "publish_build",
        proj.name,
        lambda cb: run_project_build(proj, targets, dry_run=False, progress_cb=cb, cfg=cfg),
    )


def handle_publish_run(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/publish/run — Safe, idempotent Git/GitHub release publisher."""
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    cfg = dict(_cfg.load_or_init_config([]))
    if "watch_ci" in payload:
        cfg["release_watch_ci"] = bool(payload.get("watch_ci"))
    if "update_meta" in payload:
        cfg["release_update_repo_meta"] = bool(payload.get("update_meta"))
    raw_topics = payload.get("topics")
    topics = [t.strip() for t in raw_topics if isinstance(t, str) and t.strip()][:20] if isinstance(raw_topics, list) else []
    params: dict[str, Any] = {
        "commit_message": str(payload.get("commit_msg") or payload.get("commit_message") or "").strip(),
        "tag": str(payload.get("tag") or "").strip(),
        "visibility": str(payload.get("visibility") or cfg.get("github_default_visibility") or "public").strip().lower(),
        "description": str(payload.get("description") or "").strip()[:300],
        "topics": topics,
    }
    if payload.get("run_qa"):
        params["run_qa"] = True
    dry_run = bool(payload.get("dry_run", True))
    if dry_run:
        res = execute_publish(proj, params, cfg, dry_run=True)
        return (200 if res.get("ok") else 422), res
    return _spawn_worker(
        server,
        "publish_run",
        proj.name,
        lambda cb: execute_publish(proj, params, cfg, dry_run=False, progress_cb=cb),
    )


def handle_publish_ci_logs(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/publish/ci-logs — Fetch redacted failed CI logs to .agent/reports/ci_fail.log."""
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    run_id = str(payload.get("run_id") or "").strip()
    res = fetch_ci_failed_logs(proj, run_id=run_id)
    return (200 if res.get("ok") else 422), res


def handle_credentials_get(server: Any, *, probe_network: bool = False) -> tuple[int, dict[str, Any]]:
    """GET /api/credentials?probe=0|1 — Strictly masked credential inventory (never raw tokens)."""
    _ = server
    cfg = _cfg.load_or_init_config([])
    data = discover_credentials(cfg, probe_network=bool(probe_network))
    return 200, {"ok": True, **data}


def handle_publish_hygiene(server: Any, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/publish/hygiene — Full source & built artifact hygiene breakdown."""
    _ = server
    proj, err, code = _resolve_known_project(payload.get("project"))
    if proj is None:
        return code, {"ok": False, "error": err, "code": "VALIDATION_ERROR" if code == 422 else "NOT_FOUND"}
    cfg = _cfg.load_or_init_config([])
    src_res = audit_source_and_staged_hygiene(proj, cfg)
    artifacts = _collect_release_artifacts(proj)
    art_res = audit_built_artifacts_hygiene(proj, artifacts, cfg)
    return 200, {
        "ok": bool(src_res.get("ok", False)) and bool(art_res.get("ok", False)),
        "project": proj.name,
        "source": src_res,
        "artifacts": art_res,
    }
