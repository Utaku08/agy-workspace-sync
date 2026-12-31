"""agy_sync.web_app — Stdlib-only hardened localhost HTTP + SSE web app server."""
from __future__ import annotations

import hmac
import http.cookies
import http.server
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .agent_discovery import audit_install_parity, discover_coding_agents, discover_installed_plugins_and_skills
from .audit_log import clear_audit_logs, export_audit_logs, query_audit_logs, record_audit_event
from .cleaner import TIER_REVIEW, TIER_SAFE, TIER_SYSTEM_RO, CleanupItem, execute_cleanup, scan_cleanup_targets
from .config import (
    APP_AUDIT_LOG_PATH, APP_ROOT, CONFIG_PATH, PORTABLE_MODE, REPORT_JSON, VERSION, WorkspaceLock,
    atomic_write, capture_atomic_write, load_or_init_config, load_report_json, reset_config_to_defaults, update_config_validated,
)
from .dashboard import write_html_dashboard
from .menu import execute_sync_run, execute_toolchain_only_run
from .menu_views import _make_base_ns
from .platform_compat import IS_MACOS, IS_WINDOWS
from .radar import discover_github_recommendations, extract_workspace_profile, translate_radar_descriptions_fr
from .radar_installer import inspect_radar_install_plan, install_radar_tool
from .remediator import execute_remediation, list_available_remediations
from .scanner import detect_unindexed_projects
from .security import atomic_backup_file, audit_mcp_configs, redact_secrets
from .telemetry_agy import collect_antigravity_telemetry
from .web_lifecycle import (
    AUTO_SHUTDOWN_BYE_GRACE_S, AUTO_SHUTDOWN_NO_CLIENT_TIMEOUT_S, AUTO_SHUTDOWN_SSE_GRACE_S,
    SSE_KEEPALIVE_S, AutoShutdownController, SSEBroker, WebInstanceRegistry,
    launch_browser as _launch_browser, pump_sse_stream, resolve_auto_shutdown as _resolve_auto_shutdown, shutdown_signal_guard,
)
from .web_routes_ext import (
    handle_credentials_get as _ext_credentials_get,
    handle_project_optimize as _ext_project_optimize,
    handle_project_qa as _ext_project_qa,
    handle_publish_build as _ext_publish_build,
    handle_publish_ci_logs as _ext_publish_ci_logs,
    handle_publish_hygiene as _ext_publish_hygiene,
    handle_publish_run as _ext_publish_run,
    handle_publish_status as _ext_publish_status,
)

MAX_BODY_BYTES = 64 * 1024
MAX_CLEAN_IDS = 200
_SYNC_MODES = frozenset({"quick", "forensic", "force"})
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
)


def _token_matches(provided: str | None, expected: str) -> bool:
    if not provided or not expected or not isinstance(provided, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _is_valid_slug(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    slug = raw.strip()
    return slug if _REPO_SLUG_RE.match(slug) else None


def _os_name() -> str:
    if IS_WINDOWS:
        return "windows"
    if IS_MACOS:
        return "macos"
    return "linux"


def _serialize_cleanup_item(item: CleanupItem) -> dict[str, Any]:
    first_path = str(item.paths[0]) if item.paths else item.label
    return {
        "id": item.id, "tier": item.tier, "safety": item.tier, "category": item.category,
        "name": item.label, "label": item.label, "path": first_path, "paths": [str(p) for p in item.paths],
        "size_bytes": item.size_bytes, "size_mb": round(item.size_bytes / (1024.0 * 1024.0), 1),
        "item_count": item.item_count, "selected_by_default": item.selected_by_default,
        "busy": item.busy, "busy_reason": item.busy_reason, "copy_paste_cmd": item.copy_paste_cmd, "note": item.note,
    }


def _load_report_parts() -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any], int | None]:
    report = load_report_json(REPORT_JSON)
    if not isinstance(report, dict) or not report:
        return {}, [], {}, None
    projects = report.get("projects") if isinstance(report.get("projects"), list) else []
    toolchain = report.get("toolchain") if isinstance(report.get("toolchain"), dict) else {}
    raw_hs = report.get("health_score")
    health_score = int(raw_hs) if isinstance(raw_hs, (int, float)) and not isinstance(raw_hs, bool) else None
    return report, projects, toolchain, health_score


def _persist_report_radar(radar_payload: dict[str, Any]) -> None:
    report = load_report_json(REPORT_JSON)
    if not isinstance(report, dict) or not report:
        return
    tc = report.setdefault("toolchain", {})
    if isinstance(tc, dict):
        tc["radar"] = radar_payload
        atomic_write(REPORT_JSON, json.dumps(report, indent=2, ensure_ascii=False) + "\n", private=True)


def _prune_report_radar_repo(slug_low: str) -> None:
    report = load_report_json(REPORT_JSON)
    if not isinstance(report, dict) or not report:
        return
    tc = report.get("toolchain")
    radar = tc.get("radar") if isinstance(tc, dict) else None
    recs = radar.get("recommendations") if isinstance(radar, dict) else None
    if not isinstance(recs, list):
        return
    filtered = [
        r
        for r in recs
        if str((r or {}).get("full_name") or (r or {}).get("repo") or "").strip().lower() != slug_low
    ]
    if len(filtered) != len(recs):
        radar["recommendations"] = filtered
        radar["recommendations_count"] = len(filtered)
        atomic_write(REPORT_JSON, json.dumps(report, indent=2, ensure_ascii=False) + "\n", private=True)


def _mark_report_radar_installed(slug: str, res: dict[str, Any]) -> None:
    report = load_report_json(REPORT_JSON)
    if not isinstance(report, dict) or not report:
        return
    tc = report.get("toolchain")
    radar = tc.get("radar") if isinstance(tc, dict) else None
    recs = radar.get("recommendations") if isinstance(radar, dict) else None
    if not isinstance(recs, list):
        return
    slug_low = slug.strip().lower()
    changed = False
    for r in recs:
        if isinstance(r, dict) and str(r.get("full_name") or r.get("repo") or "").strip().lower() == slug_low:
            r["installed"] = True
            r["installed_version"] = res.get("version")
            r["verified_path"] = res.get("verified_path")
            r["installed_agents"] = list(res.get("installed_agents") or ["antigravity"])
            changed = True
    if changed:
        atomic_write(REPORT_JSON, json.dumps(report, indent=2, ensure_ascii=False) + "\n", private=True)


class AgyWebServer(http.server.ThreadingHTTPServer):
    """Loopback-only threaded HTTP server backing the live M3 Control Center."""

    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 32

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        open_browser: bool = True,
        app_window: bool = False,
        auto_shutdown: bool = True,
        shutdown_grace_s: float | None = None,
        no_client_timeout_s: float | None = None,
    ) -> None:
        self.api_token = secrets.token_urlsafe(32)
        self.sse_broker = SSEBroker()
        self.stop_event = threading.Event()
        self.open_browser = open_browser
        self.app_window = app_window
        self.auto_shutdown = bool(auto_shutdown)
        self.bye_grace_s = max(0.05, float(shutdown_grace_s)) if shutdown_grace_s is not None else AUTO_SHUTDOWN_BYE_GRACE_S
        self.sse_grace_s = max(0.05, float(shutdown_grace_s)) if shutdown_grace_s is not None else AUTO_SHUTDOWN_SSE_GRACE_S
        self._state_lock = threading.Lock()
        self._worker_lock = threading.Lock()
        self._active_task: str | None = None
        self._cancel_event: threading.Event | None = None
        self._clean_cache: dict[str, CleanupItem] = {}
        self._radar_plans: dict[str, dict[str, Any]] = {}
        self.auto_shutdown_ctrl = AutoShutdownController(
            enabled=self.auto_shutdown,
            has_active_clients=lambda: self.sse_broker.active_count() > 0,
            has_active_task=lambda: self.get_active_task() is not None,
            is_stopping=self.stop_event.is_set,
            on_shutdown=self.request_shutdown,
            bye_grace_s=self.bye_grace_s,
            sse_grace_s=self.sse_grace_s,
            no_client_timeout_s=no_client_timeout_s,
        )
        super().__init__(server_address, _AgyRequestHandler)
        self.bound_port: int = int(self.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.bound_port}"
        self.allowed_hosts = frozenset({f"127.0.0.1:{self.bound_port}", f"localhost:{self.bound_port}"})
        self.allowed_origins = frozenset(
            {f"http://127.0.0.1:{self.bound_port}", f"http://localhost:{self.bound_port}"}
        )

    def get_active_task(self) -> str | None:
        with self._worker_lock:
            return self._active_task

    def try_claim_task(self, name: str) -> bool:
        with self._worker_lock:
            if self._active_task is not None:
                return False
            self._active_task = name
            return True

    def release_task(self) -> None:
        with self._worker_lock:
            self._active_task = None
            self._cancel_event = None
        self.auto_shutdown_ctrl.on_task_released()

    def set_cancel_event(self, ev: threading.Event | None) -> None:
        with self._worker_lock:
            self._cancel_event = ev

    def cancel_active_task(self) -> bool:
        with self._worker_lock:
            ev = self._cancel_event
            if ev is not None:
                ev.set()
                return True
            return False

    def cancel_auto_shutdown(self) -> None:
        self.auto_shutdown_ctrl.cancel()

    def schedule_auto_shutdown(self, delay_s: float, *, reason: str = "idle") -> bool:
        return self.auto_shutdown_ctrl.schedule(delay_s, reason=reason)

    def request_shutdown(self) -> None:
        self.cancel_auto_shutdown()
        if self.stop_event.is_set():
            return
        self.stop_event.set()
        self.sse_broker.close_all()
        threading.Thread(target=self.shutdown, name="agy-web-shutdown", daemon=True).start()


class _AgyRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgyLocal"
    sys_version = ""

    @property
    def app(self) -> AgyWebServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_security_headers(self) -> None:
        for key, val in _SECURITY_HEADERS:
            self.send_header(key, val)

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self._send_security_headers()
        for key, val in extra_headers or ():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _send_error_json(self, status: int, message: str, code: str) -> None:
        safe_msg = redact_secrets(message)
        lvl = "ERROR" if status >= 500 else "WARN"
        if code not in {"NOT_FOUND"}:
            record_audit_event(lvl, "web_app", safe_msg, detail=f"http_status={status}", code=code)
        self._send_json(status, {"ok": False, "error": safe_msg, "code": code})

    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self.app.allowed_hosts:
            self._send_error_json(403, "Forbidden host", "FORBIDDEN_HOST")
            return False
        return True

    def _check_post_origin(self, *, allow_null_origin: bool = False) -> bool:
        sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch and sec_fetch not in {"same-origin", "none"}:
            self._send_error_json(403, "Cross-site request blocked", "FORBIDDEN_ORIGIN")
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            if allow_null_origin and origin == "null":
                pass
            elif origin not in self.app.allowed_origins:
                self._send_error_json(403, "Forbidden origin", "FORBIDDEN_ORIGIN")
                return False
            else:
                return True
        referer = (self.headers.get("Referer") or "").strip()
        if referer:
            parsed = urlsplit(referer)
            ref_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
            if ref_origin not in self.app.allowed_origins:
                self._send_error_json(403, "Forbidden referer", "FORBIDDEN_ORIGIN")
                return False
        return True

    def _check_api_token(
        self,
        *,
        allow_query_or_cookie: bool = False,
        allow_query: bool = False,
        query: dict[str, list[str]] | None = None,
    ) -> bool:
        expected = self.app.api_token
        header_tok = self.headers.get("X-Agy-Token")
        if _token_matches(header_tok, expected):
            return True
        if allow_query or allow_query_or_cookie:
            q_tok = (query or {}).get("token", [None])[0]
            if _token_matches(q_tok, expected):
                return True
        if allow_query_or_cookie:
            raw_cookie = self.headers.get("Cookie")
            if raw_cookie:
                jar = http.cookies.SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except http.cookies.CookieError:
                    pass
                morsel = jar.get("agy_token")
                if morsel is not None and _token_matches(morsel.value, expected):
                    return True
        self._send_error_json(401, "Unauthorized", "UNAUTHORIZED")
        return False

    def _read_json_body(self) -> tuple[dict[str, Any] | None, bool]:
        if self.headers.get("Transfer-Encoding"):
            self._send_error_json(400, "Transfer-Encoding not supported", "UNSUPPORTED_TRANSFER_ENCODING")
            return None, False
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_error_json(400, "Invalid Content-Length", "INVALID_CONTENT_LENGTH")
            return None, False
        if length < 0:
            self._send_error_json(400, "Invalid Content-Length", "INVALID_CONTENT_LENGTH")
            return None, False
        if length > MAX_BODY_BYTES:
            self._send_error_json(413, "Request body exceeds 64 KiB", "PAYLOAD_TOO_LARGE")
            return None, False
        if length == 0:
            return {}, True
        raw = self.rfile.read(length)
        if len(raw) != length:
            self._send_error_json(400, "Incomplete request body", "INVALID_JSON")
            return None, False
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_error_json(400, "Invalid JSON payload", "INVALID_JSON")
            return None, False
        if not isinstance(parsed, dict):
            self._send_error_json(400, "JSON body must be an object", "INVALID_JSON")
            return None, False
        return parsed, True

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urlsplit(self.path)
        route = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=False)
        if route == "/":
            self._handle_index()
            return
        if route == "/api/events":
            if self._check_api_token(allow_query_or_cookie=True, query=query):
                self._handle_events(query)
            return
        get_routes = {
            "/api/state": self._handle_state,
            "/api/telemetry": self._handle_telemetry_get,
            "/api/clean/scan": self._handle_clean_scan,
            "/api/config": self._handle_config_get,
            "/api/config/export": self._handle_config_export,
            "/api/logs": lambda: self._handle_logs_get(query),
            "/api/remediations": self._handle_remediations_get,
            "/api/agents": self._handle_agents_get,
            "/api/credentials": lambda: self._send_json(*_ext_credentials_get(self.app, probe_network=(query.get("probe") or ["0"])[0] == "1")),
            "/api/publish/status": lambda: self._send_json(*_ext_publish_status(self.app, (query.get("project") or [""])[0])),
        }
        handler = get_routes.get(route)
        if handler is None:
            self._send_error_json(404, "Not found", "NOT_FOUND")
        elif self._check_api_token():
            handler()

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urlsplit(self.path)
        route = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=False)
        if route == "/api/client/bye":
            if not self._check_api_token(allow_query=True, query=query):
                return
            if not self._check_post_origin(allow_null_origin=True):
                return
            body, ok = self._read_json_body()
            if ok and body is not None:
                self._handle_client_bye(body, query)
            return
        if not self._check_post_origin() or not self._check_api_token():
            return
        routes = {
            "/api/sync": self._handle_sync,
            "/api/sync/cancel": self._handle_sync_cancel,
            "/api/projects/discover": self._handle_projects_discover,
            "/api/config": self._handle_config_post,
            "/api/config/reset": self._handle_config_reset,
            "/api/clean/run": self._handle_clean_run,
            "/api/radar/refresh": self._handle_radar_refresh,
            "/api/radar/ignore": self._handle_radar_ignore,
            "/api/radar/plan": self._handle_radar_plan,
            "/api/radar/install": self._handle_radar_install,
            "/api/radar/quick-install": self._handle_radar_quick_install,
            "/api/parity/sync": self._handle_parity_sync,
            "/api/updates": self._handle_updates,
            "/api/mcp/repair": self._handle_mcp_repair,
            "/api/logs/export": self._handle_logs_export,
            "/api/logs/clear": self._handle_logs_clear,
            "/api/remediate": self._handle_remediate,
            "/api/project/optimize": lambda b: self._send_json(*_ext_project_optimize(self.app, b)),
            "/api/project/qa": lambda b: self._send_json(*_ext_project_qa(self.app, b)),
            "/api/publish/build": lambda b: self._send_json(*_ext_publish_build(self.app, b)),
            "/api/publish/hygiene": lambda b: self._send_json(*_ext_publish_hygiene(self.app, b)),
            "/api/publish/run": lambda b: self._send_json(*_ext_publish_run(self.app, b)),
            "/api/publish/ci-logs": lambda b: self._send_json(*_ext_publish_ci_logs(self.app, b)),
            "/api/shutdown": self._handle_shutdown,
        }
        handler = routes.get(route)
        if handler is None:
            self._send_error_json(404, "Not found", "NOT_FOUND")
            return
        body, ok = self._read_json_body()
        if ok and body is not None:
            handler(body)

    def _handle_index(self) -> None:
        _, projects, toolchain, health_score = _load_report_parts()
        with capture_atomic_write() as captured:
            write_html_dashboard(
                projects,
                toolchain,
                health_score,
                out_path=Path("memory://dashboard.html"),
                dry_run=False,
                live_mode=True,
                api_token=self.app.api_token,
            )
        html_bytes = (captured[-1] if captured else "").encode("utf-8")
        cookie = f"agy_token={self.app.api_token}; HttpOnly; SameSite=Strict; Path=/api/events"
        self._send_bytes(
            200,
            "text/html; charset=utf-8",
            html_bytes,
            extra_headers=[("Set-Cookie", cookie)],
        )

    def _handle_state(self) -> None:
        report, projects, toolchain, health_score = _load_report_parts()
        active = self.app.get_active_task()
        try:
            cfg = load_or_init_config([])
            known = {str(p.get("path") or "") for p in projects if isinstance(p, dict) and p.get("path")}
            new_projects = detect_unindexed_projects(cfg, known) if bool(cfg.get("new_project_watch", True)) else []
        except Exception:
            new_projects = []
        self._send_json(200, {
            "ok": True, "has_report": bool(report), "version": VERSION, "portable": PORTABLE_MODE,
            "os": _os_name(), "busy": active is not None, "active_task": active,
            "health_score": health_score, "generated_at": report.get("generated_at") if report else None,
            "projects": projects, "toolchain": toolchain, "report": report, "new_projects": new_projects,
        })

    def _handle_telemetry_get(self) -> None:
        _, projects, toolchain, _ = _load_report_parts()
        cfg = load_or_init_config([])
        agents_info = toolchain.get("agents_discovery") if isinstance(toolchain.get("agents_discovery"), dict) else None
        mcp_audit = toolchain.get("mcp_audit") if isinstance(toolchain.get("mcp_audit"), dict) and toolchain.get("mcp_audit") else audit_mcp_configs()
        tel = collect_antigravity_telemetry(projects, agents_info, mcp_audit, cfg)
        self._send_json(200, {"ok": True, "version": VERSION, "telemetry": tel, **tel})

    def _handle_events(self, query: dict[str, list[str]] | None = None) -> None:
        client_id = ((query or {}).get("client_id") or [""])[0]
        q = self.app.sse_broker.subscribe(client_id)
        if q is None:
            self._send_error_json(429, "Too many SSE subscribers", "TOO_MANY_STREAMS")
            return
        self.app.cancel_auto_shutdown()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self._send_security_headers()
            self.end_headers()
            pump_sse_stream(q, self.connection, self.wfile, self.app.stop_event, keepalive_s=SSE_KEEPALIVE_S)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            remaining = self.app.sse_broker.unsubscribe(q)
            if not self.app.stop_event.is_set() and self.app.auto_shutdown and self.app.sse_broker.has_seen_client and remaining == 0:
                self.app.auto_shutdown_ctrl.schedule_sse_disconnect()

    def _handle_config_get(self) -> None:
        try:
            cfg = load_or_init_config([])
        except Exception as exc:
            self._send_error_json(500, f"Config load failed: {type(exc).__name__}", "CONFIG_ERROR")
            return
        self._send_json(200, {
            "ok": True, "version": VERSION, "portable": PORTABLE_MODE,
            "config_path": redact_secrets(str(CONFIG_PATH)), "config": _redact_config_obj(cfg),
        })

    def _handle_config_post(self, body: dict[str, Any]) -> None:
        patch = body.get("config") if isinstance(body.get("config"), dict) else body
        if not isinstance(patch, dict) or not patch:
            self._send_error_json(400, "Configuration patch must be a non-empty JSON object", "VALIDATION_ERROR")
            return
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            try:
                updated, errors = update_config_validated(patch)
            except Exception as exc:
                self._send_error_json(500, f"Config save failed: {type(exc).__name__}", "CONFIG_ERROR")
                return
        if errors:
            self._send_json(400, {
                "ok": False, "error": redact_secrets("; ".join(errors)),
                "errors": [redact_secrets(e) for e in errors], "code": "VALIDATION_ERROR",
            })
            return
        self._send_json(200, {
            "ok": True, "message": "Paramètres enregistrés.", "portable": PORTABLE_MODE,
            "config_path": redact_secrets(str(CONFIG_PATH)), "config": _redact_config_obj(updated),
        })
        record_audit_event("INFO", "web_app", "Config updated", detail=f"keys={','.join(sorted(patch))}", code="CONFIG_SAVE")

    def _handle_config_reset(self, body: dict[str, Any]) -> None:
        raw_sec = body.get("section")
        section: str | None = None
        if raw_sec is not None and str(raw_sec).strip():
            section = str(raw_sec).strip().lower()
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            try:
                updated, errors = reset_config_to_defaults(section)
            except Exception as exc:
                self._send_error_json(500, f"Config reset failed: {type(exc).__name__}", "CONFIG_ERROR")
                return
        if errors:
            self._send_json(400, {
                "ok": False, "error": redact_secrets("; ".join(errors)),
                "errors": [redact_secrets(e) for e in errors], "code": "VALIDATION_ERROR",
            })
            return
        label = f"section '{section}'" if section else "tous les paramètres"
        record_audit_event("INFO", "web_app", f"Config reset ({section or 'all'})", code="CONFIG_RESET")
        self._send_json(200, {
            "ok": True, "section": section,
            "message": f"Réinitialisation effectuée ({label}).", "config": _redact_config_obj(updated),
        })

    def _handle_config_export(self) -> None:
        try:
            cfg = load_or_init_config([])
        except Exception as exc:
            self._send_error_json(500, f"Config export failed: {type(exc).__name__}", "CONFIG_ERROR")
            return
        self._send_json(200, {
            "ok": True, "version": VERSION, "portable": PORTABLE_MODE,
            "config_path": redact_secrets(str(CONFIG_PATH)), "config": _redact_config_obj(cfg),
        })

    def _handle_logs_get(self, query: dict[str, list[str]]) -> None:
        raw_levels = (query.get("levels") or [""])[0]
        module = (query.get("module") or [""])[0].strip()
        search = (query.get("q") or [""])[0].strip()
        verbose_s = (query.get("verbose") or ["0"])[0].strip().lower()
        verbose = verbose_s in {"1", "true", "yes", "on"}
        raw_limit = (query.get("limit") or ["300"])[0].strip()
        try:
            limit = max(1, min(5000, int(raw_limit)))
        except ValueError:
            limit = 300
        res = query_audit_logs(
            levels=raw_levels or None,
            module=module,
            search=search,
            verbose=verbose,
            include_legacy_logs=True,
            limit=limit,
        )
        self._send_json(200, {"ok": True, **res})

    def _handle_logs_export(self, body: dict[str, Any]) -> None:
        fmt = str(body.get("fmt") or "md").strip().lower()
        if fmt not in {"md", "json", "jsonl", "txt", "llm"}:
            self._send_error_json(422, "fmt must be md, json, jsonl, txt, or llm", "VALIDATION_ERROR")
            return
        anonymize = bool(body.get("anonymize", True))
        verbose = bool(body.get("verbose", False))
        levels = body.get("levels")
        module = str(body.get("module") or "").strip()
        search = str(body.get("q") or "").strip()
        try:
            limit = max(1, min(5000, int(body.get("limit", 500))))
        except (TypeError, ValueError):
            limit = 500
        res = query_audit_logs(
            levels=levels,
            module=module,
            search=search,
            verbose=verbose,
            include_legacy_logs=True,
            limit=limit,
        )
        entries = list(res.get("entries") or [])
        content, mime_type, filename = export_audit_logs(
            entries,
            fmt=fmt,
            anonymize=anonymize,
            verbose=verbose,
            meta={"module_filter": module or "all", "search": search or "-"},
        )
        record_audit_event(
            "INFO", "web_app", f"Logs exported ({fmt})",
            detail=f"count={len(entries)} anonymize={anonymize}", code="LOGS_EXPORT",
        )
        self._send_json(
            200,
            {
                "ok": True,
                "content": content,
                "filename": filename,
                "mime_type": mime_type,
                "count": len(entries),
                "anonymized": anonymize,
            },
        )

    def _handle_logs_clear(self, _body: dict[str, Any]) -> None:
        try:
            cleared = clear_audit_logs()
        except RuntimeError:
            self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
            return
        except OSError as exc:
            self._send_error_json(500, f"Log clear failed: {type(exc).__name__}", "LOG_CLEAR_ERROR")
            return
        record_audit_event("INFO", "web_app", f"Audit log cleared ({cleared} entries)", code="LOGS_CLEAR")
        self._send_json(200, {"ok": True, "cleared": cleared, "message": f"{cleared} entrée(s) supprimée(s)."})

    def _handle_remediations_get(self) -> None:
        report, _, _, _ = _load_report_parts()
        cfg = load_or_init_config([])
        rems = list_available_remediations(report, cfg)
        self._send_json(200, {"ok": True, "remediations": rems, "count": len(rems)})

    def _refresh_report_after_remediation(self, kind: str, params: dict[str, Any]) -> None:
        report = load_report_json(REPORT_JSON)
        if not isinstance(report, dict) or not report:
            return
        changed = False
        if kind in {"fix_mcp_json", "fix_mcp_disable_server"}:
            tc = report.setdefault("toolchain", {})
            mcp_audit = audit_mcp_configs()
            tc["mcp_audit"] = mcp_audit
            sec_sum = tc.get("security_summary")
            if isinstance(sec_sum, dict):
                sec_sum["mcp_status"] = mcp_audit.get("status", "UNKNOWN")
            changed = True
        elif kind == "fix_agent_workflow":
            proj_s = str(params.get("project_path") or "").strip()
            for p in report.get("projects") or []:
                if isinstance(p, dict) and str(p.get("path") or "") == proj_s:
                    p["has_workflow"] = True
                    changed = True
        elif kind == "fix_doc_drift_ref":
            proj_s = str(params.get("project_path") or "").strip()
            missing = str(params.get("missing") or "").strip()
            for p in report.get("projects") or []:
                if isinstance(p, dict) and str(p.get("path") or "") == proj_s and missing:
                    sugs = [s for s in (p.get("doc_drift_suggestions") or []) if isinstance(s, dict) and s.get("missing") != missing]
                    p["doc_drift_suggestions"] = sugs
                    p["doc_drift_count"] = max(0, int(p.get("doc_drift_count", 0) or 0) - 1)
                    changed = True
        elif kind == "fix_sqlite_maintain":
            proj_s = str(params.get("project_path") or "").strip()
            for p in report.get("projects") or []:
                if isinstance(p, dict) and str(p.get("path") or "") == proj_s:
                    p["dbs_maintained"] = int(p.get("dbs_count", 0) or 0)
                    changed = True
        if changed:
            try:
                atomic_write(REPORT_JSON, json.dumps(report, indent=2, ensure_ascii=False) + "\n", private=True)
            except OSError:
                pass

    def _handle_remediate(self, body: dict[str, Any]) -> None:
        kind = str(body.get("kind") or "").strip()
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        dry_run = bool(body.get("dry_run", True))
        if not kind:
            self._send_error_json(422, "Missing remediation kind", "VALIDATION_ERROR")
            return
        cfg = load_or_init_config([])
        res = execute_remediation(kind, params, cfg, dry_run=dry_run)
        if not dry_run and res.get("ok"):
            self._refresh_report_after_remediation(kind, params)
        status_code = 200 if res.get("ok") else (409 if res.get("status") == "lock_busy" else 400)
        self._send_json(
            status_code,
            {
                "ok": bool(res.get("ok")),
                "kind": res.get("kind", kind),
                "status": res.get("status", "error"),
                "dry_run": bool(res.get("dry_run", dry_run)),
                "detail": res.get("message", ""),
                "message": res.get("message", ""),
                "preview": res.get("message", "") if dry_run else "",
                "verified": bool(res.get("verified", False)),
                "backup_path": res.get("backup_path"),
                "details": res.get("details") or {},
            },
        )

    def _handle_sync_cancel(self, _body: dict[str, Any]) -> None:
        cancelling = self.app.cancel_active_task()
        self._send_json(200, {"ok": True, "cancelling": cancelling, "message": "Annulation demandée." if cancelling else "Aucune analyse active."})

    def _spawn_sync_worker(
        self, *, mode: str, project_filter: str | None = None, project_names: list[str] | None = None, task_name: str = "sync"
    ) -> bool:
        if not self.app.try_claim_task(task_name):
            return False
        cancel_ev = threading.Event()
        self.app.set_cancel_event(cancel_ev)
        broker, app = self.app.sse_broker, self.app
        label_target = project_filter or (", ".join(project_names) if project_names else "")

        def _worker() -> None:
            t0 = time.monotonic()

            def _progress_cb(done_n: int, total_n: int, label: str) -> None:
                pct = int(round((done_n / total_n) * 90)) if total_n > 0 else 50
                broker.publish({
                    "type": "progress", "status": "running", "progress": max(5, min(95, pct)),
                    "current": done_n, "total": total_n, "done_count": done_n, "project": label,
                    "elapsed_s": round(time.monotonic() - t0, 1), "message": f"[{done_n}/{total_n}] {label}", "done": False,
                })

            try:
                start_msg = f"Analyse {label_target}..." if label_target else "Acquiring lock"
                record_audit_event("INFO", "web_app", f"Sync started ({mode})", project=label_target, code="SYNC_START")
                broker.publish({"type": "progress", "status": "running", "progress": 5, "elapsed_s": 0.0, "message": start_msg, "done": False})
                with WorkspaceLock("agy-workspace-sync") as lock:
                    if not lock.acquired:
                        record_audit_event("WARN", "web_app", "Sync blocked: WorkspaceLock busy", project=label_target, code="LOCK_BUSY")
                        broker.publish({"type": "error", "status": "error", "progress": 0, "message": "WorkspaceLock busy", "done": True})
                        return
                    ns = _make_base_ns(json=True, project=project_filter, force=(mode == "force"), forensic=(mode == "forensic"), deep_hash=(mode == "forensic"), radar=False)
                    results, tc_out, health_score, elapsed_s = execute_sync_run(
                        ns, progress_cb=_progress_cb, cancel_event=cancel_ev, project_names=project_names
                    )
                    if cancel_ev.is_set():
                        record_audit_event("WARN", "web_app", f"Sync cancelled ({mode})", project=label_target, code="SYNC_CANCELLED")
                        broker.publish({"type": "cancelled", "status": "cancelled", "progress": 0, "elapsed_s": round(elapsed_s, 2), "message": "Analyse annulée.", "done": True})
                        return
                    target_lbl = f"{label_target} ({mode})" if label_target else mode
                    record_audit_event("INFO", "web_app", f"Sync done ({target_lbl})", detail=f"health={health_score} projects={len(results)} elapsed={elapsed_s:.2f}s", project=label_target, code="SYNC_DONE")
                    broker.publish({
                        "type": "done", "status": "done", "progress": 100,
                        "message": f"Sync ({target_lbl}) complete - Health {health_score}/100", "done": True,
                        "health_score": health_score, "projects_count": len(results), "elapsed_s": round(elapsed_s, 2),
                        "synthesis": tc_out.get("last_run_synthesis") if isinstance(tc_out, dict) else None,
                    })
            except Exception as exc:
                record_audit_event("ERROR", "web_app", "Sync failed", project=label_target, code="SYNC_ERROR", exc=exc)
                broker.publish({"type": "error", "status": "error", "progress": 0, "message": redact_secrets(f"Sync failed: {type(exc).__name__}: {exc}"), "done": True})
            finally:
                app.release_task()

        threading.Thread(target=_worker, name=f"agy-{task_name}-{mode}", daemon=True).start()
        return True

    def _handle_sync(self, body: dict[str, Any]) -> None:
        mode = str(body.get("mode") or "quick").strip().lower()
        if mode not in _SYNC_MODES:
            self._send_error_json(422, "mode must be quick, forensic, or force", "VALIDATION_ERROR")
            return
        raw_proj = body.get("project")
        project_filter: str | None = None
        if raw_proj is not None and str(raw_proj).strip():
            cand = str(raw_proj).strip()
            if len(cand) > 128 or "/" in cand or "\\" in cand or ".." in cand:
                self._send_error_json(422, "Invalid project filter name", "VALIDATION_ERROR")
                return
            project_filter = cand
        if not self._spawn_sync_worker(mode=mode, project_filter=project_filter):
            self._send_error_json(409, "Another sync task is already running", "CONFLICT")
            return
        msg = f"Deep scan ({project_filter}) started" if project_filter else f"Sync ({mode}) started"
        self._send_json(202, {"ok": True, "status": "started", "mode": mode, "project": project_filter, "message": msg})

    def _handle_projects_discover(self, body: dict[str, Any]) -> None:
        cfg = load_or_init_config([])
        _, projects, _, _ = _load_report_parts()
        known = {str(p.get("path") or "") for p in projects if isinstance(p, dict) and p.get("path")}
        new_projects = detect_unindexed_projects(cfg, known)
        roots = cfg.get("project_roots") if isinstance(cfg.get("project_roots"), list) else []
        if bool(body.get("index_now", False)) and new_projects:
            names = [str(np["name"]) for np in new_projects if np.get("name")]
            if not self._spawn_sync_worker(mode="quick", project_names=names, task_name="discover_index"):
                self._send_error_json(409, "Another sync task is already running", "CONFLICT")
                return
            self._send_json(202, {"ok": True, "new_projects": new_projects, "total_roots": len(roots), "indexing": True, "status": "started", "indexed_targets": names})
            return
        self._send_json(200, {"ok": True, "new_projects": new_projects, "total_roots": len(roots), "indexing": False})

    def _scan_and_cache_clean(self, cfg: dict[str, Any]) -> dict[str, list[CleanupItem]]:
        buckets = scan_cleanup_targets(cfg)
        mapping: dict[str, CleanupItem] = {}
        for tier in (TIER_SAFE, TIER_REVIEW, TIER_SYSTEM_RO):
            for item in buckets.get(tier) or []:
                mapping[item.id] = item
        with self.app._state_lock:
            self.app._clean_cache = mapping
        return buckets

    def _handle_clean_scan(self) -> None:
        try:
            cfg = load_or_init_config([])
            buckets = self._scan_and_cache_clean(cfg)
        except Exception as exc:
            self._send_error_json(500, f"Cleanup scan failed: {type(exc).__name__}", "SCAN_ERROR")
            return
        items: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        total_bytes = 0
        for tier in (TIER_SAFE, TIER_REVIEW, TIER_SYSTEM_RO):
            bucket = buckets.get(tier) or []
            counts[tier] = len(bucket)
            for item in bucket:
                total_bytes += item.size_bytes
                items.append(_serialize_cleanup_item(item))
        self._send_json(
            200,
            {
                "ok": True,
                "items": items,
                "counts": counts,
                "total_mb": round(total_bytes / (1024.0 * 1024.0), 1),
            },
        )

    def _handle_clean_run(self, body: dict[str, Any]) -> None:
        raw_ids = body.get("ids") if "ids" in body else body.get("selected_ids")
        if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > MAX_CLEAN_IDS:
            self._send_error_json(422, "ids must be a non-empty list of target IDs", "VALIDATION_ERROR")
            return
        if not all(isinstance(x, str) and x.strip() for x in raw_ids):
            self._send_error_json(422, "Each target ID must be a non-empty string", "VALIDATION_ERROR")
            return
        req_ids = [x.strip() for x in raw_ids]
        dry_run = bool(body.get("dry_run", True))
        cfg = load_or_init_config([])
        with self.app._state_lock:
            cache = dict(self.app._clean_cache)
        if not cache:
            self._scan_and_cache_clean(cfg)
            with self.app._state_lock:
                cache = dict(self.app._clean_cache)
        selected: list[CleanupItem] = []
        for tid in req_ids:
            item = cache.get(tid)
            if item is None:
                self._send_error_json(422, f"Unknown cleanup target ID: {tid}", "UNKNOWN_TARGET")
                return
            selected.append(item)
        res = execute_cleanup(selected, dry_run=dry_run, cfg=cfg, acquire_lock=True)
        if res.get("locked") is False:
            self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
            return
        mb = round(float(res.get("freed_bytes", 0)) / (1024.0 * 1024.0), 1)
        self._send_json(
            200,
            {
                "ok": True,
                "dry_run": dry_run,
                "reclaimed_mb": 0.0 if dry_run else mb,
                "estimated_mb": mb,
                "freed_bytes": res.get("freed_bytes", 0),
                "cleaned_count": res.get("cleaned_count", 0),
                "skipped_count": res.get("skipped_count", 0),
                "error_count": res.get("error_count", 0),
                "system_ro_command": res.get("system_ro_command"),
                "results": res.get("results", []),
            },
        )

    def _handle_radar_refresh(self, body: dict[str, Any]) -> None:
        cat_raw = body.get("category") if isinstance(body, dict) else None
        category = str(cat_raw or "all").strip() or "all"
        only_new = bool(body.get("only_new", False)) if isinstance(body, dict) else False
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            try:
                cfg = load_or_init_config([])
                _, projects, toolchain, _ = _load_report_parts()
                profile = extract_workspace_profile(projects, toolchain, cfg=cfg)
                radar = discover_github_recommendations(
                    profile,
                    cfg,
                    force_refresh=True,
                    dry_run=False,
                    category=category,
                    only_new=only_new,
                )
                recs = radar.get("recommendations") if isinstance(radar.get("recommendations"), list) else []
                if bool(cfg.get("radar_translate_fr", True)) and recs:
                    translate_radar_descriptions_fr(recs, enabled=True, dry_run=False)
                _persist_report_radar(radar)
            except Exception as exc:
                self._send_error_json(500, f"Radar refresh failed: {type(exc).__name__}", "RADAR_ERROR")
                return
        count = int(radar.get("recommendations_count", len(recs)))
        self._send_json(
            200,
            {
                "ok": True,
                "message": f"Radar actualisé ({count} dépôt(s))",
                "category": category,
                "only_new": only_new,
                "recommendations": recs,
                "radar": radar,
            },
        )

    def _handle_radar_ignore(self, body: dict[str, Any]) -> None:
        slug = _is_valid_slug(body.get("repo"))
        if not slug:
            self._send_error_json(422, "Invalid repository slug", "VALIDATION_ERROR")
            return
        slug_low = slug.lower()
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            try:
                cfg = load_or_init_config([])
                cur_cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8")) if CONFIG_PATH.is_file() else dict(cfg)
                if not isinstance(cur_cfg, dict):
                    cur_cfg = dict(cfg)
                raw_ig = cur_cfg.get("radar_ignored_repos")
                ig_list = (
                    [str(x).strip().lower() for x in raw_ig if isinstance(x, str) and x.strip()]
                    if isinstance(raw_ig, list)
                    else []
                )
                if slug_low not in ig_list:
                    ig_list.append(slug_low)
                cur_cfg["radar_ignored_repos"] = ig_list
                atomic_write(CONFIG_PATH, json.dumps(cur_cfg, indent=2, ensure_ascii=False) + "\n", private=True)
                _prune_report_radar_repo(slug_low)
            except Exception as exc:
                self._send_error_json(500, f"Failed to ignore repository: {type(exc).__name__}", "RADAR_ERROR")
                return
        self._send_json(200, {"ok": True, "repo": slug_low, "message": f"Ignored {slug_low}"})

    def _find_radar_item(self, slug: str) -> dict[str, Any]:
        slug_low = slug.lower()
        _, _, toolchain, _ = _load_report_parts()
        radar = toolchain.get("radar") if isinstance(toolchain.get("radar"), dict) else {}
        recs = radar.get("recommendations") if isinstance(radar.get("recommendations"), list) else []
        for item in recs:
            if isinstance(item, dict):
                cand = str(item.get("full_name") or item.get("repo") or "").strip().lower()
                if cand == slug_low:
                    return item
        return {"full_name": slug}

    def _handle_radar_plan(self, body: dict[str, Any]) -> None:
        slug = _is_valid_slug(body.get("repo"))
        if not slug:
            self._send_error_json(422, "Invalid repository slug", "VALIDATION_ERROR")
            return
        try:
            plan = inspect_radar_install_plan(self._find_radar_item(slug))
        except Exception as exc:
            self._send_error_json(500, f"Failed to inspect radar plan: {type(exc).__name__}", "RADAR_ERROR")
            return
        with self.app._state_lock:
            self.app._radar_plans[slug.lower()] = plan
        preview = str(plan.get("command_preview") or "").strip()
        commands = [preview] if preview else []
        strategy = str(plan.get("strategy") or "manual")
        self._send_json(
            200,
            {
                "ok": True,
                "repo": plan.get("repo", slug),
                "strategy": strategy,
                "install_strategy": strategy,
                "supports_auto": bool(plan.get("supports_auto")),
                "commands": commands,
                "steps": commands,
                "summary": redact_secrets(str(plan.get("notes") or "")),
                "plan": plan,
            },
        )

    def _handle_radar_install(self, body: dict[str, Any]) -> None:
        slug = _is_valid_slug(body.get("repo"))
        if not slug:
            self._send_error_json(422, "Invalid repository slug", "VALIDATION_ERROR")
            return
        dry_run = bool(body.get("dry_run", True))
        register_mcp = bool(body.get("register_mcp", False))
        with self.app._state_lock:
            cached = self.app._radar_plans.get(slug.lower())
        if cached is None:
            cached = inspect_radar_install_plan(self._find_radar_item(slug))
            with self.app._state_lock:
                self.app._radar_plans[slug.lower()] = cached
        plan_copy = dict(cached)
        plan_copy["register_mcp"] = register_mcp
        res = install_radar_tool(plan_copy, dry_run=dry_run)
        status = str(res.get("status") or "failed")
        detail = redact_secrets(str(res.get("detail") or ""))
        if status == "locked":
            self._send_error_json(409, detail or "WorkspaceLock busy", "LOCK_BUSY")
            return
        self.app.sse_broker.publish(
            {
                "type": "done" if status != "failed" else "error",
                "status": "done" if status != "failed" else "error",
                "progress": 100,
                "message": detail or f"Radar install ({slug}): {status}",
                "done": True,
            }
        )
        ok = status != "failed"
        http_code = 200 if ok else 400
        self._send_json(
            http_code,
            {
                "ok": ok,
                "status": status,
                "repo": slug,
                "dry_run": dry_run,
                "message": detail,
                "error": "" if ok else (detail or "Install failed"),
                "verified_path": res.get("verified_path"),
                "version": res.get("version"),
                "installed_agents": res.get("installed_agents") or [],
            },
        )

    def _handle_agents_get(self) -> None:
        agents_info = discover_coding_agents()
        inventory = discover_installed_plugins_and_skills(agents_info)
        parity = audit_install_parity(APP_ROOT)
        self._send_json(200, {
            "ok": True, "agents_info": agents_info, "inventory": inventory, "install_parity": parity, **agents_info,
            "plugins": inventory["plugins"], "skills": inventory["skills"],
            "plugins_count": inventory["plugins_count"], "skills_count": inventory["skills_count"], "by_agent": inventory["by_agent"],
        })

    def _handle_radar_quick_install(self, body: dict[str, Any]) -> None:
        slug = _is_valid_slug(body.get("repo"))
        if not slug:
            self._send_error_json(422, "Invalid repository slug", "VALIDATION_ERROR")
            return
        dry_run = bool(body.get("dry_run", False))
        raw_mirrors = body.get("mirror_agents")
        mirror_agents: list[str] | None = None
        if raw_mirrors is not None:
            if not isinstance(raw_mirrors, list) or not all(isinstance(x, str) for x in raw_mirrors):
                self._send_error_json(422, "mirror_agents must be a list of strings", "VALIDATION_ERROR")
                return
            allowed_m = {"antigravity", "claude-code", "codex"}
            mirror_agents = [x.strip().lower() for x in raw_mirrors if x.strip().lower() in allowed_m]
        try:
            plan = inspect_radar_install_plan(self._find_radar_item(slug))
        except Exception as exc:
            self._send_error_json(500, f"Failed to inspect radar plan: {type(exc).__name__}", "RADAR_ERROR")
            return
        with self.app._state_lock:
            self.app._radar_plans[slug.lower()] = plan
        if not plan.get("supports_auto") or str(plan.get("strategy") or "") == "manual_only":
            reason = redact_secrets(str(plan.get("notes") or f"Manual install required for {slug}"))
            self._send_json(400, {"ok": False, "status": "manual_only", "repo": slug, "error": reason, "message": reason, "plan": plan})
            return
        self.app.sse_broker.publish({"type": "progress", "status": "running", "progress": 30, "message": f"Installation de {slug}...", "done": False})
        plan_copy = dict(plan)
        if mirror_agents is not None:
            plan_copy["mirror_agents"] = mirror_agents
        res = install_radar_tool(plan_copy, dry_run=dry_run)
        status = str(res.get("status") or "failed")
        detail = redact_secrets(str(res.get("message") or res.get("detail") or ""))
        if status == "locked":
            self._send_error_json(409, detail or "WorkspaceLock busy", "LOCK_BUSY")
            return
        if status == "ok" and not dry_run:
            _mark_report_radar_installed(slug, res)
        ok = status != "failed"
        self.app.sse_broker.publish({"type": "done" if ok else "error", "status": "done" if ok else "error", "progress": 100, "message": detail or f"Quick-install ({slug}): {status}", "done": True})
        self._send_json(
            200 if ok else 400,
            {
                "ok": ok, "status": status, "repo": slug, "dry_run": dry_run,
                "message": detail, "error": "" if ok else (detail or "Install failed"),
                "verified_path": res.get("verified_path"), "version": res.get("version"),
                "installed_agents": res.get("installed_agents") or [], "plan": plan,
            },
        )

    def _handle_parity_sync(self, body: dict[str, Any]) -> None:
        dry_run = bool(body.get("dry_run", False))
        if dry_run:
            self._send_json(200, {"ok": True, "status": "dry_run", "message": "Dry-run: no targets modified.", "install_parity": audit_install_parity(APP_ROOT)})
            return
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            sh_script = APP_ROOT / "scripts" / "linux" / "install_portable_desktop.sh"
            py_builder = APP_ROOT / "scripts" / "build_portable_zip.py"
            if not IS_WINDOWS and sh_script.is_file():
                cmd = ["bash", str(sh_script)]
            elif py_builder.is_file():
                cmd = [sys.executable, str(py_builder)]
            else:
                self._send_json(200, {"ok": False, "status": "unsupported", "message": "No local parity sync script found.", "install_parity": audit_install_parity(APP_ROOT)})
                return
            try:
                proc = subprocess.run(cmd, cwd=str(APP_ROOT), capture_output=True, text=True, timeout=90, check=False)
            except Exception as exc:
                self._send_error_json(500, redact_secrets(f"Parity sync failed: {type(exc).__name__}"), "PARITY_ERROR")
                return
        parity = audit_install_parity(APP_ROOT)
        ok = proc.returncode == 0
        msg = redact_secrets(((proc.stdout or proc.stderr).strip().splitlines() or ["Parity sync completed."])[-1][:240])
        record_audit_event("INFO" if ok else "WARN", "web_app", "Parity sync finished", detail=msg, code="PARITY_SYNC")
        self._send_json(200 if ok else 500, {"ok": ok, "status": "ok" if ok else "error", "message": msg, "install_parity": parity})

    def _handle_updates(self, body: dict[str, Any]) -> None:
        dry_run = bool(body.get("dry_run", False))
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            try:
                cfg = load_or_init_config([])
                toolchain, elapsed_s = execute_toolchain_only_run(
                    cfg,
                    check_updates=True,
                    force_update_refresh=True,
                    auto_update=True,
                    auto_install_missing=True,
                    clean_caches=False,
                    dry_run=dry_run,
                )
            except Exception as exc:
                self._send_error_json(500, f"Update check failed: {type(exc).__name__}", "UPDATE_ERROR")
                return
        msg = f"Toolchain updates checked ({elapsed_s:.1f}s)"
        self.app.sse_broker.publish({"type": "done", "status": "done", "progress": 100, "message": msg, "done": True})
        self._send_json(200, {"ok": True, "message": msg, "elapsed_s": round(elapsed_s, 2), "toolchain": toolchain})

    def _handle_mcp_repair(self, body: dict[str, Any]) -> None:
        dry_run = bool(body.get("dry_run", True))
        mcp_res = audit_mcp_configs()
        bad_paths: list[Path] = []
        seen: set[str] = set()
        for item in mcp_res.get("configs") or []:
            if isinstance(item, dict) and item.get("status") in {"empty_0byte", "invalid_json"}:
                p_str = str(item.get("path") or "")
                if p_str and p_str not in seen:
                    seen.add(p_str)
                    bad_paths.append(Path(p_str))
        for ec in mcp_res.get("empty_configs") or []:
            p_str = str(ec)
            if p_str and p_str not in seen:
                seen.add(p_str)
                bad_paths.append(Path(p_str))
        needs_repair = len(bad_paths) > 0
        if dry_run:
            diff_lines = [f"RÉPARER {p} -> {p.name}.bak.<ts> + {{'mcpServers': {{}}}}" for p in bad_paths]
            self._send_json(
                200,
                {
                    "ok": True,
                    "dry_run": True,
                    "needs_repair": needs_repair,
                    "count": len(bad_paths),
                    "summary": (
                        f"{len(bad_paths)} fichier(s) MCP JSON à réparer."
                        if needs_repair
                        else "Tous les fichiers MCP JSON sont valides."
                    ),
                    "diff": "\n".join(diff_lines),
                    "message": "Aperçu prêt" if needs_repair else "Tous les fichiers MCP JSON sont valides.",
                },
            )
            return
        if not needs_repair:
            record_audit_event("INFO", "web_app", "MCP repair noop: all configs valid", code="MCP_REPAIR_NOOP")
            self._send_json(
                200,
                {
                    "ok": True,
                    "dry_run": False,
                    "needs_repair": False,
                    "repaired": [],
                    "message": "Tous les fichiers MCP JSON sont valides.",
                },
            )
            return
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                self._send_error_json(409, "WorkspaceLock busy", "LOCK_BUSY")
                return
            repaired: list[str] = []
            for fp in bad_paths:
                try:
                    atomic_backup_file(fp, dry_run=False)
                    atomic_write(fp, '{\n  "mcpServers": {}\n}\n', dry_run=False, private=True)
                    repaired.append(str(fp))
                except OSError:
                    continue
        record_audit_event(
            "INFO", "web_app", f"MCP configs repaired ({len(repaired)})",
            detail=",".join(repaired[:10]), code="MCP_REPAIR",
        )
        self._send_json(
            200,
            {
                "ok": True,
                "dry_run": False,
                "needs_repair": False,
                "repaired": repaired,
                "message": f"{len(repaired)} fichier(s) de config MCP réparé(s).",
            },
        )

    def _handle_client_bye(self, body: dict[str, Any], query: dict[str, list[str]] | None = None) -> None:
        cid = str(body.get("client_id") or ((query or {}).get("client_id") or [""])[0]).strip()[:64]
        remaining = self.app.sse_broker.remove_client(cid)
        scheduled = bool(
            self.app.auto_shutdown
            and remaining == 0
            and self.app.auto_shutdown_ctrl.schedule_bye()
        )
        self._send_json(200, {"ok": True, "active_clients": remaining, "auto_shutdown_scheduled": scheduled})

    def _handle_shutdown(self, _body: dict[str, Any]) -> None:
        record_audit_event("INFO", "web_app", "Web server shutdown requested", code="SERVER_SHUTDOWN")
        self._send_json(200, {"ok": True, "message": "Server shutting down"})
        self.app.request_shutdown()


def _redact_config_obj(val: Any) -> Any:
    if isinstance(val, str):
        return redact_secrets(val)
    if isinstance(val, list):
        return [_redact_config_obj(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _redact_config_obj(v) for k, v in val.items()}
    return val


def create_web_server(
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    *,
    app_window: bool = False,
    auto_shutdown: bool | None = None,
    keep_alive: bool = False,
    shutdown_grace_s: float | None = None,
    no_client_timeout_s: float | None = None,
) -> AgyWebServer:
    """Create and bind a hardened loopback-only HTTP + SSE server."""
    if host != "127.0.0.1":
        raise ValueError("host must be 127.0.0.1 (non-loopback binding is forbidden)")
    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise ValueError("port must be an integer between 0 and 65535")
    eff_auto = _resolve_auto_shutdown(open_browser, auto_shutdown, keep_alive)
    eff_no_client = None if (not open_browser or keep_alive or not eff_auto) else (AUTO_SHUTDOWN_NO_CLIENT_TIMEOUT_S if no_client_timeout_s is None else no_client_timeout_s)
    return AgyWebServer((host, port), open_browser=open_browser, app_window=app_window, auto_shutdown=eff_auto, shutdown_grace_s=shutdown_grace_s, no_client_timeout_s=eff_no_client)


def run_web_app(
    port: int = 0,
    open_browser: bool = True,
    *,
    app_window: bool = False,
    auto_shutdown: bool | None = None,
    keep_alive: bool = False,
    shutdown_grace_s: float | None = None,
) -> int:
    """Start the local web app server, optionally launch the browser, and block until shutdown."""
    registry = WebInstanceRegistry()
    registry.terminate_previous()
    server = create_web_server(host="127.0.0.1", port=port, open_browser=open_browser, app_window=app_window, auto_shutdown=auto_shutdown, keep_alive=keep_alive, shutdown_grace_s=shutdown_grace_s)
    registry.register(server.bound_port)

    def _shutdown_watcher() -> None:
        server.stop_event.wait()
        server.sse_broker.close_all()
        try:
            server.shutdown()
        except Exception:
            pass

    try:
        with shutdown_signal_guard(server.stop_event):
            threading.Thread(target=_shutdown_watcher, name="agy-web-stop-watch", daemon=True).start()
            print(f"Agy Workspace Sync v{VERSION} Web App -> {server.base_url}", flush=True)
            if open_browser:
                _launch_browser(server.base_url, app_window=app_window)
                server.auto_shutdown_ctrl.arm_no_client_timeout()
            try:
                server.serve_forever(poll_interval=0.25)
            except KeyboardInterrupt:
                server.stop_event.set()
    finally:
        server.stop_event.set()
        server.sse_broker.close_all()
        server.server_close()
        registry.release()
    return 0


__all__ = ["AgyWebServer", "SSEBroker", "create_web_server", "run_web_app"]
