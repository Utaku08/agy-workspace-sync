"""agy_sync.web_lifecycle — SSE broker, socket-EOF auto-shutdown & single-instance guard."""
from __future__ import annotations

import contextlib, json, os, queue, secrets, select, shutil, signal, socket, subprocess, threading, time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit_log import record_audit_event
from .config import CONFIG_MOD as _cfg, atomic_write, load_or_init_config
from .platform_compat import IS_WINDOWS, open_external_target, spawn_detached

MAX_SSE_SUBSCRIBERS = 16
SSE_KEEPALIVE_S = 1.0
SSE_POLL_S = 0.25
AUTO_SHUTDOWN_BYE_GRACE_S = 1.0
AUTO_SHUTDOWN_SSE_GRACE_S = 1.5
AUTO_SHUTDOWN_NO_CLIENT_TIMEOUT_S = 25.0
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_CHROMIUM_NAMES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "brave-browser", "brave", "microsoft-edge", "msedge")
_WIN_BROWSERS = ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe", "BraveSoftware/Brave-Browser/Application/brave.exe")

def find_chromium_browser() -> str | None:
    found = next((p for n in _CHROMIUM_NAMES if (p := shutil.which(n))), None)
    if found or not IS_WINDOWS: return found
    roots = (os.environ.get("PROGRAMFILES", ""), os.environ.get("PROGRAMFILES(X86)", ""), os.environ.get("LOCALAPPDATA", ""))
    return next((str(c) for r in roots if r for rel in _WIN_BROWSERS if (c := Path(r) / rel).is_file()), None)

def launch_browser(url: str, *, app_window: bool = False) -> tuple[bool, str]:
    if not url.startswith("http://127.0.0.1:"): return False, "invalid_local_url"
    if app_window and (browser_bin := find_chromium_browser()):
        with contextlib.suppress(OSError):
            spawn_detached([browser_bin, f"--app={url}"])
            return True, f"app:{Path(browser_bin).name}"
    return open_external_target(url)


def is_socket_eof(sock: Any) -> bool:
    if sock is None: return True
    try:
        if sock.fileno() < 0: return True
        readable, _, errored = select.select([sock], [], [sock], 0.0)
        if errored: return True
        if not readable: return False
        peek = getattr(socket, "MSG_PEEK", 0)
        if not peek: return True
        try: return sock.recv(1, peek | getattr(socket, "MSG_DONTWAIT", 0)) == b""
        except BlockingIOError: return False
    except (OSError, ValueError):
        return True


def pump_sse_stream(q: queue.Queue[dict[str, Any] | None], sock: Any, wfile: Any, stop_event: threading.Event, *, keepalive_s: float = SSE_KEEPALIVE_S) -> None:
    """Stream SSE events with 1s keepalive heartbeats and non-blocking socket-EOF checks."""
    wfile.write(b": connected\n\n")
    wfile.flush()
    last_ping, poll_s = time.monotonic(), min(SSE_POLL_S, max(0.05, float(keepalive_s)))
    while not stop_event.is_set() and not is_socket_eof(sock):
        try:
            ev = q.get(timeout=poll_s)
        except queue.Empty:
            if is_socket_eof(sock):
                break
            if time.monotonic() - last_ping >= keepalive_s:
                wfile.write(b": keepalive\n\n")
                wfile.flush()
                last_ping = time.monotonic()
            continue
        if ev is None:
            break
        wfile.write(b"data: " + json.dumps(ev, ensure_ascii=False).encode("utf-8") + b"\n\n")
        wfile.flush()
        last_ping = time.monotonic()


class SSEBroker:
    """Thread-safe bounded Server-Sent Events pub/sub broker with client tracking."""

    def __init__(self, max_subscribers: int = MAX_SSE_SUBSCRIBERS) -> None:
        self._max_subscribers, self._lock = max(1, int(max_subscribers)), threading.Lock()
        self._subs: dict[queue.Queue[dict[str, Any] | None], str] = {}
        self.has_seen_client: bool = False

    @staticmethod
    def _enqueue(q: queue.Queue[dict[str, Any] | None], item: dict[str, Any] | None) -> None:
        try:
            q.put_nowait(item)
        except queue.Full:
            with contextlib.suppress(queue.Empty):
                q.get_nowait()
            with contextlib.suppress(queue.Full):
                q.put_nowait(item)

    def _broadcast(self, item: dict[str, Any] | None) -> None:
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            self._enqueue(q, item)

    def subscribe(self, client_id: str | None = None) -> queue.Queue[dict[str, Any] | None] | None:
        q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=64)
        cid = (client_id or "").strip()[:64] or secrets.token_hex(8)
        with self._lock:
            if len(self._subs) >= self._max_subscribers:
                return None
            self._subs[q], self.has_seen_client = cid, True
            return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any] | None]) -> int:
        with self._lock:
            self._subs.pop(q, None)
            return len(self._subs)

    def remove_client(self, client_id: str | None) -> int:
        cid = (client_id or "").strip()[:64]
        with self._lock:
            self.has_seen_client = True
            to_close = [q for q, c in self._subs.items() if cid and c == cid]
            for q in to_close:
                self._subs.pop(q, None)
            remaining = len(self._subs)
        for q in to_close:
            self._enqueue(q, None)
        return remaining

    def active_count(self) -> int:
        with self._lock:
            return len(self._subs)

    def publish(self, event: dict[str, Any]) -> None: self._broadcast(event)
    def close_all(self) -> None: self._broadcast(None)

def resolve_auto_shutdown(open_browser: bool, auto_shutdown: bool | None, keep_alive: bool) -> bool:
    if keep_alive: return False
    if auto_shutdown is not None: return bool(auto_shutdown)
    if not open_browser: return False
    try: return bool(load_or_init_config([]).get("web_auto_shutdown_on_close", True))
    except Exception: return True


class AutoShutdownController:
    """Coordinates bye, SSE-disconnect, and no-client auto-shutdown timers safely."""

    def __init__(
        self, *, enabled: bool, has_active_clients: Callable[[], bool], has_active_task: Callable[[], bool],
        is_stopping: Callable[[], bool], on_shutdown: Callable[[], None],
        bye_grace_s: float = AUTO_SHUTDOWN_BYE_GRACE_S, sse_grace_s: float = AUTO_SHUTDOWN_SSE_GRACE_S,
        no_client_timeout_s: float | None = AUTO_SHUTDOWN_NO_CLIENT_TIMEOUT_S,
    ) -> None:
        self.enabled, self.bye_grace_s, self.sse_grace_s = bool(enabled), max(0.05, float(bye_grace_s)), max(0.05, float(sse_grace_s))
        self.no_client_timeout_s = max(0.05, float(no_client_timeout_s)) if no_client_timeout_s is not None else None
        self._has_active_clients, self._has_active_task, self._is_stopping, self._on_shutdown = has_active_clients, has_active_task, is_stopping, on_shutdown
        self._lock, self._timer, self._deadline, self._pending, self._gen = threading.Lock(), None, 0.0, False, 0

    def cancel(self) -> None:
        with self._lock:
            self._gen += 1
            t, self._timer, self._deadline, self._pending = self._timer, None, 0.0, False
        if t is not None:
            t.cancel()

    def schedule(self, delay_s: float, *, reason: str = "idle") -> bool:
        if not self.enabled or self._is_stopping():
            return False
        delay = max(0.05, float(delay_s))
        deadline = time.monotonic() + delay
        with self._lock:
            if self._timer is not None and self._deadline <= deadline:
                return True
            old_timer, self._gen = self._timer, self._gen + 1
            t = threading.Timer(delay, self._on_timer, args=(reason, self._gen))
            t.daemon = True
            self._timer, self._deadline = t, deadline
            t.start()
        if old_timer is not None:
            old_timer.cancel()
        return True

    def schedule_bye(self) -> bool: return self.schedule(self.bye_grace_s, reason="client_bye")
    def schedule_sse_disconnect(self) -> bool: return self.schedule(self.sse_grace_s, reason="sse_disconnect")
    def arm_no_client_timeout(self) -> bool:
        return bool(self.enabled and self.no_client_timeout_s is not None and not self._has_active_clients() and self.schedule(self.no_client_timeout_s, reason="no_client_timeout"))

    def on_task_released(self) -> None:
        with self._lock:
            pending, self._pending = self._pending, False
        if pending and self.enabled and not self._has_active_clients() and not self._is_stopping():
            self.schedule(self.bye_grace_s, reason="post_task_idle")

    def _on_timer(self, reason: str, gen: int) -> None:
        with self._lock:
            if gen != self._gen:
                return
            self._timer, self._deadline = None, 0.0
        if self._is_stopping() or not self.enabled or self._has_active_clients():
            return
        if self._has_active_task():
            with self._lock:
                self._pending = True
            return
        record_audit_event("INFO", "web_app", f"Auto-shutdown triggered ({reason})", code="SERVER_AUTO_SHUTDOWN")
        self._on_shutdown()


class WebInstanceRegistry:
    """Single-instance guard backed by CACHE_DIR/web_instance.json (0o600)."""

    def __init__(self, path: Path | None = None, *, pid: int | None = None) -> None:
        self.path = path if path is not None else (_cfg.CACHE_DIR / "web_instance.json")
        self.pid = int(pid) if pid is not None else os.getpid()
        self.port: int | None = None

    @staticmethod
    def _run_taskkill(pid: int, *, force: bool = False) -> None:
        cmd = ["taskkill", *(["/F"] if force else []), "/PID", str(pid)]
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW, timeout=3.0)

    @staticmethod
    def _is_pid_alive(pid: int) -> bool:
        if pid <= 1:
            return False
        if IS_WINDOWS:
            pid_int = int(pid)
            try:
                import ctypes
                k32 = ctypes.windll.kernel32
                handle = k32.OpenProcess(0x1000, False, pid_int)
                if handle:
                    try:
                        code = ctypes.c_ulong(0)
                        if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                            return code.value == 259
                    finally:
                        k32.CloseHandle(handle)
            except Exception:
                pass
            try:
                res = subprocess.run(
                    ["tasklist", "/FI", f"PID eq {pid_int}", "/NH"],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    errors="replace", creationflags=_CREATE_NO_WINDOW, timeout=3.0,
                )
                if res.returncode == 0:
                    pid_tok = str(pid_int)
                    return any(pid_tok in line.split() for line in (res.stdout or "").splitlines())
            except (OSError, subprocess.TimeoutExpired):
                pass
            return False
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False

    @classmethod
    def _wait_exit(cls, pid: int, timeout_s: float) -> bool:
        deadline = time.monotonic() + max(0.1, float(timeout_s))
        while time.monotonic() < deadline and cls._is_pid_alive(pid):
            time.sleep(0.05)
        return not cls._is_pid_alive(pid)

    @staticmethod
    def _looks_like_agy_process(pid: int, port: int | None) -> bool:
        proc_cmd = Path(f"/proc/{pid}/cmdline")
        if not IS_WINDOWS and proc_cmd.is_file():
            try:
                raw = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").lower()
                return "agy" in raw or "python" in raw
            except OSError:
                return False
        if port is not None and 1 <= port <= 65535:
            with contextlib.suppress(OSError):
                with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                    return True
        return False

    def _read_record(self) -> dict[str, Any] | None:
        if self.path.is_symlink() or not self.path.is_file():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def terminate_previous(self, wait_s: float = 2.0) -> bool:
        rec = self._read_record()
        old_pid = rec.get("pid") if rec else None
        if not isinstance(old_pid, int) or isinstance(old_pid, bool) or old_pid <= 1 or old_pid in (self.pid, os.getppid()):
            return False
        raw_port = rec.get("port") if rec else None
        old_port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535 else None
        if not self._is_pid_alive(old_pid) or not self._looks_like_agy_process(old_pid, old_port):
            return False
        if IS_WINDOWS:
            self._run_taskkill(old_pid)
        else:
            try:
                os.kill(old_pid, signal.SIGTERM)
            except OSError:
                return False
        if not self._wait_exit(old_pid, wait_s) and IS_WINDOWS:
            self._run_taskkill(old_pid, force=True)
            self._wait_exit(old_pid, 0.5)
        record_audit_event("INFO", "web_app", f"Replaced previous web instance (pid={old_pid})", code="WEB_SINGLE_INSTANCE")
        return True

    def register(self, port: int) -> None:
        if self.path.is_symlink():
            raise OSError(f"Refusing symlink web instance file: {self.path}")
        self.port = int(port)
        atomic_write(self.path, json.dumps({"pid": self.pid, "port": self.port, "started_at": datetime.now(timezone.utc).isoformat()}, indent=2) + "\n", private=True)

    def release(self) -> None:
        if not self.path.is_symlink() and (rec := self._read_record()) is not None and rec.get("pid") == self.pid:
            self.path.unlink(missing_ok=True)


@contextlib.contextmanager
def shutdown_signal_guard(stop_event: threading.Event) -> Iterator[None]:
    """Install async-signal-safe shutdown handlers on the main thread and restore on exit."""
    prev: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM, *([signal.SIGBREAK] if hasattr(signal, "SIGBREAK") else [])):
            with contextlib.suppress(OSError, ValueError):
                prev[sig] = signal.getsignal(sig)
                signal.signal(sig, lambda _s, _f: stop_event.set())
    try:
        yield
    finally:
        for sig, handler in prev.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sig, handler)


__all__ = [
    "AUTO_SHUTDOWN_BYE_GRACE_S", "AUTO_SHUTDOWN_NO_CLIENT_TIMEOUT_S", "AUTO_SHUTDOWN_SSE_GRACE_S",
    "MAX_SSE_SUBSCRIBERS", "SSE_KEEPALIVE_S", "SSE_POLL_S", "AutoShutdownController", "SSEBroker",
    "WebInstanceRegistry", "find_chromium_browser", "is_socket_eof", "launch_browser",
    "pump_sse_stream", "resolve_auto_shutdown", "shutdown_signal_guard",
]
