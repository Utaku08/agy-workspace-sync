"""agy_sync.platform_compat — Pure-stdlib cross-platform OS abstraction leaf."""
from __future__ import annotations

import errno
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

IS_WINDOWS: bool = os.name == "nt"
IS_LINUX: bool = sys.platform.startswith("linux")
IS_MACOS: bool = sys.platform == "darwin"

if IS_WINDOWS:
    import msvcrt

    fcntl: Any = None
else:
    import fcntl

    msvcrt: Any = None

_ARCH_MAP: dict[str, str] = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "i386": "x86",
    "i686": "x86",
    "x86": "x86",
    "armv7l": "armv7",
    "armv7": "armv7",
}
_SAFE_EXTERNAL_SUFFIXES = frozenset(
    {".html", ".htm", ".md", ".txt", ".json", ".log", ".pdf", ".csv"}
)
_CMD_META_CHARS = set('&|<>^%"\r\n\x00')
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
_STD_OUTPUT_HANDLE = -11
_STD_ERROR_HANDLE = -12
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)


def detect_os_arch() -> tuple[str, str]:
    """Return normalized (os_name, arch) tuple using stdlib only."""
    if IS_WINDOWS:
        os_name = "windows"
    elif IS_MACOS:
        os_name = "macos"
    elif IS_LINUX:
        os_name = "linux"
    else:
        os_name = (platform.system() or "unknown").lower()
    raw_arch = (platform.machine() or "").strip().lower()
    return os_name, _ARCH_MAP.get(raw_arch, raw_arch or "unknown")


def enable_console_utf8_and_vt() -> bool:
    """Enable UTF-8 streams and Win32 VT ANSI processing on Windows; no-op on POSIX."""
    if not IS_WINDOWS:
        return True
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        kernel32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetConsoleMode.restype = wintypes.BOOL
        kernel32.SetConsoleMode.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        kernel32.SetConsoleMode.restype = wintypes.BOOL

        invalid = ctypes.c_void_p(-1).value
        ok = False
        for std_id in (_STD_OUTPUT_HANDLE, _STD_ERROR_HANDLE):
            handle = kernel32.GetStdHandle(wintypes.DWORD(std_id & 0xFFFFFFFF))
            if not handle or handle == invalid:
                continue
            mode = wintypes.DWORD()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                if kernel32.SetConsoleMode(
                    handle, wintypes.DWORD(mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
                ):
                    ok = True
        return ok
    except Exception:
        return False


def get_app_root(fallback_file: Path) -> Path:
    """Return app root dir for PyInstaller frozen binaries, .pyz zipapps, or source checkouts."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    root = fallback_file.resolve().parent
    if root.is_file() and root.suffix.lower() == ".pyz":
        return root.parent
    return root


def is_portable_mode(app_root: Path | None = None, portable: bool = False) -> bool:
    """Return True if portable mode is enabled via flag, env var, or .portable sentinel."""
    if portable:
        return True
    if os.environ.get("AGY_SYNC_PORTABLE", "").strip().lower() in {"1", "true", "yes", "on"}:
        return True
    return bool(app_root is not None and (app_root / ".portable").exists())


def resolve_app_dirs(app_root: Path, portable: bool = False) -> tuple[Path, Path, Path]:
    """Return (CONFIG_DIR, CACHE_DIR, LOCAL_BIN_DIR) for portable, Windows, or POSIX."""
    if is_portable_mode(app_root, portable=portable):
        base = app_root.resolve() / ".agy-portable"
        return base / "config", base / "cache", base / "bin"

    home = Path.home()
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")
        cfg_dir = (
            Path(appdata) / "agy-workspace-sync"
            if appdata
            else home / "AppData" / "Roaming" / "agy-workspace-sync"
        )
        cache_dir = (
            Path(localappdata) / "agy-workspace-sync" / "cache"
            if localappdata
            else home / "AppData" / "Local" / "agy-workspace-sync" / "cache"
        )
        return cfg_dir, cache_dir, home / ".local" / "bin"

    return (
        home / ".config" / "agy-workspace-sync",
        home / ".cache" / "agy-workspace-sync",
        home / ".local" / "bin",
    )


def safe_fchmod(fd: int, mode: int) -> None:
    """Apply os.fchmod on POSIX; silent no-op on Windows or unsupported filesystems."""
    if IS_WINDOWS or not hasattr(os, "fchmod"):
        return
    try:
        os.fchmod(fd, mode)
    except OSError:
        pass


def safe_open_append_private(path: Path) -> TextIO:
    """Open path for private UTF-8 append without following symlinks (0o600 on POSIX)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"Refusing to append to symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    opened = False
    try:
        safe_fchmod(fd, 0o600)
        opened = True
        return os.fdopen(fd, "a", encoding="utf-8")
    except Exception:
        if not opened:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def is_owned_by_current_user(path: Path) -> bool:
    """Check path ownership on POSIX via uid, or safe writable user-space check on Windows."""
    if not IS_WINDOWS and hasattr(os, "getuid"):
        try:
            return path.lstat().st_uid == os.getuid()
        except OSError:
            return False
    try:
        path.lstat()
    except OSError:
        return False
    sys_root = os.environ.get("SystemRoot")
    if sys_root:
        try:
            resolved = path.resolve(strict=False)
            if resolved.is_relative_to(Path(sys_root).resolve(strict=False)):
                return False
        except (OSError, ValueError):
            pass
    return os.access(path, os.W_OK)


class WorkspaceLock:
    """Non-blocking cross-platform advisory file lock (flock on POSIX, msvcrt on Windows)."""

    def __init__(
        self,
        name: str = "agy-workspace-sync",
        lock_dir: Path | None = None,
        default_dir: Path | None = None,
    ) -> None:
        if lock_dir is not None:
            base = lock_dir
        elif not IS_WINDOWS and (xdg := os.environ.get("XDG_RUNTIME_DIR")) and Path(xdg).is_dir():
            base = Path(xdg)
        elif default_dir is not None:
            base = default_dir
        else:
            base = Path(tempfile.gettempdir()) / "agy-workspace-sync"
        self.lock_path = base / f"{name}.lock"
        self._fd: int | None = None
        self.acquired = False

    def acquire(self) -> bool:
        if self.acquired:
            return True
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        if IS_WINDOWS and self.lock_path.is_symlink():
            raise OSError(f"Refusing to lock symlink: {self.lock_path}")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), flags, 0o600)
        safe_fchmod(fd, 0o600)
        try:
            if IS_WINDOWS:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            os.close(fd)
            return False
        except OSError as exc:
            os.close(fd)
            if IS_WINDOWS and exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                return False
            raise
        try:
            payload = f"{os.getpid()}\n".encode("ascii")
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, payload)
        except OSError:
            pass
        self._fd = fd
        self.acquired = True
        return True

    def release(self) -> None:
        if self._fd is None:
            self.acquired = False
            return
        fd = self._fd
        self._fd = None
        self.acquired = False
        try:
            if IS_WINDOWS:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass

    def __enter__(self) -> WorkspaceLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def run_cmd_platform(
    cmd: list[str],
    cwd: Path | None = None,
    timeout_s: float = 120.0,
    finalization_ms: int = 400,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run a command with isolated process group and safe tree termination on timeout."""
    if not cmd:
        return 126, "", "Empty command"
    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except OSError as exc:
        return 126, "", f"Exec error ({cmd[0]}): {exc}"

    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        grace_s = max(0.1, finalization_ms / 1000.0)
        if IS_WINDOWS:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                stdout, stderr = proc.communicate(timeout=grace_s)
            except subprocess.TimeoutExpired:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=_CREATE_NO_WINDOW,
                        timeout=5,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                stdout, stderr = proc.communicate()
        else:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=grace_s)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                stdout, stderr = proc.communicate()
        return 124, stdout or "", f"Timeout ({timeout_s}s): {' '.join(cmd)}"


def spawn_detached(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    log_fh: Any | None = None,
    no_window: bool = False,
) -> subprocess.Popen[Any]:
    """Spawn a detached background process across POSIX and Windows."""
    kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh if log_fh is not None else subprocess.DEVNULL,
        "stderr": subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL,
    }
    if IS_WINDOWS:
        base_flag = _CREATE_NO_WINDOW if no_window else _DETACHED_PROCESS
        kwargs["creationflags"] = base_flag | _CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
        kwargs["close_fds"] = True
    return subprocess.Popen(cmd, **kwargs)


def is_file_locked_os(path: Path) -> bool:
    """Return True if path (or its -wal/-shm sidecars) appears open/locked by another process."""
    targets = [p for p in (path, Path(f"{path}-wal"), Path(f"{path}-shm")) if p.exists()]
    if not targets:
        return False

    if IS_WINDOWS:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            kernel32.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_void_p,
            ]
            kernel32.CreateFileW.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.GetLastError.argtypes = []
            kernel32.GetLastError.restype = wintypes.DWORD

            invalid = ctypes.c_void_p(-1).value
            for target in targets:
                handle = kernel32.CreateFileW(str(target), 0xC0000000, 0, None, 3, 0x80, None)
                if handle and handle != invalid:
                    kernel32.CloseHandle(handle)
                    continue
                err = int(kernel32.GetLastError())
                if err in (2, 3):  # FILE_NOT_FOUND / PATH_NOT_FOUND
                    continue
                return True
            return False
        except Exception:
            return True

    fuser_bin = shutil.which("fuser")
    if fuser_bin:
        rc, _, _ = run_cmd_platform([fuser_bin, *[str(t) for t in targets]], timeout_s=5)
        return rc == 0

    lsof_bin = shutil.which("lsof")
    if lsof_bin:
        rc, out, _ = run_cmd_platform([lsof_bin, "-t", *[str(t) for t in targets]], timeout_s=5)
        return rc == 0 and bool(out.strip())

    proc_root = Path("/proc")
    if proc_root.is_dir():
        resolved_targets = {str(t.resolve()) for t in targets}
        my_pid = str(os.getpid())
        try:
            for pid_dir in proc_root.iterdir():
                if not pid_dir.name.isdigit() or pid_dir.name == my_pid:
                    continue
                fd_dir = pid_dir / "fd"
                try:
                    for fd_entry in fd_dir.iterdir():
                        try:
                            if os.readlink(fd_entry) in resolved_targets:
                                return True
                        except OSError:
                            continue
                except OSError:
                    continue
            return False
        except OSError:
            return True
    return True


def fast_dir_size_mb(root: Path, timeout_s: float = 6.0, max_entries: int = 20000) -> float:
    """Measure directory size in MiB via du -sk on POSIX or bounded scandir fallback."""
    try:
        resolved = root.resolve()
    except OSError:
        resolved = root
    if not resolved.is_dir():
        return 0.0
    if not IS_WINDOWS:
        du_bin = shutil.which("du")
        if du_bin:
            rc, out, _ = run_cmd_platform([du_bin, "-sk", str(resolved)], timeout_s=timeout_s)
            if rc == 0 and out.strip():
                try:
                    return round(int(out.split()[0]) / 1024.0, 1)
                except (ValueError, IndexError):
                    pass
    total_bytes = 0
    visited = 0
    stack: list[Path] = [resolved]
    while stack and visited < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    visited += 1
                    if visited > max_entries:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return round(total_bytes / (1024.0 * 1024.0), 1)


def open_external_target(target: str | Path) -> tuple[bool, str]:
    """Open an allowlisted http(s) URL, directory, or safe document with the OS handler."""
    raw = str(target).strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        return False, "invalid_target"

    safe_target: str | None = None
    parsed = urlsplit(raw)
    if parsed.scheme.lower() in {"http", "https"} and parsed.netloc and not any(ch.isspace() for ch in raw):
        safe_target = raw
    else:
        p = Path(raw).expanduser()
        if p.is_dir() or (p.is_file() and p.suffix.lower() in _SAFE_EXTERNAL_SUFFIXES):
            safe_target = str(p.resolve(strict=False))

    if safe_target is None:
        return False, "target_not_allowed"

    try:
        if IS_WINDOWS and hasattr(os, "startfile"):
            os.startfile(safe_target)  # type: ignore[attr-defined]
            return True, "startfile"
        opener = "open" if IS_MACOS else "xdg-open"
        opener_bin = shutil.which(opener)
        if not opener_bin:
            return False, f"{opener}_not_found"
        spawn_detached([opener_bin, safe_target])
        return True, opener
    except OSError as exc:
        return False, f"open_error:{type(exc).__name__}"


def is_windows_store_stub(path: str | Path | None) -> bool:
    """Return True if path points to a Microsoft Store WindowsApps alias stub."""
    if not path:
        return False
    norm = str(path).replace("\\", "/").lower()
    if "/microsoft/windowsapps/" in norm:
        return True
    parts = norm.split("/")
    return "microsoft" in parts and "windowsapps" in parts


def link_or_copy_dir(src: Path, dst: Path) -> str:
    """Link src->dst via symlink, Windows NTFS junction (mklink /J), or synced copy fallback."""
    if not src.is_dir():
        raise FileNotFoundError(f"Source directory not found: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink():
        try:
            if dst.resolve(strict=False) == src.resolve(strict=False):
                return "symlink"
        except OSError:
            pass
    try:
        os.symlink(src, dst, target_is_directory=True)
        return "symlink"
    except OSError:
        pass
    if (
        IS_WINDOWS
        and not dst.exists()
        and not any(ch in _CMD_META_CHARS for ch in str(src))
        and not any(ch in _CMD_META_CHARS for ch in str(dst))
    ):
        rc, _, _ = run_cmd_platform(["cmd", "/c", "mklink", "/J", str(dst), str(src)], timeout_s=15.0)
        if rc == 0 and dst.exists():
            return "junction"
    shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    return "copy"
