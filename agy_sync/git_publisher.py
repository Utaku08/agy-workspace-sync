"""agy_sync.git_publisher — Universal cross-platform QA, build, Git/GitHub release & CI engine."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .audit_log import record_audit_event
from .config import CONFIG_MOD as _cfg
from .credentials_bridge import (
    build_sanitized_subprocess_env,
    discover_credentials,
    resolve_github_token_in_memory,
)
from .project_optimizer import detect_project_stack
from .release_hygiene import (
    audit_built_artifacts_hygiene,
    audit_source_and_staged_hygiene,
)
from .security import atomic_backup_file, redact_secrets, scan_project_security

ProgressCB = Callable[[str, str], None] | None

_RE_REPO_SLUG = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$")
_RE_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RE_RUN_ID = re.compile(r"^[0-9]{1,20}$")
_RE_VERSION = re.compile(r"""^VERSION\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+[^'"]*)['"]""", re.M)
_RE_SECRET_QUICK = re.compile(
    r"ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,}|sk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
_RE_STAGED_BLOCKED = re.compile(r"^(?:dist/|\.env(?:$|\.))")
_RE_OLD_ZIP = re.compile(r"^.+?-v(\d+\.\d+\.\d+)-.*\.zip(?:\.sha256)?$")
_REQUIRED_GITIGNORE = ("dist/", ".env")

_ALLOWLISTED_BUILDERS: tuple[tuple[str, str, str, list[str]], ...] = (
    ("deb", "Debian Package (.deb)", "scripts/build_deb.py", [sys.executable, "scripts/build_deb.py", "--out-dir", "dist"]),
    ("portable_linux", "Linux Portable (.pyz)", "scripts/build_portable_linux.py", [sys.executable, "scripts/build_portable_linux.py"]),
    ("portable_zip", "Portable ZIP", "scripts/build_portable_zip.py", [sys.executable, "scripts/build_portable_zip.py", "--portable-marker", "--include-pyz"]),
    ("windows_standalone", "Windows Standalone ZIP", "scripts/build_windows_standalone.py", [sys.executable, "scripts/build_windows_standalone.py"]),
    ("windows_exe", "Windows EXE (PowerShell)", "scripts/windows/build_windows_exe.ps1", ["pwsh", "-NoProfile", "-File", "scripts/windows/build_windows_exe.ps1"]),
    ("sync_installs", "Sync Local Installs", "scripts/linux/sync_all_installs.sh", ["bash", "scripts/linux/sync_all_installs.sh"]),
    ("cargo_release", "Cargo Release Build", "Cargo.toml", ["cargo", "build", "--release"]),
)
_BUILDER_MAP = {bid: spec for spec in _ALLOWLISTED_BUILDERS for bid in (spec[0],)}


def _emit(cb: ProgressCB, step: str, msg: str) -> None:
    if cb is not None:
        try:
            cb(step, redact_secrets(msg))
        except Exception:
            pass


def _short_summary(stdout: str, stderr: str, limit: int = 240) -> str:
    txt = (stderr.strip() or stdout.strip() or "ok").replace("\r", " ")
    first_lines = " | ".join(ln.strip() for ln in txt.splitlines() if ln.strip())
    return redact_secrets(first_lines[:limit])


def extract_changelog_section(project_path: Path, version: str) -> str:
    """Extract the body of ## [X.Y.Z] or ## [vX.Y.Z] from project_path/CHANGELOG.md."""
    cl = Path(project_path) / "CHANGELOG.md"
    ver = str(version or "").strip().lstrip("v")
    if not ver or not cl.is_file():
        return ""
    try:
        text = cl.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    pat = re.compile(rf"^##\s*\[v?{re.escape(ver)}\][^\n]*\n(.*?)(?=^##\s|\Z)", re.M | re.S)
    m = pat.search(text)
    return m.group(1).strip() if m else ""


def _detect_version(proj: Path) -> str:
    for rel in ("agy_sync/config.py", "pyproject.toml", "package.json", "Cargo.toml"):
        p = proj / rel
        if not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rel == "package.json":
            try:
                v = json.loads(txt).get("version")
                if isinstance(v, str) and v.strip():
                    return v.strip()
            except json.JSONDecodeError:
                pass
        else:
            rx = _RE_VERSION if rel.endswith(".py") else re.compile(r"""^version\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+[^'"]*)['"]""", re.M)
            if (m := rx.search(txt)):
                return m.group(1)
    return "0.1.0"


def _check_gh_auth(proj: Path) -> tuple[bool, bool, str]:
    if not shutil.which("gh"):
        return False, False, "gh CLI not installed"
    rc, out, err = _cfg.run_cmd(["gh", "auth", "status"], cwd=proj, timeout_s=15.0)
    return True, rc == 0, _short_summary(out, err)


def _check_gpg_ready(proj: Path, key_id: str = "") -> tuple[bool, str]:
    if not shutil.which("gpg"):
        return False, "gpg not installed"
    cmd = ["gpg", "--list-secret-keys", "--keyid-format", "LONG", *([key_id] if key_id else [])]
    rc, out, err = _cfg.run_cmd(cmd, cwd=proj, timeout_s=10.0)
    ok = rc == 0 and any(ln.startswith("sec") for ln in out.splitlines())
    return ok, "secret key ready" if ok else _short_summary(out, err)


def _ast_check_cycles(proj: Path) -> tuple[bool, str]:
    py_files = [p for p in proj.glob("*/*.py") if ".git" not in p.parts and "tests" not in p.parts]
    if not py_files:
        return True, "no multi-module python package"
    pkg_stems = {f"{p.parent.name}.{p.stem}": p for p in py_files}
    by_pkg: dict[str, dict[str, set[str]]] = {}
    for full, p in pkg_stems.items():
        pkg, stem = full.split(".", 1)
        by_pkg.setdefault(pkg, {}).setdefault(stem, set())
    for full, p in pkg_stems.items():
        pkg, stem = full.split(".", 1)
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
        except (OSError, SyntaxError):
            continue
        graph = by_pkg[pkg]
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                tgts = [node.module.split(".")[0]] if node.module else [al.name for al in node.names]
                graph[stem].update(t for t in tgts if t in graph)
    for pkg, graph in by_pkg.items():
        state: dict[str, int] = {}

        def _dfs(u: str) -> str | None:
            state[u] = 1
            for v in sorted(graph.get(u, ())):
                st = state.get(v, 0)
                if st == 1:
                    return f"{pkg}.{u} -> {pkg}.{v}"
                if st == 0:
                    cyc = _dfs(v)
                    if cyc:
                        return cyc
            state[u] = 2
            return None

        for node_name in sorted(graph):
            if state.get(node_name, 0) == 0:
                cyc = _dfs(node_name)
                if cyc:
                    return False, f"cycle detected: {cyc}"
    return True, "0 cycles (AST)"


def _check_cycles(proj: Path) -> tuple[bool, str]:
    if shutil.which("graphify") and (proj / "graphify-out" / "graph.json").is_file():
        rc, out, err = _cfg.run_cmd(["graphify", "cycles"], cwd=proj, timeout_s=30.0)
        combined = f"{out}\n{err}"
        ok = rc == 0 and "No circular import dependencies detected" in combined
        return ok, _short_summary(out, err)
    return _ast_check_cycles(proj)


def _run_cmd_env(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_s: float = 30.0,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    if env is None:
        return _cfg.run_cmd(cmd, cwd=cwd, timeout_s=timeout_s)
    try:
        r = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            env=env,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout_s:.0f}s"
    except Exception as exc:
        return 1, "", redact_secrets(str(exc))


def _gh_api_request(
    method: str,
    path: str,
    token: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout_s: float = 15.0,
) -> tuple[bool, int, dict[str, Any], str]:
    """Stdlib GitHub REST API fallback when `gh` CLI is unavailable (RAM token only)."""
    if not token:
        return False, 0, {}, "no_token"
    url = f"https://api.github.com{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method.upper(),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "agy-workspace-sync",
            "X-GitHub-Api-Version": "2022-11-28",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(262_144).decode("utf-8", errors="replace")
            obj = json.loads(raw) if raw.strip() else {}
            return True, int(resp.status), obj if isinstance(obj, dict) else {}, ""
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read(16_384).decode("utf-8", errors="ignore")
        except Exception:
            err_body = str(exc)
        return False, int(exc.code), {}, redact_secrets(err_body)[:240]
    except Exception as exc:
        return False, 0, {}, redact_secrets(str(exc))[:240]


def _collect_release_artifacts(proj: Path) -> list[Path]:
    """Collect candidate release artifacts from dist/ and app/build/outputs/apk/."""
    found: list[Path] = []
    exts = (".apk", ".deb", ".zip", ".pyz", ".tar.gz", ".tgz")
    dist_dir = proj / "dist"
    if dist_dir.is_dir():
        for p in sorted(dist_dir.iterdir()):
            if p.is_file() and p.name.lower().endswith(exts):
                found.append(p)
    apk_root = proj / "app" / "build" / "outputs" / "apk"
    if apk_root.is_dir():
        for p in sorted(apk_root.rglob("*.apk")):
            if p.is_file():
                found.append(p)
    return found


def _scan_pii_quick(proj: Path, cfg: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    res = audit_source_and_staged_hygiene(proj, cfg or {})
    hits = [f"{b.get('file', '?')}: {b.get('detail', b.get('kind', 'leak'))}" for b in (res.get("blockers") or [])]
    return bool(res.get("ok", False)), hits


def _write_scoped_sha256sums(dist_dir: Path, version: str, *, gpg_sign: bool = False, gpg_key_id: str = "", dry_run: bool = False) -> dict[str, Any]:
    if not dist_dir.is_dir():
        return {"ok": False, "count": 0, "sums_file": None, "asc_file": None}
    cands = [dist_dir / n for n in ("agy-workspace-sync-linux-portable.pyz", "agy-workspace-sync-linux-x64", "Agy-Workspace-Sync.exe") if (dist_dir / n).is_file()]
    cands += sorted(dist_dir.glob(f"*-v{version}-*.zip")) + sorted(dist_dir.glob(f"*_{version}-*.deb"))
    if not cands:
        cands = sorted(p for p in dist_dir.iterdir() if p.is_file() and p.name not in ("SHA256SUMS", "SHA256SUMS.asc") and not p.name.endswith(".sha256"))
    if not cands:
        return {"ok": False, "count": 0, "sums_file": None, "asc_file": None}
    sums_p, asc_p = dist_dir / "SHA256SUMS", dist_dir / "SHA256SUMS.asc"
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in cands]
    if dry_run:
        return {"ok": True, "count": len(cands), "sums_file": str(sums_p), "asc_file": str(asc_p) if gpg_sign else None}
    _cfg.atomic_write(sums_p, "\n".join(lines) + "\n", dry_run=False)
    signed = False
    if gpg_sign and shutil.which("gpg"):
        cmd = ["gpg", "--armor", "--detach-sign", "--yes", "-o", str(asc_p), *(["--local-user", gpg_key_id] if gpg_key_id else []), str(sums_p)]
        rc, _, _ = _cfg.run_cmd(cmd, cwd=dist_dir, timeout_s=30.0)
        signed = rc == 0 and asc_p.is_file()
    return {"ok": True, "count": len(cands), "sums_file": str(sums_p), "asc_file": str(asc_p) if signed else None}


def _clean_old_dist(dist_dir: Path, version: str, dry_run: bool) -> list[str]:
    removed: list[str] = []
    if not dist_dir.is_dir():
        return removed
    for p in sorted(dist_dir.iterdir()):
        if not p.is_file():
            continue
        m = _RE_OLD_ZIP.match(p.name)
        if m and m.group(1) != version:
            removed.append(p.name)
            if not dry_run:
                try:
                    p.unlink()
                except OSError:
                    pass
    return removed


def run_project_qa(project_path: Path, cfg: dict[str, Any], *, progress_cb: ProgressCB = None) -> dict[str, Any]:
    """Run detected stack T0 gates (shell=False, isolated tmp cache, bounded timeouts)."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    if not proj.is_dir():
        return {"ok": False, "project": str(proj), "checks": [{"name": "project", "status": "fail", "exit_code": 1, "duration_s": 0.0, "summary": "directory not found"}]}
    stack = detect_project_stack(proj)
    env = {**os.environ, **stack["cache_isolation"]["env"]}
    tmp_dir, checks = stack["cache_isolation"]["tmp_dir"], []
    def _run_gate(name: str, cmd: list[str], timeout_s: float = 120.0) -> None:
        _emit(progress_cb, "qa", f"Running {name}...")
        t0 = time.monotonic()
        rc, out, err = _cfg.run_cmd(cmd, cwd=proj, timeout_s=timeout_s, env=env)
        checks.append({"name": name, "status": "pass" if rc == 0 else "fail", "exit_code": rc, "duration_s": round(time.monotonic() - t0, 2), "summary": _short_summary(out, err)})

    if "python" in stack["stacks"]:
        py_files = [str(p.relative_to(proj)) for p in sorted(proj.rglob("*.py")) if not any(part in {".git", ".venv", "venv", "__pycache__", "build", "dist", "node_modules"} for part in p.parts)][:200]
        if py_files:
            _run_gate("py_compile", [sys.executable, "-m", "py_compile", *py_files], 60.0)
        if (proj / "tests").is_dir() and shutil.which("pytest"):
            _run_gate("pytest", ["pytest", "-o", f"cache_dir={Path(tmp_dir) / 'pytest_cache'}", "-q", "tests/"], 180.0)
        if shutil.which("ruff") and (proj / "pyproject.toml").is_file():
            _run_gate("ruff", ["ruff", "check", "."], 60.0)
    if "rust" in stack["stacks"] and shutil.which("cargo"):
        _run_gate("cargo_check", ["cargo", "check"], 180.0)
    if "node" in stack["stacks"]:
        if (proj / "tsconfig.json").is_file() and shutil.which("npx"):
            _run_gate("tsc", ["npx", "tsc", "--noEmit"], 120.0)
        elif shutil.which("npm"):
            _run_gate("npm_test", ["npm", "test"], 120.0)
    if "shell" in stack["stacks"] and shutil.which("bash"):
        for sh_rel in stack.get("shell_files") or []:
            _run_gate(f"bash_n:{sh_rel}", ["bash", "-n", sh_rel], 15.0)
    t0 = time.monotonic()
    cyc_ok, cyc_msg = _check_cycles(proj)
    checks.append({"name": "cycles", "status": "pass" if cyc_ok else "fail", "exit_code": 0 if cyc_ok else 1, "duration_s": round(time.monotonic() - t0, 2), "summary": cyc_msg})
    t0 = time.monotonic()
    pii_ok, pii_hits = _scan_pii_quick(proj, cfg)
    checks.append({"name": "pii_secret_scan", "status": "pass" if pii_ok else "fail", "exit_code": 0 if pii_ok else 1, "duration_s": round(time.monotonic() - t0, 2), "summary": "0 leaks" if pii_ok else "; ".join(pii_hits[:5])})
    all_ok = all(c["status"] == "pass" for c in checks)
    record_audit_event("INFO" if all_ok else "WARN", "git_publisher", f"QA {'PASS' if all_ok else 'FAIL'} for {proj.name} ({sum(1 for c in checks if c['status']=='pass')}/{len(checks)})", project=proj.name, code="QA_PASS" if all_ok else "QA_FAIL")
    return {"ok": all_ok, "project": str(proj), "checks": checks}


def detect_project_builders(project_path: Path) -> list[dict[str, Any]]:
    """Discover allowlisted build targets for a project (zero sudo)."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    found: list[dict[str, Any]] = []
    for bid, label, marker, cmd in _ALLOWLISTED_BUILDERS:
        if (proj / marker).is_file():
            avail = True
            if bid == "deb" and not shutil.which("dpkg-deb"):
                avail = False
            elif bid == "windows_exe" and not (shutil.which("pwsh") or shutil.which("powershell")):
                avail = False
            elif bid == "cargo_release" and not shutil.which("cargo"):
                avail = False
            found.append({"id": bid, "label": label, "marker": marker, "cmd": cmd, "available": avail})
    # Universal Android/Gradle APK detection
    has_gradle_app = (proj / "app" / "build.gradle").is_file() or (proj / "app" / "build.gradle.kts").is_file()
    gradlew_p = proj / ("gradlew.bat" if os.name == "nt" else "gradlew")
    if has_gradle_app or gradlew_p.is_file():
        cmd_g = [str(gradlew_p), "assembleRelease"] if gradlew_p.is_file() else ["gradle", "assembleRelease"]
        avail_g = gradlew_p.is_file() or bool(shutil.which("gradle"))
        found.append({"id": "android_apk", "label": "Android APK (Gradle)", "marker": "gradlew" if gradlew_p.is_file() else "app/build.gradle", "cmd": cmd_g, "available": avail_g})
    # Universal Node build script detection
    pkg_json = proj / "package.json"
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(pkg, dict) and isinstance(pkg.get("scripts"), dict) and pkg["scripts"].get("build"):
                found.append({"id": "node_build", "label": "Node Build (npm run build)", "marker": "package.json", "cmd": ["npm", "run", "build"], "available": bool(shutil.which("npm"))})
        except (OSError, ValueError):
            pass
    return found


def run_project_build(
    project_path: Path,
    targets: list[str],
    *,
    dry_run: bool = True,
    progress_cb: ProgressCB = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute allowlisted build targets (shell=False, 0 sudo) and write scoped dist/SHA256SUMS."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    if not proj.is_dir():
        return {"ok": False, "dry_run": dry_run, "project": str(proj), "error": "directory not found", "results": [], "checksums": None}
    conf = cfg or {}
    version = _detect_version(proj)
    dist_dir = proj / "dist"
    available = {b["id"]: b for b in detect_project_builders(proj)}
    allowed_ids = set(_BUILDER_MAP.keys()) | set(available.keys()) | {"android_apk", "node_build"}
    selected = [t for t in dict.fromkeys(targets or []) if t in available and t in allowed_ids]
    rejected = [t for t in (targets or []) if t not in allowed_ids]
    if rejected:
        return {"ok": False, "dry_run": dry_run, "project": str(proj), "error": f"disallowed builder(s): {', '.join(rejected)}", "results": [], "checksums": None}

    removed = _clean_old_dist(dist_dir, version, dry_run=dry_run) if conf.get("release_clean_old_dist", True) else []
    results: list[dict[str, Any]] = []
    if dry_run:
        for bid in selected:
            spec = available[bid]
            results.append({"id": bid, "status": "dry_run" if spec["available"] else "unavailable", "exit_code": 0, "summary": " ".join(spec["cmd"])})
        sums = _write_scoped_sha256sums(dist_dir, version, gpg_sign=bool(conf.get("gpg_sign_tags", False)), gpg_key_id=str(conf.get("gpg_key_id") or ""), dry_run=True)
        return {"ok": True, "dry_run": True, "project": str(proj), "version": version, "cleaned_old": removed, "results": results, "checksums": sums}

    with _cfg.WorkspaceLock("agy-workspace-sync") as lock:
        if hasattr(lock, "acquired") and not lock.acquired:
            return {"ok": False, "dry_run": False, "project": str(proj), "error": "WorkspaceLock busy", "results": [], "checksums": None}
        dist_dir.mkdir(parents=True, exist_ok=True)
        for bid in selected:
            spec = available[bid]
            if not spec["available"]:
                results.append({"id": bid, "status": "skipped", "exit_code": 0, "summary": "toolchain unavailable"})
                continue
            _emit(progress_cb, "build", f"Building {spec['label']}...")
            rc, out, err = _cfg.run_cmd(spec["cmd"], cwd=proj, timeout_s=300.0)
            results.append({"id": bid, "status": "pass" if rc == 0 else "fail", "exit_code": rc, "summary": _short_summary(out, err)})
        gpg_sign = bool(conf.get("gpg_sign_tags", False))
        gpg_key = str(conf.get("gpg_key_id") or "")
        if gpg_sign:
            gpg_ok, _ = _check_gpg_ready(proj, gpg_key)
            gpg_sign = gpg_ok
        sums = _write_scoped_sha256sums(dist_dir, version, gpg_sign=gpg_sign, gpg_key_id=gpg_key, dry_run=False)

    all_ok = all(r["status"] != "fail" for r in results)
    record_audit_event("INFO" if all_ok else "WARN", "git_publisher", f"Build {'OK' if all_ok else 'FAIL'} for {proj.name} v{version} ({len(results)} targets)", project=proj.name, code="BUILD_OK" if all_ok else "BUILD_FAIL")
    return {"ok": all_ok, "dry_run": False, "project": str(proj), "version": version, "cleaned_old": removed, "results": results, "checksums": sums}


def preflight_publish(project_path: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Read-only publish preflight: git state, gh auth, GPG, .gitignore, cycles, PII & builders."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    blockers: list[str] = []
    warnings: list[str] = []
    git_state: dict[str, Any] = {"is_repo": False, "branch": "", "dirty": False, "ahead": 0, "behind": 0, "has_origin": False}

    if not proj.is_dir():
        return {"ready": False, "blockers": ["project directory not found"], "warnings": [], "git_state": git_state, "gh_ready": False, "gpg_ready": False, "builders": [], "suggested_tag": "v0.1.0"}

    version = _detect_version(proj)
    suggested_tag = f"v{version}"
    if (proj / ".git").is_dir() and shutil.which("git"):
        git_state["is_repo"] = True
        _, br_out, _ = _cfg.run_cmd(["git", "branch", "--show-current"], cwd=proj, timeout_s=10.0)
        git_state["branch"] = br_out.strip() or str(cfg.get("github_default_branch") or "main")
        _, st_out, _ = _cfg.run_cmd(["git", "status", "--porcelain"], cwd=proj, timeout_s=10.0)
        git_state["dirty"] = bool(st_out.strip())
        rc_org, org_out, _ = _cfg.run_cmd(["git", "remote", "get-url", "origin"], cwd=proj, timeout_s=10.0)
        git_state["has_origin"] = rc_org == 0 and bool(org_out.strip())
        if git_state["has_origin"]:
            _cfg.run_cmd(["git", "fetch", "--dry-run", "origin"], cwd=proj, timeout_s=15.0)
            rc_rv, rv_out, _ = _cfg.run_cmd(["git", "rev-list", "--left-right", "--count", f"origin/{git_state['branch']}...HEAD"], cwd=proj, timeout_s=10.0)
            if rc_rv == 0 and len(rv_out.strip().split()) == 2:
                parts = rv_out.strip().split()
                git_state["behind"], git_state["ahead"] = int(parts[0]), int(parts[1])
                if git_state["behind"] > 0:
                    warnings.append(f"origin/{git_state['branch']} is ahead by {git_state['behind']} commit(s); merge required before push")
    else:
        warnings.append("git repository not initialized yet")

    gi = proj / ".gitignore"
    if gi.is_file():
        gi_lines = {ln.strip() for ln in gi.read_text(encoding="utf-8", errors="replace").splitlines()}
        for req in _REQUIRED_GITIGNORE:
            if req not in gi_lines:
                blockers.append(f".gitignore missing required entry: {req}")
    else:
        blockers.append("missing .gitignore (must exclude dist/ and .env)")

    gh_inst, gh_ready, gh_msg = _check_gh_auth(proj)
    creds_summary: dict[str, Any] | None = None
    if cfg.get("auto_detect_credentials", True):
        creds_summary = discover_credentials(cfg, probe_network=False)
        if not gh_ready and creds_summary.get("github_ready"):
            gh_ready = True
    if not gh_ready:
        warnings.append(f"gh auth not ready: {gh_msg}" if gh_inst else "gh CLI not installed")

    gpg_ready, gpg_msg = _check_gpg_ready(proj, str(cfg.get("gpg_key_id") or ""))
    if cfg.get("gpg_sign_tags", False) and not gpg_ready:
        warnings.append(f"gpg_sign_tags enabled but key unavailable: {gpg_msg}")

    cyc_ok, cyc_msg = _check_cycles(proj)
    if not cyc_ok:
        (blockers if cfg.get("release_block_on_cycles", True) else warnings).append(cyc_msg)

    pii_ok, pii_hits = _scan_pii_quick(proj, cfg)
    if not pii_ok:
        msg = f"PII/secret scan found {len(pii_hits)} issue(s): {pii_hits[0]}"
        (blockers if cfg.get("release_block_on_pii", True) else warnings).append(msg)

    if cfg.get("release_scan_artifacts", True):
        artifacts = _collect_release_artifacts(proj)
        if artifacts:
            art_res = audit_built_artifacts_hygiene(proj, artifacts, cfg)
            if not art_res.get("ok", True):
                ab = art_res.get("blockers") or []
                msg = f"Artifact hygiene blocked {len(ab)} issue(s): {ab[0].get('artifact', '?')}:{ab[0].get('entry', '')} ({ab[0].get('detail', '')})"
                (blockers if cfg.get("release_block_on_pii", True) else warnings).append(msg)

    builders = detect_project_builders(proj)
    cl_path = proj / "CHANGELOG.md"
    if cl_path.is_file():
        if not extract_changelog_section(proj, version):
            warnings.append(f"CHANGELOG.md missing non-empty section for [{version}]")
        rm_path = proj / "README.md"
        if rm_path.is_file():
            try:
                if version not in rm_path.read_text(encoding="utf-8", errors="replace"):
                    warnings.append(f"README.md does not reference version {version}")
            except OSError:
                pass
    out_pre: dict[str, Any] = {"ready": len(blockers) == 0, "blockers": blockers, "warnings": warnings, "git_state": git_state, "gh_ready": gh_ready, "gpg_ready": gpg_ready, "builders": builders, "suggested_tag": suggested_tag}
    if creds_summary is not None:
        out_pre["credentials"] = creds_summary
    return out_pre


def fetch_ci_failed_logs(project_path: Path, run_id: str = "") -> dict[str, Any]:
    """Fetch failed GitHub Actions logs via gh CLI, redact secrets & save to .agent/reports/ci_fail.log."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    if not shutil.which("gh"):
        return {"ok": False, "error": "gh CLI not installed", "run_id": "", "log_path": None, "summary": ""}
    rid = str(run_id or "").strip()
    if rid and not _RE_RUN_ID.fullmatch(rid):
        return {"ok": False, "error": "invalid run_id", "run_id": rid, "log_path": None, "summary": ""}
    if not rid:
        rc_l, out_l, err_l = _cfg.run_cmd(
            ["gh", "run", "list", "--status", "failure", "--limit", "1", "--json", "databaseId"], cwd=proj, timeout_s=20.0
        )
        if rc_l != 0:
            return {"ok": False, "error": _short_summary(out_l, err_l), "run_id": "", "log_path": None, "summary": ""}
        try:
            items = json.loads(out_l or "[]")
            rid = str(items[0]["databaseId"]) if items else ""
        except (ValueError, KeyError, IndexError):
            rid = ""
    if not rid or not _RE_RUN_ID.fullmatch(rid):
        return {"ok": False, "error": "no failed workflow run found", "run_id": "", "log_path": None, "summary": ""}
    rc, out, err = _cfg.run_cmd(["gh", "run", "view", rid, "--log-failed"], cwd=proj, timeout_s=60.0)
    redacted = redact_secrets(out if out.strip() else err)
    if rc != 0 and not redacted.strip():
        return {"ok": False, "error": "failed to fetch CI logs", "run_id": rid, "log_path": None, "summary": ""}
    log_p = proj / ".agent" / "reports" / "ci_fail.log"
    with _cfg.WorkspaceLock("agy-workspace-sync"):
        if log_p.is_file():
            atomic_backup_file(log_p, dry_run=False)
        log_p.parent.mkdir(parents=True, exist_ok=True)
        _cfg.atomic_write(log_p, redacted + ("\n" if not redacted.endswith("\n") else ""), dry_run=False, private=True)
    summary = " | ".join([ln.strip() for ln in redacted.splitlines() if ln.strip()][-6:])[:300]
    record_audit_event("ERROR", "git_publisher", f"CI run {rid} failed for {proj.name}", detail=summary, project=proj.name, code="CI_FAIL")
    return {"ok": True, "run_id": rid, "log_path": str(log_p), "summary": summary}


def execute_publish(
    project_path: Path,
    params: dict[str, Any],
    cfg: dict[str, Any],
    *,
    dry_run: bool = True,
    progress_cb: ProgressCB = None,
) -> dict[str, Any]:
    """Safe, idempotent Git/GitHub release publisher (never --force, never commits dist/.env)."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    owner = str(params.get("owner") or cfg.get("github_default_owner") or "Utaku08").strip()
    repo_name = str(params.get("repo_name") or proj.name).strip()
    repo_slug = str(params.get("repo") or f"{owner}/{repo_name}").strip()
    visibility = str(params.get("visibility") or cfg.get("github_default_visibility") or "public").strip().lower()
    branch = str(params.get("branch") or cfg.get("github_default_branch") or "main").strip()
    version = _detect_version(proj)
    tag = str(params.get("tag") or f"v{version}").strip()
    commit_msg = str(params.get("commit_message") or f"feat(release): publish {repo_name} {tag}").strip()
    description = str(params.get("description") or "").strip()
    topics = [t.strip().lower() for t in (params.get("topics") or []) if isinstance(t, str) and t.strip()][:20]

    if not _RE_REPO_SLUG.fullmatch(repo_slug):
        return {"ok": False, "dry_run": dry_run, "error": f"invalid repo slug: {repo_slug}", "steps": []}
    if visibility not in ("public", "private"):
        return {"ok": False, "dry_run": dry_run, "error": "visibility must be public or private", "steps": []}
    if not _RE_TAG.fullmatch(tag):
        return {"ok": False, "dry_run": dry_run, "error": f"invalid tag: {tag}", "steps": []}

    pre = preflight_publish(proj, cfg)
    if not pre["ready"]:
        return {"ok": False, "dry_run": dry_run, "error": "preflight blocked", "blockers": pre["blockers"], "steps": []}

    if cfg.get("release_block_on_tests_fail", True) and params.get("run_qa", False):
        qa = run_project_qa(proj, cfg, progress_cb=progress_cb)
        if not qa["ok"]:
            return {"ok": False, "dry_run": dry_run, "error": "QA gate failed", "qa": qa, "steps": []}

    steps: list[dict[str, Any]] = []

    def _rec(name: str, ok: bool, detail: str) -> None:
        steps.append({"step": name, "ok": ok, "detail": redact_secrets(detail)})
        _emit(progress_cb, name, detail)

    if dry_run:
        _rec("preflight", True, f"ready for {repo_slug} ({visibility}) tag={tag} branch={branch}")
        _rec("git_sync", True, f"would fetch origin --tags and merge -X ours --no-edit origin/{branch} if diverged (no --force)")
        _rec("git_commit_tag", True, f"would stage safely (guard dist/.env), commit '{commit_msg}' & tag {tag}")
        _rec("git_push", True, f"would push {branch} FIRST (verify HEAD == origin/{branch}), then {tag}")
        if cfg.get("release_watch_ci", True):
            _rec("ci_watch", True, f"would watch CI for {tag} via gh run watch")
        if cfg.get("release_download_assets", True):
            _rec("assets", True, f"would download release {tag} assets to dist/ & verify zips")
        return {"ok": True, "dry_run": True, "repo": repo_slug, "tag": tag, "branch": branch, "steps": steps}

    author_name = str(params.get("git_author_name") or cfg.get("git_author_name") or "Johan Crokaert").strip()
    author_email = str(params.get("git_author_email") or cfg.get("git_author_email") or "agata.sensei@gmail.com").strip()
    gpg_key = str(cfg.get("gpg_key_id") or "").strip()
    use_gpg = bool(cfg.get("gpg_sign_tags", False) and pre["gpg_ready"])
    gh_cli_avail = bool(shutil.which("gh"))
    gh_token, _gh_src = resolve_github_token_in_memory(cfg) if cfg.get("auto_detect_credentials", True) else ("", "none")
    gh_env = build_sanitized_subprocess_env(gh_token=gh_token) if gh_token else build_sanitized_subprocess_env()
    gh_ready = bool(pre["gh_ready"]) or bool(gh_token)

    with _cfg.WorkspaceLock("agy-workspace-sync") as lock:
        if hasattr(lock, "acquired") and not lock.acquired:
            return {"ok": False, "dry_run": False, "error": "WorkspaceLock busy", "steps": steps}

        if not (proj / ".git").is_dir():
            rc, out, err = _cfg.run_cmd(["git", "init", "-b", branch], cwd=proj, timeout_s=15.0)
            _rec("git_init", rc == 0, _short_summary(out, err))
            if rc != 0:
                return {"ok": False, "dry_run": False, "error": "git init failed", "steps": steps}

        for k, v in (("user.name", author_name), ("user.email", author_email)):
            _, cur, _ = _cfg.run_cmd(["git", "config", "--get", k], cwd=proj, timeout_s=10.0)
            if not cur.strip() and v:
                _cfg.run_cmd(["git", "config", k, v], cwd=proj, timeout_s=10.0)

        rc_org, _, _ = _cfg.run_cmd(["git", "remote", "get-url", "origin"], cwd=proj, timeout_s=10.0)
        if rc_org == 0:
            _cfg.run_cmd(["git", "fetch", "origin", "--tags"], cwd=proj, timeout_s=45.0)
            rc_cnt, out_cnt, _ = _cfg.run_cmd(["git", "rev-list", "--count", f"HEAD..origin/{branch}"], cwd=proj, timeout_s=10.0)
            behind_cnt = int(out_cnt.strip()) if rc_cnt == 0 and out_cnt.strip().isdigit() else 0
            if behind_cnt > 0:
                rc_mg, out_mg, err_mg = _cfg.run_cmd(["git", "merge", "-X", "ours", "--no-edit", f"origin/{branch}"], cwd=proj, timeout_s=45.0)
                if rc_mg != 0 and "not something we can merge" not in (out_mg + err_mg):
                    _cfg.run_cmd(["git", "merge", "--abort"], cwd=proj, timeout_s=15.0)
                    _rec("git_merge", False, _short_summary(out_mg, err_mg))
                    return {"ok": False, "dry_run": False, "error": "origin divergence conflict — aborted cleanly", "steps": steps}
            _rec("git_sync", True, f"synced with origin/{branch}" + (f" (merged {behind_cnt} commit(s) -X ours)" if behind_cnt > 0 else ""))

        _cfg.run_cmd(["git", "add", "-A"], cwd=proj, timeout_s=30.0)
        _, staged, _ = _cfg.run_cmd(["git", "diff", "--cached", "--name-only"], cwd=proj, timeout_s=15.0)
        bad_staged = [ln for ln in staged.splitlines() if _RE_STAGED_BLOCKED.search(ln.strip())]
        if bad_staged:
            _cfg.run_cmd(["git", "reset", "-q"], cwd=proj, timeout_s=15.0)
            _rec("stage_guard", False, f"blocked staged artifact(s): {', '.join(bad_staged[:5])}")
            return {"ok": False, "dry_run": False, "error": "refused to commit dist/ or .env", "steps": steps}

        rc_q, _, _ = _cfg.run_cmd(["git", "diff", "--cached", "--quiet"], cwd=proj, timeout_s=15.0)
        if rc_q != 0:
            rc_c, out_c, err_c = _cfg.run_cmd(["git", "commit", "-m", commit_msg], cwd=proj, timeout_s=30.0)
            _rec("git_commit", rc_c == 0, _short_summary(out_c, err_c))
            if rc_c != 0:
                return {"ok": False, "dry_run": False, "error": "git commit failed", "steps": steps}
        else:
            _rec("git_commit", True, "no staged changes")

        rc_tv, _, _ = _cfg.run_cmd(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], cwd=proj, timeout_s=10.0)
        if rc_tv != 0:
            tag_cmd = ["git", "tag", "-s" if use_gpg else "-a", tag, "-m", f"Release {tag}"]
            if use_gpg and gpg_key:
                tag_cmd.extend(["-u", gpg_key])
            rc_t, out_t, err_t = _cfg.run_cmd(tag_cmd, cwd=proj, timeout_s=30.0)
            _rec("git_tag", rc_t == 0, _short_summary(out_t, err_t))
            if rc_t != 0:
                return {"ok": False, "dry_run": False, "error": "git tag failed", "steps": steps}
        else:
            _rec("git_tag", True, f"tag {tag} already exists")

        remote_url = f"https://github.com/{repo_slug}.git"
        if rc_org != 0:
            if gh_cli_avail and gh_ready:
                rc_v, _, _ = _run_cmd_env(["gh", "repo", "view", repo_slug], cwd=proj, timeout_s=20.0, env=gh_env)
                if rc_v == 0:
                    _cfg.run_cmd(["git", "remote", "add", "origin", remote_url], cwd=proj, timeout_s=10.0)
                else:
                    rc_cr, out_cr, err_cr = _run_cmd_env(["gh", "repo", "create", repo_slug, f"--{visibility}", "--source=.", "--remote=origin", "--push"], cwd=proj, timeout_s=60.0, env=gh_env)
                    _rec("gh_repo_create", rc_cr == 0, _short_summary(out_cr, err_cr))
            elif gh_token:
                ok_v, _, _, _ = _gh_api_request("GET", f"/repos/{repo_slug}", gh_token)
                if not ok_v:
                    ok_c, code_c, _, err_c = _gh_api_request("POST", "/user/repos", gh_token, {"name": repo_name, "private": visibility == "private", "description": description})
                    _rec("gh_api_repo_create", ok_c, f"http {code_c}" if ok_c else err_c)
                _cfg.run_cmd(["git", "remote", "add", "origin", remote_url], cwd=proj, timeout_s=10.0)
            else:
                _cfg.run_cmd(["git", "remote", "add", "origin", remote_url], cwd=proj, timeout_s=10.0)

        if gh_ready and cfg.get("release_update_repo_meta", True) and (description or topics):
            if gh_cli_avail:
                edit_cmd = ["gh", "repo", "edit", repo_slug]
                if description:
                    edit_cmd.extend(["--description", description])
                for tp in topics:
                    edit_cmd.extend(["--add-topic", tp])
                rc_e, out_e, err_e = _run_cmd_env(edit_cmd, cwd=proj, timeout_s=30.0, env=gh_env)
                _rec("gh_repo_meta", rc_e == 0, _short_summary(out_e, err_e))
            elif gh_token:
                meta_payload: dict[str, Any] = {}
                if description:
                    meta_payload["description"] = description
                if topics:
                    meta_payload["topics"] = topics
                ok_m, code_m, _, err_m = _gh_api_request("PATCH", f"/repos/{repo_slug}", gh_token, meta_payload)
                _rec("gh_api_repo_meta", ok_m, f"http {code_m}" if ok_m else err_m)

        rc_pb, out_pb, err_pb = _run_cmd_env(["git", "push", "-u", "origin", branch], cwd=proj, timeout_s=120.0, env=gh_env)
        _rec("git_push_branch", rc_pb == 0, _short_summary(out_pb, err_pb))
        if rc_pb != 0:
            return {"ok": False, "dry_run": False, "error": f"git push {branch} failed; aborted before pushing tag {tag}", "steps": steps}
        rc_h, out_h, _ = _cfg.run_cmd(["git", "rev-parse", "HEAD"], cwd=proj, timeout_s=10.0)
        rc_o, out_o, _ = _cfg.run_cmd(["git", "rev-parse", f"origin/{branch}"], cwd=proj, timeout_s=10.0)
        if rc_h == 0 and rc_o == 0 and out_h.strip() and out_o.strip() and out_h.strip() != out_o.strip():
            _rec("git_verify_sync", False, f"HEAD={out_h.strip()[:12]} != origin/{branch}={out_o.strip()[:12]}")
            return {"ok": False, "dry_run": False, "error": f"branch desync after push: HEAD != origin/{branch}", "steps": steps}
        rc_pt, out_pt, err_pt = _run_cmd_env(["git", "push", "origin", tag], cwd=proj, timeout_s=120.0, env=gh_env)
        _rec("git_push_tag", rc_pt == 0, _short_summary(out_pt, err_pt))
        if rc_pt != 0:
            return {"ok": False, "dry_run": False, "error": f"git push {tag} failed", "steps": steps}

    if gh_ready:
        err_res = _watch_ci_and_sync_assets(
            proj, repo_slug, tag, branch, version, use_gpg=use_gpg, gpg_key=gpg_key, cfg=cfg, rec=_rec, gh_env=gh_env, gh_token=gh_token, gh_cli_avail=gh_cli_avail
        )
        if err_res is not None:
            err_res["steps"] = steps
            return err_res

    record_audit_event("INFO", "git_publisher", f"Published {repo_slug} {tag} ({len(steps)} steps)", project=proj.name, code="PUBLISH_OK")
    return {"ok": True, "dry_run": False, "repo": repo_slug, "tag": tag, "branch": branch, "steps": steps}


def _is_uploadable(name: str) -> bool:
    return name.endswith(("windows-standalone.zip", ".deb", ".apk", ".pyz", ".sha256")) or name == "SHA256SUMS.asc"


def _watch_ci_and_sync_assets(
    proj: Path, repo_slug: str, tag: str, branch: str, version: str, *,
    use_gpg: bool, gpg_key: str, cfg: dict[str, Any], rec: Callable[[str, bool, str], None],
    gh_env: dict[str, str] | None = None, gh_token: str = "", gh_cli_avail: bool = True,
) -> dict[str, Any] | None:
    cl_sec = extract_changelog_section(proj, version)
    cl_body = f"### Changements ({tag})\n\n{cl_sec}" if cl_sec else ""
    if not gh_cli_avail:
        if gh_token:
            payload: dict[str, Any] = {"tag_name": tag, "name": tag, "draft": False, "prerelease": False}
            if cl_body:
                payload["body"] = cl_body
            ok_r, code_r, _, err_r = _gh_api_request("POST", f"/repos/{repo_slug}/releases", gh_token, payload)
            rec("gh_api_release", ok_r or code_r == 422, f"http {code_r}" if (ok_r or code_r == 422) else err_r)
        return None
    if cfg.get("release_watch_ci", True):
        run_id = ""
        for _ in range(5):
            rc_rl, out_rl, _ = _run_cmd_env(["gh", "run", "list", "--limit", "5", "--json", "databaseId,headBranch"], cwd=proj, timeout_s=15.0, env=gh_env)
            if rc_rl == 0:
                try:
                    run_id = next((str(i["databaseId"]) for i in json.loads(out_rl or "[]") if i.get("headBranch") in (tag, branch)), "")
                except (ValueError, KeyError):
                    pass
            if run_id:
                break
            time.sleep(3)
        if run_id:
            rc_w, out_w, err_w = _run_cmd_env(["gh", "run", "watch", run_id, "--exit-status"], cwd=proj, timeout_s=600.0, env=gh_env)
            rec("ci_watch", rc_w == 0, _short_summary(out_w, err_w))
            if rc_w != 0:
                return {"ok": False, "dry_run": False, "error": f"CI run {run_id} failed", "ci_log": fetch_ci_failed_logs(proj, run_id)}
    if cfg.get("release_download_assets", True):
        dist_dir = proj / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        rc_dl, out_dl, err_dl = _run_cmd_env(["gh", "release", "download", tag, "-D", str(dist_dir), "--clobber"], cwd=proj, timeout_s=180.0, env=gh_env)
        rec("release_download", rc_dl == 0, _short_summary(out_dl, err_dl))
        if rc_dl == 0:
            for zp in sorted(dist_dir.glob("*.zip")):
                try:
                    with zipfile.ZipFile(zp) as zf:
                        if (bad := zf.testzip()):
                            rec(f"zip_verify:{zp.name}", False, f"corrupt entry: {bad}")
                except zipfile.BadZipFile as exc:
                    rec(f"zip_verify:{zp.name}", False, str(exc))
            _write_scoped_sha256sums(dist_dir, version, gpg_sign=use_gpg, gpg_key_id=gpg_key, dry_run=False)
            upload_paths = [p for p in sorted(dist_dir.iterdir()) if p.is_file() and _is_uploadable(p.name)]
            if upload_paths and cfg.get("release_scan_artifacts", True):
                hyg = audit_built_artifacts_hygiene(proj, upload_paths, cfg)
                if not hyg.get("ok", True):
                    blks = hyg.get("blockers") or []
                    msg = f"artifact hygiene aborted upload ({len(blks)} blocker(s)): {blks[0].get('artifact', '?')}:{blks[0].get('entry', '')}"
                    rec("artifact_hygiene", False, msg)
                    return {"ok": False, "dry_run": False, "error": msg, "blockers": blks}
                rec("artifact_hygiene", True, f"clean ({len(upload_paths)} artifact(s))")
            uploads = [str(p) for p in upload_paths]
            if uploads:
                rc_up, out_up, err_up = _run_cmd_env(["gh", "release", "upload", tag, *uploads, "--clobber"], cwd=proj, timeout_s=180.0, env=gh_env)
                rec("release_upload", rc_up == 0, _short_summary(out_up, err_up))
            if cl_body:
                rc_rv, out_rv, _ = _run_cmd_env(["gh", "release", "view", tag, "--json", "body", "--jq", ".body // \"\""], cwd=proj, timeout_s=20.0, env=gh_env)
                existing = out_rv.strip() if rc_rv == 0 else ""
                if f"Changements ({tag})" not in existing and cl_sec[:60] not in existing:
                    notes_p = dist_dir / f".release-notes-{tag}.md"
                    notes_p.write_text(f"{cl_body}\n\n{existing}\n".strip() + "\n", encoding="utf-8")
                    rc_ed, out_ed, err_ed = _run_cmd_env(["gh", "release", "edit", tag, "--notes-file", str(notes_p)], cwd=proj, timeout_s=30.0, env=gh_env)
                    notes_p.unlink(missing_ok=True)
                    rec("release_notes", rc_ed == 0, _short_summary(out_ed, err_ed))
    return None
