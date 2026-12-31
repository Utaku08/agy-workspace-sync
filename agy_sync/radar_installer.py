"""agy_sync.radar_installer — Verified, deterministic GitHub Radar auto-installer (zero curl|sh)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .agent_discovery import discover_coding_agents
from .config import CONFIG_MOD as _cfg
from .platform_compat import (
    IS_WINDOWS,
    detect_os_arch,
    is_windows_store_stub,
    link_or_copy_dir,
    safe_open_append_private,
)
from .security import atomic_backup_file, redact_secrets
from .updater import (
    MAX_BINARY_MEMBER_BYTES,
    MAX_DOWNLOAD_BYTES,
    _NoAuthCrossHostRedirectHandler,
    _detect_linux_arch,
    _download_https_bounded,
    _is_allowed_github_url,
    _sync_skill_pack_from_github,
    load_skill_packs_state,
    save_skill_packs_state,
)

STRATEGY_SKILL = "antigravity_skill"
STRATEGY_AGENT_SKILL = "agent_skill"
STRATEGY_PLUGIN = "antigravity_plugin"
STRATEGY_MCP = "mcp_server"
STRATEGY_CLI = "cli_binary"
STRATEGY_MANUAL = "manual_only"

_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SAFE_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}$")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_MAX_API_JSON_BYTES = 512 * 1024
_MAX_SHA_BYTES = 64 * 1024
_MAX_TAR_MEMBERS = 2000
_NON_BIN_EXTS = frozenset(
    {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".rst", ".html", ".css", ".png", ".jpg", ".svg", ".license"}
)


def _which_tool(*names: str) -> str | None:
    for name in names:
        found = shutil.which(name)
        if not found:
            continue
        if IS_WINDOWS and is_windows_store_stub(found):
            continue
        return found
    return None


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def _append_updates_log(line: str) -> None:
    try:
        log_path = _cfg.UPDATER_LOG_PATH
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_line = redact_secrets(line.replace("\n", " ").strip())
        with safe_open_append_private(log_path) as fh:
            fh.write(f"{ts} {safe_line}\n")
    except OSError:
        pass


def _is_valid_slug(slug: str) -> bool:
    return bool(_SAFE_SLUG_RE.match(slug)) and ".." not in slug


def _safe_github_html_url(slug: str, raw_url: Any = None) -> str:
    if isinstance(raw_url, str) and raw_url.strip():
        parsed = urlparse(raw_url.strip())
        if parsed.scheme.lower() == "https" and (parsed.hostname or "").lower() == "github.com":
            return raw_url.strip()
    return f"https://github.com/{slug}"


def _fetch_github_json(
    url: str,
    headers: dict[str, str],
    timeout_s: float = 10.0,
    max_bytes: int = _MAX_API_JSON_BYTES,
) -> tuple[Any | None, str | None]:
    if not _is_allowed_github_url(url):
        return None, f"disallowed GitHub API host: {urlparse(url).hostname}"
    opener = urllib.request.build_opener(_NoAuthCrossHostRedirectHandler())
    req = urllib.request.Request(url, headers={**headers, "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                return None, f"GitHub API response exceeded {max_bytes} bytes"
            return json.loads(raw.decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        if exc.code in {403, 429}:
            return None, f"HTTP {exc.code} (rate-limited)"
        return None, f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, f"network error: {exc}"
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"invalid JSON: {exc}"


def _fetch_github_content_text(repo_slug: str, path: str, headers: dict[str, str]) -> str | None:
    data, err = _fetch_github_json(f"https://api.github.com/repos/{repo_slug}/contents/{path}", headers)
    if err or not isinstance(data, dict):
        return None
    if str(data.get("encoding") or "").lower() != "base64":
        return None
    raw_b64 = data.get("content")
    if not isinstance(raw_b64, str):
        return None
    try:
        decoded = base64.b64decode(raw_b64, validate=False)
    except Exception:
        return None
    if len(decoded) > _MAX_API_JSON_BYTES:
        return None
    return decoded.decode("utf-8", errors="replace")


def _is_user_npm_prefix() -> bool:
    npm_bin = _which_tool("npm.cmd", "npm") if IS_WINDOWS else _which_tool("npm")
    if not npm_bin:
        return False
    home_res = _cfg.HOME.resolve()
    try:
        if Path(npm_bin).resolve().is_relative_to(home_res):
            return True
    except OSError:
        pass
    rc, out, _ = _cfg.run_cmd([npm_bin, "prefix", "-g"], timeout_s=8)
    if rc == 0 and out.strip():
        try:
            return Path(out.strip()).resolve().is_relative_to(home_res)
        except OSError:
            return False
    return False


def _select_linux_tarball_asset(
    assets: list[dict[str, Any]],
    arch: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    arch_tokens = ("x86_64", "amd64", "x64") if arch == "x86_64" else ("aarch64", "arm64")
    excluded_os = ("darwin", "macos", "apple", "osx", "windows", "win32", "win64")
    excluded_ext = (".sha256", ".sha256sum", ".sig", ".asc", ".sbom", ".pem")

    candidates: list[tuple[int, dict[str, Any]]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "")
        low = name.lower()
        if not low.endswith(".tar.gz") or any(low.endswith(ext) for ext in excluded_ext):
            continue
        if any(bad in low for bad in excluded_os):
            continue
        if "linux" not in low or not any(tok in low for tok in arch_tokens):
            continue
        if not _is_allowed_github_url(str(asset.get("browser_download_url") or "")):
            continue
        rank = 0 if "musl" in low else (1 if "gnu" in low else 2)
        candidates.append((rank, asset))

    if not candidates:
        return None, None
    candidates.sort(key=lambda pair: (pair[0], str(pair[1].get("name") or "")))
    chosen = candidates[0][1]
    chosen_name = str(chosen.get("name") or "")

    exact_names = {f"{chosen_name}.sha256", f"{chosen_name}.sha256sum"}
    fallback_names = {"checksums.txt", "sha256sums", "sha256sums.txt"}
    sha_asset = next(
        (a for a in assets if isinstance(a, dict) and str(a.get("name") or "") in exact_names),
        None,
    )
    if sha_asset is None:
        sha_asset = next(
            (a for a in assets if isinstance(a, dict) and str(a.get("name") or "").lower() in fallback_names),
            None,
        )
    return chosen, sha_asset


def _select_release_asset(
    assets: list[dict[str, Any]],
    arch: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not IS_WINDOWS:
        return _select_linux_tarball_asset(assets, arch)
    arch_tokens = ("x86_64", "amd64", "x64") if arch in {"x86_64", "amd64"} else ("aarch64", "arm64")
    excluded_os = ("darwin", "macos", "apple", "osx", "linux", "unknown-linux")
    excluded_ext = (".sha256", ".sha256sum", ".sig", ".asc", ".sbom", ".pem")

    candidates: list[tuple[int, dict[str, Any]]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "")
        low = name.lower()
        if not low.endswith(".zip") or any(low.endswith(ext) for ext in excluded_ext):
            continue
        if any(bad in low for bad in excluded_os):
            continue
        if not any(tok in low for tok in ("windows", "win32", "win64", "msvc")):
            continue
        if not any(tok in low for tok in arch_tokens):
            continue
        if not _is_allowed_github_url(str(asset.get("browser_download_url") or "")):
            continue
        rank = 0 if "msvc" in low else (1 if "gnu" in low else 2)
        candidates.append((rank, asset))

    if not candidates:
        return None, None
    candidates.sort(key=lambda pair: (pair[0], str(pair[1].get("name") or "")))
    chosen = candidates[0][1]
    chosen_name = str(chosen.get("name") or "")

    exact_names = {f"{chosen_name}.sha256", f"{chosen_name}.sha256sum"}
    fallback_names = {"checksums.txt", "sha256sums", "sha256sums.txt"}
    sha_asset = next(
        (a for a in assets if isinstance(a, dict) and str(a.get("name") or "") in exact_names),
        None,
    )
    if sha_asset is None:
        sha_asset = next(
            (a for a in assets if isinstance(a, dict) and str(a.get("name") or "").lower() in fallback_names),
            None,
        )
    return chosen, sha_asset


def _verify_sha256_fail_closed(
    archive_path: Path,
    asset_name: str,
    sha_url: str,
    headers: dict[str, str],
) -> tuple[bool, str]:
    if not _is_allowed_github_url(sha_url):
        return False, f"disallowed SHA-256 URL host for {asset_name}"
    opener = urllib.request.build_opener(_NoAuthCrossHostRedirectHandler())
    req = urllib.request.Request(sha_url, headers={"User-Agent": headers["User-Agent"]})
    try:
        with opener.open(req, timeout=15) as resp:
            raw_bytes = resp.read(_MAX_SHA_BYTES + 1)
        if len(raw_bytes) > _MAX_SHA_BYTES:
            return False, f"SHA-256 file exceeded {_MAX_SHA_BYTES} bytes"
    except Exception as exc:
        return False, f"SHA-256 download failed for {asset_name}: {exc}"

    lines = [ln.strip() for ln in raw_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    expected_hex = ""
    if len(lines) == 1:
        parts = lines[0].split()
        if parts and _HEX64_RE.match(parts[0].lower()):
            expected_hex = parts[0].lower()
    else:
        for ln in lines:
            parts = ln.split(None, 1)
            if len(parts) == 2 and _HEX64_RE.match(parts[0].lower()):
                fname = parts[1].lstrip("*./ ").strip()
                if fname == asset_name or os.path.basename(fname) == asset_name:
                    expected_hex = parts[0].lower()
                    break

    if not expected_hex:
        return False, f"no matching SHA-256 digest found for {asset_name}"

    digest = hashlib.sha256()
    with archive_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    actual_hex = digest.hexdigest().lower()
    if actual_hex != expected_hex:
        return False, f"SHA-256 mismatch for {asset_name}"
    return True, "sha256 verified"


def _extract_single_binary_safe(
    archive_path: Path,
    expected_bin: str | None,
) -> tuple[str | None, bytes | None, str | None]:
    """Bounded anti-traversal extraction selecting one verified binary from a release archive."""
    if archive_path.name.lower().endswith(".zip"):
        wanted_low = expected_bin.lower() if expected_bin else None
        wanted_exe_low = (
            wanted_low if (not wanted_low or wanted_low.endswith(".exe")) else f"{wanted_low}.exe"
        )
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                seen = 0
                exec_candidates: list[tuple[str, bytes]] = []
                exact_hit: tuple[str, bytes] | None = None
                for info in zf.infolist():
                    seen += 1
                    if seen > _MAX_TAR_MEMBERS:
                        return None, None, f"zip exceeded {_MAX_TAR_MEMBERS} members"
                    if info.is_dir() or stat.S_ISLNK(info.external_attr >> 16):
                        continue
                    if info.file_size <= 0 or info.file_size > MAX_BINARY_MEMBER_BYTES:
                        continue
                    if "\x00" in info.filename:
                        return None, None, f"unsafe archive member path: {info.filename}"
                    norm = info.filename.replace("\\", "/")
                    if norm.startswith("/"):
                        return None, None, f"unsafe archive member path: {info.filename}"
                    parts = [p for p in norm.split("/") if p not in {"", "."}]
                    if not parts or ":" in parts[0] or any(p == ".." for p in parts):
                        return None, None, f"unsafe archive traversal path: {info.filename}"
                    bname = parts[-1]
                    if not _SAFE_IDENT_RE.match(bname):
                        continue
                    b_low = bname.lower()
                    if wanted_low and b_low in {wanted_low, wanted_exe_low}:
                        with zf.open(info, "r") as fh:
                            data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
                        if len(data) > MAX_BINARY_MEMBER_BYTES:
                            return None, None, f"binary exceeded size limit: {bname}"
                        exact_hit = (bname, data)
                        break
                    if b_low.endswith(".exe"):
                        with zf.open(info, "r") as fh:
                            data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
                        if len(data) <= MAX_BINARY_MEMBER_BYTES:
                            exec_candidates.append((bname, data))
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            return None, None, f"zip extract failed: {exc}"

        if exact_hit is not None:
            return exact_hit[0], exact_hit[1], None
        if not expected_bin and len(exec_candidates) == 1:
            return exec_candidates[0][0], exec_candidates[0][1], None
        if expected_bin:
            return None, None, f"expected binary '{expected_bin}' not found in zip archive"
        if not exec_candidates:
            return None, None, "no executable (.exe) binary found in zip archive"
        names = ", ".join(name for name, _ in exec_candidates[:5])
        return None, None, f"ambiguous executables in zip archive ({names})"

    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            seen = 0
            exec_candidates: list[tuple[str, bytes]] = []
            exact_hit: tuple[str, bytes] | None = None
            for member in tf.getmembers():
                seen += 1
                if seen > _MAX_TAR_MEMBERS:
                    return None, None, f"tarball exceeded {_MAX_TAR_MEMBERS} members"
                if not member.isfile() or member.size <= 0 or member.size > MAX_BINARY_MEMBER_BYTES:
                    continue
                if member.name.startswith("/") or "\\" in member.name:
                    return None, None, f"unsafe archive member path: {member.name}"
                parts = Path(member.name).parts
                if not parts or any(p in {"..", ".", ""} for p in parts):
                    return None, None, f"unsafe archive traversal path: {member.name}"
                bname = parts[-1]
                if not _SAFE_IDENT_RE.match(bname):
                    continue
                if expected_bin and bname == expected_bin:
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
                    if len(data) > MAX_BINARY_MEMBER_BYTES:
                        return None, None, f"binary exceeded size limit: {bname}"
                    exact_hit = (bname, data)
                    break
                ext = Path(bname).suffix.lower()
                if (member.mode & 0o111) and ext not in _NON_BIN_EXTS:
                    fh = tf.extractfile(member)
                    if fh is not None:
                        data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
                        if len(data) <= MAX_BINARY_MEMBER_BYTES:
                            exec_candidates.append((bname, data))
    except (tarfile.TarError, OSError) as exc:
        return None, None, f"tar extract failed: {exc}"

    if exact_hit is not None:
        return exact_hit[0], exact_hit[1], None
    if not expected_bin and len(exec_candidates) == 1:
        return exec_candidates[0][0], exec_candidates[0][1], None
    if expected_bin:
        return None, None, f"expected binary '{expected_bin}' not found in archive"
    if not exec_candidates:
        return None, None, "no executable binary found in archive"
    names = ", ".join(name for name, _ in exec_candidates[:5])
    return None, None, f"ambiguous executables in archive ({names})"


def _parse_pyproject_info(raw_text: str | None) -> tuple[list[str], bool]:
    if not raw_text:
        return [], False
    try:
        doc = tomllib.loads(raw_text)
    except Exception:
        return [], False
    project = doc.get("project") if isinstance(doc.get("project"), dict) else {}
    scripts = project.get("scripts") if isinstance(project.get("scripts"), dict) else {}
    bin_names = [str(k).strip() for k in scripts.keys() if isinstance(k, str) and _SAFE_IDENT_RE.match(k.strip())]
    deps = project.get("dependencies") if isinstance(project.get("dependencies"), list) else []
    has_mcp_dep = any(
        isinstance(d, str) and re.match(r"^(?:mcp|fastmcp)(?:\[|[<>=!~\s]|$)", d.strip().lower())
        for d in deps
    )
    return bin_names, has_mcp_dep


def _parse_cargo_name(raw_text: str | None) -> str | None:
    if not raw_text:
        return None
    try:
        doc = tomllib.loads(raw_text)
    except Exception:
        return None
    pkg = doc.get("package") if isinstance(doc.get("package"), dict) else {}
    name = str(pkg.get("name") or "").strip()
    return name if name and _SAFE_IDENT_RE.match(name) else None


def _parse_package_json(raw_text: str | None) -> dict[str, Any]:
    if not raw_text:
        return {}
    try:
        doc = json.loads(raw_text)
    except Exception:
        return {}
    return doc if isinstance(doc, dict) else {}


def _extract_npm_bin_name(pkg: dict[str, Any], pkg_name: str) -> str | None:
    raw_bin = pkg.get("bin")
    if isinstance(raw_bin, str) and raw_bin.strip():
        candidate = pkg_name.split("/")[-1]
        return candidate if _SAFE_IDENT_RE.match(candidate) else None
    if isinstance(raw_bin, dict) and raw_bin:
        for k in raw_bin.keys():
            if isinstance(k, str) and _SAFE_IDENT_RE.match(k.strip()):
                return k.strip()
    return None


def _make_plan(
    *,
    repo: str,
    html_url: str,
    strategy: str,
    command_preview: str,
    target_path: str,
    supports_auto: bool,
    notes: str,
    method: str = "",
    argv: list[str] | None = None,
    bin_name: str | None = None,
    pkg_name: str | None = None,
    release_tag: str | None = None,
    asset_name: str | None = None,
    asset_url: str | None = None,
    sha256_url: str | None = None,
    skill_subdir: str = "skills",
    expected_skills: list[str] | None = None,
    mcp_server_name: str | None = None,
    mcp_entry: dict[str, Any] | None = None,
    register_mcp: bool = False,
) -> dict[str, Any]:
    return {
        "repo": repo,
        "html_url": html_url,
        "strategy": strategy,
        "command_preview": command_preview,
        "target_path": target_path,
        "supports_auto": supports_auto,
        "notes": notes,
        "method": method,
        "argv": list(argv or []),
        "bin_name": bin_name,
        "pkg_name": pkg_name,
        "release_tag": release_tag,
        "asset_name": asset_name,
        "asset_url": asset_url,
        "sha256_url": sha256_url,
        "skill_subdir": skill_subdir,
        "expected_skills": list(expected_skills or []),
        "mcp_server_name": mcp_server_name,
        "mcp_entry": dict(mcp_entry) if isinstance(mcp_entry, dict) else None,
        "register_mcp": register_mcp,
    }


def _mcp_config_path() -> Path:
    return _cfg.HOME / ".gemini" / "config" / "mcp_config.json"


def _probe_skill_names(repo_slug: str, headers: dict[str, str]) -> list[str]:
    data, err = _fetch_github_json(f"https://api.github.com/repos/{repo_slug}/contents/skills", headers)
    if err or not isinstance(data, list):
        return []
    names: list[str] = []
    for entry in data:
        if not isinstance(entry, dict) or entry.get("type") != "dir":
            continue
        ename = str(entry.get("name") or "").strip()
        if ename and _cfg.RE_SAFE_SKILL_NAME.match(ename):
            names.append(ename)
    return sorted(names)


def inspect_radar_install_plan(repo_item: dict[str, Any]) -> dict[str, Any]:
    """Probe GitHub API metadata for a repo and return a deterministic verified install plan."""
    slug = str(repo_item.get("full_name") or repo_item.get("repo") or "").strip()
    if not _is_valid_slug(slug):
        return _make_plan(
            repo=slug or "invalid",
            html_url="https://github.com/",
            strategy=STRATEGY_MANUAL,
            command_preview="",
            target_path="",
            supports_auto=False,
            notes=f"Invalid GitHub repository slug: {slug!r}",
        )

    repo_name = slug.split("/", 1)[1]
    html_url = _safe_github_html_url(slug, repo_item.get("html_url") or repo_item.get("url"))
    headers = _cfg._github_headers()

    contents_data, contents_err = _fetch_github_json(f"https://api.github.com/repos/{slug}/contents", headers)
    if contents_err or not isinstance(contents_data, list):
        reason = contents_err or "unexpected contents payload"
        return _make_plan(
            repo=slug,
            html_url=html_url,
            strategy=STRATEGY_MANUAL,
            command_preview="",
            target_path="",
            supports_auto=False,
            notes=f"Cannot inspect {slug} via GitHub API ({reason}); inspect manually at {html_url}",
        )

    entries = {
        str(e.get("name") or ""): str(e.get("type") or "")
        for e in contents_data
        if isinstance(e, dict) and e.get("name")
    }
    entries_low = {k.lower(): (k, v) for k, v in entries.items()}
    category = str(repo_item.get("category") or "")
    hint_strat = str(repo_item.get("install_strategy") or "").strip().lower()
    skill_strategy = (
        STRATEGY_AGENT_SKILL
        if (category == "Agent Skill" or hint_strat == STRATEGY_AGENT_SKILL)
        else STRATEGY_SKILL
    )

    # 1. antigravity_skill / agent_skill
    if "skill.md" in entries_low and entries_low["skill.md"][1] == "file":
        skill_name = repo_name if _cfg.RE_SAFE_SKILL_NAME.match(repo_name) else "radar-skill"
        return _make_plan(
            repo=slug,
            html_url=html_url,
            strategy=skill_strategy,
            method="github_skill_tarball",
            command_preview=f"sync GitHub tarball {slug} -> ~/.gemini/config/skills/{skill_name}",
            target_path=str(_cfg.HOME / ".gemini" / "config" / "skills" / skill_name),
            supports_auto=True,
            notes="Root SKILL.md detected; installs atomically with symlink and skill_packs_state.json registration.",
            skill_subdir="",
            expected_skills=[skill_name],
        )

    if "skills" in entries and entries["skills"] == "dir":
        skill_names = _probe_skill_names(slug, headers)
        if skill_names:
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=skill_strategy,
                method="github_skill_tarball",
                command_preview=f"sync {len(skill_names)} skill(s) from {slug}/skills -> ~/.gemini/config/skills/",
                target_path=str(_cfg.HOME / ".gemini" / "config" / "skills"),
                supports_auto=True,
                notes=f"Detected skills/: {', '.join(skill_names[:8])}",
                skill_subdir="skills",
                expected_skills=skill_names,
            )

    pkg_data = _parse_package_json(_fetch_github_content_text(slug, "package.json", headers)) if "package.json" in entries else {}
    pkg_name_raw = str(pkg_data.get("name") or "").strip().lower()
    pkg_name = pkg_name_raw if _SAFE_NPM_PKG_RE.match(pkg_name_raw) else None
    pkg_bin = _extract_npm_bin_name(pkg_data, pkg_name) if pkg_name else None
    pkg_deps = {}
    for dep_sec in ("dependencies", "peerDependencies"):
        sec_val = pkg_data.get(dep_sec)
        if isinstance(sec_val, dict):
            pkg_deps.update(sec_val)
    pkg_keywords = [str(k).lower() for k in (pkg_data.get("keywords") or []) if isinstance(k, str)]
    pkg_desc_low = str(pkg_data.get("description") or "").lower()

    # 2. antigravity_plugin
    is_ag_plugin = bool(
        pkg_name
        and (
            category == "Antigravity Plugin"
            or hint_strat in {"plugin", STRATEGY_PLUGIN}
            or "antigravity" in pkg_data
            or "antigravity" in pkg_name
            or any("antigravity" in kw for kw in pkg_keywords)
            or "antigravity" in pkg_desc_low
        )
    )
    if is_ag_plugin and pkg_name:
        npx_bin = _which_tool("npx.cmd", "npx") if IS_WINDOWS else _which_tool("npx")
        if pkg_bin and npx_bin:
            cmd_prev = f"npx -y {pkg_name} install"
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_PLUGIN,
                method="npx_install",
                argv=[npx_bin if IS_WINDOWS else "npx", "-y", pkg_name, "install"],
                command_preview=cmd_prev,
                target_path=str(_cfg.HOME / ".gemini" / "config" / "plugins" / pkg_name.split("/")[-1]),
                supports_auto=True,
                notes="Verified Antigravity plugin package.json with bin entrypoint.",
                bin_name=pkg_bin,
                pkg_name=pkg_name,
            )
        npm_bin = _which_tool("npm.cmd", "npm") if IS_WINDOWS else _which_tool("npm")
        if npm_bin and _is_user_npm_prefix():
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_PLUGIN,
                method="npm_global_user",
                argv=[npm_bin if IS_WINDOWS else "npm", "install", "-g", pkg_name],
                command_preview=f"npm install -g {pkg_name}",
                target_path=str(_cfg.HOME / ".gemini" / "config" / "plugins" / pkg_name.split("/")[-1]),
                supports_auto=True,
                notes="npm global prefix is inside $HOME (user-writable, zero sudo).",
                bin_name=pkg_bin,
                pkg_name=pkg_name,
            )
        return _make_plan(
            repo=slug,
            html_url=html_url,
            strategy=STRATEGY_MANUAL,
            command_preview="",
            target_path="",
            supports_auto=False,
            notes=f"Antigravity plugin '{pkg_name}' detected, but npx/user-prefix npm is unavailable.",
        )

    py_bins: list[str] = []
    py_has_mcp = False
    if "pyproject.toml" in entries:
        py_bins, py_has_mcp = _parse_pyproject_info(_fetch_github_content_text(slug, "pyproject.toml", headers))
    cargo_name = _parse_cargo_name(_fetch_github_content_text(slug, "Cargo.toml", headers)) if "Cargo.toml" in entries else None
    node_has_mcp = "@modelcontextprotocol/sdk" in pkg_deps

    # 3. mcp_server
    is_mcp = category == "MCP Server" or hint_strat in {"mcp", STRATEGY_MCP} or py_has_mcp or node_has_mcp
    if is_mcp:
        server_name = repo_name if _SAFE_IDENT_RE.match(repo_name) else "mcp-server"
        mcp_cfg = _mcp_config_path()
        git_url = f"git+https://github.com/{slug}.git"
        if "pyproject.toml" in entries and py_bins:
            bin_name = py_bins[0]
            uv_bin = _which_tool("uv.exe", "uv") if IS_WINDOWS else _which_tool("uv")
            if uv_bin:
                return _make_plan(
                    repo=slug,
                    html_url=html_url,
                    strategy=STRATEGY_MCP,
                    method="uv_tool",
                    argv=[uv_bin if IS_WINDOWS else "uv", "tool", "install", git_url],
                    command_preview=f"uv tool install {git_url}",
                    target_path=str(mcp_cfg),
                    supports_auto=True,
                    notes=f"Python MCP server; binary '{bin_name}' verified before guided mcp_config.json update (.bak.<ts>).",
                    bin_name=bin_name,
                    pkg_name=bin_name,
                    mcp_server_name=server_name,
                    mcp_entry={"command": bin_name, "args": []},
                    register_mcp=True,
                )
            pipx_bin = _which_tool("pipx.exe", "pipx") if IS_WINDOWS else _which_tool("pipx")
            if pipx_bin:
                return _make_plan(
                    repo=slug,
                    html_url=html_url,
                    strategy=STRATEGY_MCP,
                    method="pipx",
                    argv=[pipx_bin if IS_WINDOWS else "pipx", "install", git_url],
                    command_preview=f"pipx install {git_url}",
                    target_path=str(mcp_cfg),
                    supports_auto=True,
                    notes=f"Python MCP server; binary '{bin_name}' verified before guided mcp_config.json update (.bak.<ts>).",
                    bin_name=bin_name,
                    pkg_name=bin_name,
                    mcp_server_name=server_name,
                    mcp_entry={"command": bin_name, "args": []},
                    register_mcp=True,
                )
        npx_bin = _which_tool("npx.cmd", "npx") if IS_WINDOWS else _which_tool("npx")
        if pkg_name and pkg_bin and npx_bin:
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_MCP,
                method="npx_mcp",
                argv=[],
                command_preview=f"register npx -y {pkg_name} in {mcp_cfg}",
                target_path=str(mcp_cfg),
                supports_auto=True,
                notes="Node MCP server; guided registration into mcp_config.json with .bak.<ts> backup.",
                bin_name="npx.cmd" if IS_WINDOWS else "npx",
                pkg_name=pkg_name,
                mcp_server_name=server_name,
                mcp_entry={"command": "npx.cmd" if IS_WINDOWS else "npx", "args": ["-y", pkg_name]},
                register_mcp=True,
            )
        return _make_plan(
            repo=slug,
            html_url=html_url,
            strategy=STRATEGY_MANUAL,
            command_preview="",
            target_path=str(mcp_cfg),
            supports_auto=False,
            notes=f"MCP server detected without a supported local installer (uv/pipx/npx). Inspect {html_url}",
        )

    # 4. cli_binary (official OS release asset -> uv/pipx -> cargo --locked)
    rel_data, _rel_err = _fetch_github_json(f"https://api.github.com/repos/{slug}/releases/latest", headers)
    if isinstance(rel_data, dict):
        assets = rel_data.get("assets") if isinstance(rel_data.get("assets"), list) else []
        arch = detect_os_arch()[1] if IS_WINDOWS else _detect_linux_arch()
        chosen_asset, sha_asset = _select_release_asset(assets, arch)
        if chosen_asset:
            tag = str(rel_data.get("tag_name") or "latest")
            asset_name = str(chosen_asset.get("name") or "")
            asset_url = str(chosen_asset.get("browser_download_url") or "")
            sha_url = str(sha_asset.get("browser_download_url") or "") if sha_asset else None
            expected_bin = py_bins[0] if py_bins else (cargo_name or (repo_name if _SAFE_IDENT_RE.match(repo_name) else None))
            if IS_WINDOWS and expected_bin and not expected_bin.lower().endswith(".exe"):
                expected_bin = f"{expected_bin}.exe"
            os_label = "Windows" if IS_WINDOWS else "Linux"
            sha_note = "fail-closed SHA-256" if sha_url else "no .sha256 asset published"
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_CLI,
                method="github_release_tarball",
                command_preview=f"download {asset_name} ({tag}) -> {_cfg.LOCAL_BIN_DIR / (expected_bin or repo_name)}",
                target_path=str(_cfg.LOCAL_BIN_DIR / (expected_bin or repo_name)),
                supports_auto=True,
                notes=f"Official {os_label} {arch} release archive ({sha_note}); anti-traversal extract + --version smoke-test.",
                bin_name=expected_bin,
                release_tag=tag,
                asset_name=asset_name,
                asset_url=asset_url,
                sha256_url=sha_url,
            )

    git_url = f"git+https://github.com/{slug}.git"
    if "pyproject.toml" in entries and py_bins:
        bin_name = py_bins[0]
        uv_bin = _which_tool("uv.exe", "uv") if IS_WINDOWS else _which_tool("uv")
        if uv_bin:
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_CLI,
                method="uv_tool",
                argv=[uv_bin if IS_WINDOWS else "uv", "tool", "install", git_url],
                command_preview=f"uv tool install {git_url}",
                target_path=str(_cfg.LOCAL_BIN_DIR / bin_name),
                supports_auto=True,
                notes=f"Python CLI script '{bin_name}' from pyproject.toml.",
                bin_name=bin_name,
                pkg_name=bin_name,
            )
        pipx_bin = _which_tool("pipx.exe", "pipx") if IS_WINDOWS else _which_tool("pipx")
        if pipx_bin:
            return _make_plan(
                repo=slug,
                html_url=html_url,
                strategy=STRATEGY_CLI,
                method="pipx",
                argv=[pipx_bin if IS_WINDOWS else "pipx", "install", git_url],
                command_preview=f"pipx install {git_url}",
                target_path=str(_cfg.LOCAL_BIN_DIR / bin_name),
                supports_auto=True,
                notes=f"Python CLI script '{bin_name}' from pyproject.toml.",
                bin_name=bin_name,
                pkg_name=bin_name,
            )

    cargo_bin = _which_tool("cargo.exe", "cargo") if IS_WINDOWS else _which_tool("cargo")
    if cargo_name and cargo_bin:
        return _make_plan(
            repo=slug,
            html_url=html_url,
            strategy=STRATEGY_CLI,
            method="cargo_locked",
            argv=[cargo_bin if IS_WINDOWS else "cargo", "install", "--locked", "--git", f"https://github.com/{slug}.git"],
            command_preview=f"cargo install --locked --git https://github.com/{slug}.git",
            target_path=str(_cfg.HOME / ".cargo" / "bin" / cargo_name),
            supports_auto=True,
            notes=f"Rust CLI '{cargo_name}' installed with --locked.",
            bin_name=cargo_name,
            pkg_name=cargo_name,
        )

    # 5. manual_only fallback
    return _make_plan(
        repo=slug,
        html_url=html_url,
        strategy=STRATEGY_MANUAL,
        command_preview="",
        target_path="",
        supports_auto=False,
        notes=f"No verified auto-install strategy matched {slug}; review manually at {html_url}",
    )


def _smoke_test_version(bin_path: str) -> tuple[bool, str | None]:
    rc, out, err = _cfg.run_cmd([bin_path, "--version"], timeout_s=10)
    if rc == 0:
        first_line = (out or err).strip().splitlines()[0][:80] if (out or err).strip() else None
        return True, first_line
    return False, None


def _rollback_package(method: str, pkg_name: str | None) -> None:
    if not pkg_name:
        return
    if method == "uv_tool" and shutil.which("uv"):
        _cfg.run_cmd(["uv", "tool", "uninstall", pkg_name], timeout_s=30)
    elif method == "pipx" and shutil.which("pipx"):
        _cfg.run_cmd(["pipx", "uninstall", pkg_name], timeout_s=30)
    elif method == "cargo_locked" and shutil.which("cargo"):
        _cfg.run_cmd(["cargo", "uninstall", pkg_name], timeout_s=30)
    elif method == "npm_global_user":
        npm_bin = _which_tool("npm.cmd", "npm") if IS_WINDOWS else _which_tool("npm")
        if npm_bin and _is_user_npm_prefix():
            _cfg.run_cmd([npm_bin, "uninstall", "-g", pkg_name], timeout_s=30)


def _register_mcp_entry(server_name: str, entry: dict[str, Any]) -> tuple[bool, str, Path | None]:
    cfg_path = _mcp_config_path()
    if cfg_path.is_file():
        bak_path = atomic_backup_file(cfg_path, dry_run=False)
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, f"mcp_config.json is invalid JSON (refusing overwrite): {exc}", bak_path
        if not isinstance(data, dict):
            return False, "mcp_config.json root must be a JSON object", bak_path
    else:
        bak_path = None
        data = {}

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
    if not isinstance(servers, dict):
        return False, "mcp_config.json 'mcpServers' must be a JSON object", bak_path

    servers[server_name] = entry
    data["mcpServers"] = servers
    _cfg.atomic_write(cfg_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", private=True)

    # Post-write JSON validation with automatic rollback
    try:
        verified = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(verified, dict) or server_name not in (verified.get("mcpServers") or {}):
            raise ValueError("entry missing after write")
    except Exception as exc:
        if bak_path and bak_path.is_file():
            _cfg.atomic_write(cfg_path, bak_path.read_text(encoding="utf-8"), private=True)
        return False, f"post-write mcp_config.json verification failed: {exc}", bak_path

    return True, f"registered '{server_name}' in {cfg_path}" + (f" (bak: {bak_path})" if bak_path else ""), bak_path


def _install_skill(plan: dict[str, Any]) -> dict[str, Any]:
    repo = str(plan["repo"])
    pack_name = repo.split("/", 1)[1]
    subdir = str(plan.get("skill_subdir") or "")
    expected = [str(s) for s in (plan.get("expected_skills") or []) if s]

    cfg_skills_dir = _cfg.HOME / ".gemini" / "config" / "skills"
    ag_skills_dir = _cfg.HOME / ".gemini" / "antigravity" / "skills"
    prev_state = load_skill_packs_state()
    backups: dict[str, Path] = {}
    new_dirs: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="agy_radar_skill_bak_") as bak_tmp:
        bak_root = Path(bak_tmp)
        for sname in expected:
            sdir = cfg_skills_dir / sname
            if sdir.is_dir() and not sdir.is_symlink():
                dst = bak_root / sname
                shutil.copytree(sdir, dst)
                backups[sname] = dst
            elif not sdir.exists():
                new_dirs.append(sdir)

        ok, msg, ref_tag, updated = _sync_skill_pack_from_github(
            pack_name=pack_name,
            repo_slug=repo,
            subdir=subdir,
            expected_skills=expected or None,
        )
        verified_ok = ok and bool(updated)
        if verified_ok:
            for sname in updated:
                skill_md = cfg_skills_dir / sname / "SKILL.md"
                if not skill_md.is_file() or skill_md.stat().st_size == 0:
                    verified_ok = False
                    msg = f"post-install check failed: missing/empty SKILL.md for '{sname}'"
                    break
                link_path = ag_skills_dir / sname
                if ag_skills_dir.is_dir() and not link_path.exists() and not _is_link_or_junction(link_path):
                    try:
                        link_or_copy_dir(cfg_skills_dir / sname, link_path)
                    except OSError:
                        pass

        if not verified_ok:
            save_skill_packs_state(prev_state)
            for sname, bdir in backups.items():
                tgt = cfg_skills_dir / sname
                shutil.rmtree(tgt, ignore_errors=True)
                shutil.copytree(bdir, tgt)
            for ndir in new_dirs:
                shutil.rmtree(ndir, ignore_errors=True)
                link_path = ag_skills_dir / ndir.name
                if link_path.is_symlink():
                    link_path.unlink(missing_ok=True)
            return {"status": "failed", "detail": msg, "verified_path": None, "version": ref_tag, "installed_agents": []}

        installed_agents = ["antigravity"]
        raw_mirrors = plan.get("mirror_agents")
        if not isinstance(raw_mirrors, list):
            try:
                raw_mirrors = _cfg.load_or_init_config([]).get("radar_install_mirror_agents")
            except Exception:
                raw_mirrors = ["antigravity"]
        want_mirrors = {str(a).strip().lower() for a in (raw_mirrors or []) if isinstance(a, str)}
        extra_targets = (
            ("claude-code", _cfg.HOME / ".claude", _cfg.HOME / ".claude" / "skills"),
            ("codex", _cfg.HOME / ".codex", _cfg.HOME / ".codex" / "skills"),
        )
        if want_mirrors & {"claude-code", "codex"}:
            agents_map = discover_coding_agents().get("agents", {})
            for aid, agent_root, skills_dst in extra_targets:
                if aid not in want_mirrors or not (agents_map.get(aid) or {}).get("installed") or not agent_root.is_dir():
                    continue
                try:
                    skills_dst.mkdir(parents=True, exist_ok=True)
                    mirrored_any = False
                    for sname in updated:
                        dst = skills_dst / sname
                        if dst.exists() or _is_link_or_junction(dst):
                            continue
                        link_or_copy_dir(cfg_skills_dir / sname, dst)
                        mirrored_any = True
                    if mirrored_any:
                        installed_agents.append(aid)
                except OSError:
                    continue

        return {
            "status": "ok",
            "detail": msg,
            "verified_path": str(cfg_skills_dir / updated[0]) if len(updated) == 1 else str(cfg_skills_dir),
            "version": ref_tag,
            "installed_agents": installed_agents,
        }


def _install_release_tarball(plan: dict[str, Any]) -> dict[str, Any]:
    asset_name = str(plan.get("asset_name") or "")
    asset_url = str(plan.get("asset_url") or "")
    sha_url = str(plan.get("sha256_url") or "").strip() or None
    expected_bin = str(plan.get("bin_name") or "").strip() or None
    tag = str(plan.get("release_tag") or "latest")
    headers = _cfg._github_headers()

    if not asset_url or not _is_allowed_github_url(asset_url):
        return {"status": "failed", "detail": "disallowed or missing release asset URL", "verified_path": None, "version": tag}

    with tempfile.TemporaryDirectory(prefix="agy_radar_dl_") as tmp:
        tmp_dir = Path(tmp)
        default_name = "release.zip" if IS_WINDOWS else "release.tar.gz"
        archive_path = tmp_dir / (os.path.basename(asset_name) or default_name)
        try:
            _download_https_bounded(
                asset_url,
                archive_path,
                headers={"User-Agent": headers["User-Agent"]},
                timeout_s=60.0,
                max_bytes=MAX_DOWNLOAD_BYTES,
            )
        except Exception as exc:
            return {"status": "failed", "detail": f"download failed: {exc}", "verified_path": None, "version": tag}

        if sha_url:
            sha_ok, sha_msg = _verify_sha256_fail_closed(archive_path, asset_name, sha_url, headers)
            if not sha_ok:
                return {"status": "failed", "detail": sha_msg, "verified_path": None, "version": tag}

        bname, bdata, ext_err = _extract_single_binary_safe(archive_path, expected_bin)
        if ext_err or not bname or bdata is None:
            return {"status": "failed", "detail": ext_err or "binary extraction failed", "verified_path": None, "version": tag}

        stage_bin = tmp_dir / bname
        stage_bin.write_bytes(bdata)
        if not IS_WINDOWS:
            os.chmod(stage_bin, 0o755)
        ok_smoke, ver_line = _smoke_test_version(str(stage_bin))
        if not ok_smoke:
            return {
                "status": "failed",
                "detail": f"pre-swap --version smoke-test failed for {bname}",
                "verified_path": None,
                "version": tag,
            }

        dest = _cfg.LOCAL_BIN_DIR / bname
        prev_bytes = dest.read_bytes() if dest.is_file() else None
        prev_mode = (dest.stat().st_mode & 0o777) if dest.is_file() else 0o755
        try:
            _cfg.atomic_install_binary(bdata, dest, mode=0o755)
            ok_post, post_ver = _smoke_test_version(str(dest))
            if not ok_post:
                raise RuntimeError(f"post-swap --version failed for {dest}")
        except Exception as exc:
            if prev_bytes is not None:
                _cfg.atomic_install_binary(prev_bytes, dest, mode=prev_mode)
            else:
                dest.unlink(missing_ok=True)
            return {"status": "failed", "detail": f"rolled back: {exc}", "verified_path": None, "version": tag}

        return {
            "status": "ok",
            "detail": f"installed {plan['repo']}@{tag} -> {dest}",
            "verified_path": str(dest),
            "version": post_ver or ver_line or tag,
        }


def _extract_install_error_detail(err: str, out: str, rc: int) -> str:
    combined = f"{err}\n{out}".strip()
    if not combined:
        return f"rc={rc}"
    raw_lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    noise_markers = (
        "a complete log of this run can be found",
        "npm notice",
        "npm verbose",
        "_logs/",
    )
    useful = [ln for ln in raw_lines if not any(nm in ln.lower() for nm in noise_markers)]
    if not useful:
        return raw_lines[-1][:240]
    priority_markers = ("e404", "404 not found", "npm error", "npm err!", "error:", "exception:", "permission denied", "eacces")
    pri = [ln for ln in useful if any(pm in ln.lower() for pm in priority_markers)]
    chosen = pri[:2] if pri else useful[-2:]
    return " | ".join(chosen)[:240]


def _install_package_cli_or_plugin(plan: dict[str, Any]) -> dict[str, Any]:
    method = str(plan.get("method") or "")
    argv = [str(x) for x in (plan.get("argv") or [])]
    bin_name = str(plan.get("bin_name") or "").strip() or None
    pkg_name = str(plan.get("pkg_name") or "").strip() or None
    if not argv:
        return {"status": "failed", "detail": "empty install command", "verified_path": None, "version": None}

    existed_before = bool(bin_name and shutil.which(bin_name))
    rc, out, err = _cfg.run_cmd(argv, timeout_s=240)
    if rc != 0:
        msg = _extract_install_error_detail(err, out, rc)
        return {"status": "failed", "detail": f"{method} failed: {msg}", "verified_path": None, "version": None}

    verified_path: str | None = None
    version: str | None = None
    if bin_name:
        verified_path = shutil.which(bin_name)
        if not verified_path and method == "cargo_locked":
            cand = _cfg.HOME / ".cargo" / "bin" / bin_name
            if cand.is_file():
                verified_path = str(cand)
        if not verified_path and plan.get("strategy") == STRATEGY_CLI:
            if not existed_before:
                _rollback_package(method, pkg_name)
            return {
                "status": "failed",
                "detail": f"post-install check failed: binary '{bin_name}' not found in PATH",
                "verified_path": None,
                "version": None,
            }
        if verified_path and plan.get("strategy") == STRATEGY_CLI:
            ok_ver, version = _smoke_test_version(verified_path)
            if not ok_ver:
                if not existed_before:
                    _rollback_package(method, pkg_name)
                return {
                    "status": "failed",
                    "detail": f"post-install --version smoke-test failed for '{bin_name}'",
                    "verified_path": None,
                    "version": None,
                }
        elif verified_path:
            _, version = _smoke_test_version(verified_path)

    if plan.get("strategy") == STRATEGY_PLUGIN and not verified_path:
        pdir = Path(str(plan.get("target_path") or ""))
        if pdir.exists():
            verified_path = str(pdir)

    return {
        "status": "ok",
        "detail": f"installed {plan['repo']} via {method}",
        "verified_path": verified_path,
        "version": version,
    }


def _install_mcp(plan: dict[str, Any]) -> dict[str, Any]:
    method = str(plan.get("method") or "")
    server_name = str(plan.get("mcp_server_name") or "").strip()
    mcp_entry = plan.get("mcp_entry")
    pkg_name = str(plan.get("pkg_name") or "").strip() or None
    bin_name = str(plan.get("bin_name") or "").strip() or None

    installed_new = False
    verified_path: str | None = None
    version: str | None = None

    if method in {"uv_tool", "pipx"}:
        existed_before = bool(bin_name and shutil.which(bin_name))
        res = _install_package_cli_or_plugin({**plan, "strategy": STRATEGY_CLI})
        if res["status"] != "ok":
            return res
        installed_new = not existed_before
        verified_path = res.get("verified_path")
        version = res.get("version")
    elif method == "npx_mcp":
        verified_path = _which_tool("npx.cmd", "npx") if IS_WINDOWS else _which_tool("npx")
        if not verified_path:
            return {"status": "failed", "detail": "npx not found in PATH", "verified_path": None, "version": None}
    else:
        return {"status": "failed", "detail": f"unsupported MCP method: {method}", "verified_path": None, "version": None}

    if not plan.get("register_mcp", True):
        return {
            "status": "ok",
            "detail": f"installed MCP server {plan['repo']} (mcp_config.json unchanged)",
            "verified_path": verified_path,
            "version": version,
        }

    if not server_name or not isinstance(mcp_entry, dict):
        if installed_new:
            _rollback_package(method, pkg_name)
        return {"status": "failed", "detail": "missing MCP registration metadata", "verified_path": None, "version": None}

    ok_reg, reg_msg, _bak = _register_mcp_entry(server_name, mcp_entry)
    if not ok_reg:
        if installed_new:
            _rollback_package(method, pkg_name)
        return {"status": "failed", "detail": reg_msg, "verified_path": None, "version": None}

    return {
        "status": "ok",
        "detail": f"MCP server {plan['repo']} verified & {reg_msg}",
        "verified_path": str(_mcp_config_path()),
        "version": version,
    }


def _execute_plan(plan: dict[str, Any]) -> dict[str, Any]:
    strategy = str(plan.get("strategy") or STRATEGY_MANUAL)
    if strategy in {STRATEGY_SKILL, STRATEGY_AGENT_SKILL}:
        return _install_skill(plan)
    if strategy == STRATEGY_PLUGIN:
        return _install_package_cli_or_plugin(plan)
    if strategy == STRATEGY_MCP:
        return _install_mcp(plan)
    if strategy == STRATEGY_CLI:
        if plan.get("method") == "github_release_tarball":
            return _install_release_tarball(plan)
        return _install_package_cli_or_plugin(plan)
    return {
        "status": "manual_only",
        "detail": str(plan.get("notes") or f"Inspect manually: {plan.get('html_url', '')}"),
        "verified_path": None,
        "version": None,
    }


def _fmt_result(
    status: str,
    detail: str,
    verified_path: str | None = None,
    version: str | None = None,
    installed_agents: list[str] | None = None,
) -> dict[str, Any]:
    clean = redact_secrets(str(detail or ""))
    return {
        "status": str(status or "failed"),
        "detail": clean,
        "message": clean,
        "verified_path": verified_path,
        "version": version,
        "installed_agents": list(installed_agents) if installed_agents is not None else [],
    }


def install_radar_tool(plan: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """Execute a verified radar install plan under WorkspaceLock with rollback & updates.log."""
    if not isinstance(plan, dict) or not _is_valid_slug(str(plan.get("repo") or "")):
        return _fmt_result("failed", "invalid install plan or repository slug")

    strategy = str(plan.get("strategy") or STRATEGY_MANUAL)
    repo = str(plan["repo"])
    if not plan.get("supports_auto") or strategy == STRATEGY_MANUAL:
        res = _fmt_result("manual_only", str(plan.get("notes") or f"Inspect manually: {plan.get('html_url', '')}"))
        _append_updates_log(f"[RADAR-INSTALL:MANUAL_ONLY] {repo}: {res['detail']}")
        return res

    if dry_run:
        return _fmt_result(
            "dry_run",
            f"would run [{strategy}] {plan.get('command_preview') or repo}",
            verified_path=str(plan.get("target_path") or "") or None,
            version=plan.get("release_tag"),
        )

    same_pid_lock = os.environ.get("AGY_SYNC_LOCK_HELD") == str(os.getpid())
    if same_pid_lock:
        res = _execute_plan(plan)
    else:
        with _cfg.WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                _append_updates_log(f"[RADAR-INSTALL:LOCKED] {repo} ({strategy})")
                return _fmt_result("locked", "WorkspaceLock busy — retry after active agy-workspace-sync run completes")
            res = _execute_plan(plan)

    status = str(res.get("status") or "failed")
    if status == "ok":
        try:
            _cfg.RADAR_CACHE_PATH.unlink(missing_ok=True)
        except OSError:
            pass

    _append_updates_log(f"[RADAR-INSTALL:{status.upper()}] {repo} ({strategy}): {res.get('detail', '')}")
    agents = res.get("installed_agents") or (["antigravity"] if status == "ok" else [])
    return _fmt_result(
        status,
        str(res.get("detail") or ""),
        verified_path=res.get("verified_path"),
        version=res.get("version"),
        installed_agents=agents,
    )


__all__ = [
    "STRATEGY_AGENT_SKILL",
    "STRATEGY_CLI",
    "STRATEGY_MANUAL",
    "STRATEGY_MCP",
    "STRATEGY_PLUGIN",
    "STRATEGY_SKILL",
    "inspect_radar_install_plan",
    "install_radar_tool",
]
