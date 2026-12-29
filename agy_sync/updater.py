"""agy_sync.updater — Detached background updater, safe tarball swap & SECURITY_HOLD engine."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import (
    CACHE_DIR,
    ENTRYPOINT_PATH,
    GITHUB_CACHE_PATH,
    HOME,
    LOCAL_BIN_DIR,
    RE_SAFE_SKILL_NAME,
    SKILL_PACKS_STATE_PATH,
    UPDATER_LOG_PATH,
    UPDATER_STATUS_PATH,
    _github_headers,
    atomic_install_binary,
    atomic_write,
    notify_desktop,
    run_cmd,
)
from .platform_compat import (
    IS_WINDOWS,
    WorkspaceLock,
    detect_os_arch,
    link_or_copy_dir,
    safe_open_append_private,
    spawn_detached,
)
from .security import redact_secrets

MAX_BINARY_MEMBER_BYTES = 256 * 1024 * 1024
MAX_BINARY_ARCHIVE_MEMBERS = 2000
MAX_BINARY_ARCHIVE_TOTAL_BYTES = 256 * 1024 * 1024
MAX_SKILL_MEMBER_BYTES = 16 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
MAX_SKILL_TAR_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SKILL_TAR_MEMBERS = 2000
_ALLOWED_GITHUB_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)


def _is_allowed_github_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return parsed.scheme.lower() == "https" and host in _ALLOWED_GITHUB_HOSTS


class _NoAuthCrossHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not _is_allowed_github_url(newurl):
            raise urllib.error.URLError(f"redirect to disallowed host rejected: {urlparse(newurl).hostname}")
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            old_host = (urlparse(req.full_url).hostname or "").lower()
            new_host = (urlparse(newurl).hostname or "").lower()
            if old_host != new_host:
                new_req.remove_header("Authorization")
                if "Authorization" in new_req.unredirected_hdrs:
                    del new_req.unredirected_hdrs["Authorization"]
        return new_req


def _download_https_bounded(
    url: str,
    dest_path: Path,
    headers: dict[str, str],
    timeout_s: float = 60.0,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> None:
    if not _is_allowed_github_url(url):
        raise ValueError(f"disallowed download URL host: {urlparse(url).hostname}")
    opener = urllib.request.build_opener(_NoAuthCrossHostRedirectHandler())
    req = urllib.request.Request(url, headers=headers)
    total = 0
    with opener.open(req, timeout=timeout_s) as resp, dest_path.open("wb") as out_fh:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"download exceeded limit ({max_bytes} bytes)")
            out_fh.write(chunk)


def _detect_linux_arch() -> str:
    m = platform.machine().lower()
    if m in {"x86_64", "amd64"}:
        return "x86_64"
    if m in {"aarch64", "arm64"}:
        return "aarch64"
    return m


def _release_arch_cpu() -> str:
    _, arch = detect_os_arch()
    return "aarch64" if arch == "arm64" else arch


def _safe_archive_member_basename(name: str) -> str | None:
    if "\x00" in name:
        raise ValueError(f"unsafe archive member path: {name}")
    norm = name.replace("\\", "/")
    if norm.startswith("/"):
        raise ValueError(f"unsafe archive member path: {name}")
    parts = [p for p in norm.split("/") if p != ""]
    while parts and parts[0] == ".":
        parts.pop(0)
    if not parts:
        return None
    if ":" in parts[0] or any(p == ".." for p in parts):
        raise ValueError(f"unsafe archive member path: {name}")
    return parts[-1]


def _extract_binaries_from_tar_gz(tar_path: Path, wanted_names: set[str]) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    total_extracted = 0
    seen_members = 0
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            seen_members += 1
            if seen_members > MAX_BINARY_ARCHIVE_MEMBERS:
                raise ValueError(f"tarball exceeded max member count ({MAX_BINARY_ARCHIVE_MEMBERS})")
            bname = _safe_archive_member_basename(member.name)
            if not bname or not member.isfile() or member.size < 0:
                continue
            if bname in wanted_names and bname not in extracted:
                if member.size > MAX_BINARY_MEMBER_BYTES:
                    raise ValueError(f"tarball member exceeded limit: {member.name}")
                fh = tf.extractfile(member)
                if fh is not None:
                    data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
                    if len(data) > MAX_BINARY_MEMBER_BYTES:
                        raise ValueError(f"tarball member exceeded limit: {member.name}")
                    total_extracted += len(data)
                    if total_extracted > MAX_BINARY_ARCHIVE_TOTAL_BYTES:
                        raise ValueError(
                            f"tarball extraction exceeded limit ({MAX_BINARY_ARCHIVE_TOTAL_BYTES} bytes)"
                        )
                    extracted[bname] = data
    return extracted


def _extract_binaries_from_zip(zip_path: Path, wanted_names: set[str]) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    wanted_map = {w.lower(): w for w in wanted_names}
    total_extracted = 0
    seen_members = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            seen_members += 1
            if seen_members > MAX_BINARY_ARCHIVE_MEMBERS:
                raise ValueError(f"zip exceeded max member count ({MAX_BINARY_ARCHIVE_MEMBERS})")
            bname = _safe_archive_member_basename(info.filename)
            if not bname or info.is_dir():
                continue
            # Skip Unix symlinks packed inside zip archives
            if stat.S_ISLNK(info.external_attr >> 16):
                continue
            canon = wanted_map.get(bname.lower())
            if canon is None or canon in extracted:
                continue
            if info.file_size < 0 or info.file_size > MAX_BINARY_MEMBER_BYTES:
                raise ValueError(f"zip member exceeded limit: {info.filename}")
            with zf.open(info, "r") as fh:
                data = fh.read(MAX_BINARY_MEMBER_BYTES + 1)
            if len(data) > MAX_BINARY_MEMBER_BYTES:
                raise ValueError(f"zip member exceeded limit: {info.filename}")
            total_extracted += len(data)
            if total_extracted > MAX_BINARY_ARCHIVE_TOTAL_BYTES:
                raise ValueError(
                    f"zip extraction exceeded limit ({MAX_BINARY_ARCHIVE_TOTAL_BYTES} bytes)"
                )
            extracted[canon] = data
    return extracted


def load_skill_packs_state() -> dict[str, Any]:
    if SKILL_PACKS_STATE_PATH.is_file():
        try:
            data = json.loads(SKILL_PACKS_STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_skill_packs_state(state: dict[str, Any]) -> None:
    try:
        atomic_write(SKILL_PACKS_STATE_PATH, json.dumps(state, indent=2, ensure_ascii=False) + "\n", private=True)
    except OSError:
        pass


_ROOT_SKILL_COMPANION_DIRS = frozenset({"references", "scripts", "assets", "templates"})


def _extract_skill_pack_from_tar_gz(
    tar_path: Path,
    stage_root: Path,
    subdir: str = "skills",
    allowed_skills: set[str] | None = None,
) -> dict[str, Path]:
    """Safely extract skill directories (requiring SKILL.md) from a GitHub tarball.

    Supports: (a) subdir/<skill>/SKILL.md (or <skill>/SKILL.md),
              (b) .claude/skills/<skill>/SKILL.md,
              (c) root-level SKILL.md (when allowed_skills has exactly 1 skill).
    """
    stage_resolved = stage_root.resolve()
    staged_skills: dict[str, Path] = {}
    subdir_clean = subdir.strip("/")
    single_skill = (
        next(iter(allowed_skills))
        if (allowed_skills and len(allowed_skills) == 1)
        else None
    )
    if single_skill and not RE_SAFE_SKILL_NAME.match(single_skill):
        single_skill = None

    with tarfile.open(tar_path, "r:gz") as tf:
        safe_entries: list[tuple[tarfile.TarInfo, tuple[str, ...]]] = []
        seen_members = 0
        for member in tf.getmembers():
            seen_members += 1
            if seen_members > MAX_SKILL_TAR_MEMBERS:
                raise ValueError(f"tarball exceeded max member count ({MAX_SKILL_TAR_MEMBERS})")
            if not member.isfile() or member.size < 0 or member.size > MAX_SKILL_MEMBER_BYTES:
                continue
            parts = Path(member.name).parts
            if len(parts) < 2 or any(p in {"..", ".", ""} or p.startswith("/") for p in parts):
                continue
            safe_entries.append((member, parts[1:]))

        total_extracted = 0

        def _extract_to(member: tarfile.TarInfo, skill_name: str, rel_inside: Path) -> None:
            nonlocal total_extracted
            dest_file = (stage_resolved / skill_name / rel_inside).resolve()
            if not dest_file.is_relative_to(stage_resolved):
                return
            fh = tf.extractfile(member)
            if fh is not None:
                data = fh.read(MAX_SKILL_MEMBER_BYTES + 1)
                if len(data) > MAX_SKILL_MEMBER_BYTES:
                    raise ValueError(f"tarball member exceeded limit: {member.name}")
                total_extracted += len(data)
                if total_extracted > MAX_SKILL_TAR_TOTAL_BYTES:
                    raise ValueError(f"tarball extraction exceeded limit ({MAX_SKILL_TAR_TOTAL_BYTES} bytes)")
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                dest_file.write_bytes(data)
                if not IS_WINDOWS and (member.mode & 0o111):
                    os.chmod(dest_file, 0o755)

        layout_a: list[tuple[tarfile.TarInfo, str, Path]] = []
        layout_b: list[tuple[tarfile.TarInfo, str, Path]] = []
        has_root_skill_md = False

        for member, inner in safe_entries:
            if inner == ("SKILL.md",):
                has_root_skill_md = True
            # (a) subdir/<skill>/SKILL.md or skills/<skill>/SKILL.md (when subdir empty) or <skill>/SKILL.md
            if subdir_clean and len(inner) >= 3 and inner[0] == subdir_clean:
                sname, rel_p = inner[1], Path(*inner[2:])
                if RE_SAFE_SKILL_NAME.match(sname) and (not allowed_skills or sname in allowed_skills):
                    layout_a.append((member, sname, rel_p))
            elif not subdir_clean and len(inner) >= 3 and inner[0] == "skills":
                sname, rel_p = inner[1], Path(*inner[2:])
                if RE_SAFE_SKILL_NAME.match(sname) and (not allowed_skills or sname in allowed_skills):
                    layout_a.append((member, sname, rel_p))
            elif len(inner) >= 2 and allowed_skills and inner[0] in allowed_skills:
                sname, rel_p = inner[0], Path(*inner[1:])
                if RE_SAFE_SKILL_NAME.match(sname):
                    layout_a.append((member, sname, rel_p))

            # (b) .claude/skills/<skill>/SKILL.md
            if len(inner) >= 4 and inner[0] == ".claude" and inner[1] == "skills":
                sname, rel_p = inner[2], Path(*inner[3:])
                if RE_SAFE_SKILL_NAME.match(sname) and (not allowed_skills or sname in allowed_skills):
                    layout_b.append((member, sname, rel_p))

        # Precedence: (a) > (b) > (c)
        chosen: list[tuple[tarfile.TarInfo, str, Path]] = []
        if any(rel == Path("SKILL.md") for _, _, rel in layout_a):
            chosen = layout_a
        elif any(rel == Path("SKILL.md") for _, _, rel in layout_b):
            chosen = layout_b
        elif single_skill and has_root_skill_md:
            for member, inner in safe_entries:
                if inner == ("SKILL.md",) or (len(inner) >= 2 and inner[0] in _ROOT_SKILL_COMPANION_DIRS):
                    chosen.append((member, single_skill, Path(*inner)))

        for member, sname, rel_p in chosen:
            _extract_to(member, sname, rel_p)

    for child in sorted(stage_resolved.iterdir()):
        if child.is_dir() and (child / "SKILL.md").is_file() and (child / "SKILL.md").stat().st_size > 0:
            staged_skills[child.name] = child
    return staged_skills


def _swap_dir_atomic(target: Path, staged_dir: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_new = target.parent / f".{target.name}.new.{os.getpid()}"
    tmp_bak = target.parent / f".{target.name}.bak.{os.getpid()}"
    shutil.rmtree(tmp_new, ignore_errors=True)
    shutil.rmtree(tmp_bak, ignore_errors=True)

    try:
        shutil.copytree(staged_dir, tmp_new)
        had_old = target.exists()
        if had_old:
            os.replace(target, tmp_bak)
        try:
            os.replace(tmp_new, target)
        except Exception:
            if had_old and tmp_bak.exists():
                os.replace(tmp_bak, target)
            raise
        if tmp_bak.exists():
            shutil.rmtree(tmp_bak, ignore_errors=True)
    finally:
        if tmp_new.exists():
            shutil.rmtree(tmp_new, ignore_errors=True)


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def _apply_skill_dir_atomic(
    skill_name: str,
    staged_dir: Path,
    antigravity_skills_dir: Path,
    config_skills_dir: Path,
) -> str:
    """Atomically replace a skill at its canonical path while preserving symlinks/junctions."""
    ag_path = antigravity_skills_dir / skill_name
    cfg_path = config_skills_dir / skill_name

    if _is_link_or_junction(ag_path) and ag_path.exists():
        canonical = ag_path.resolve()
        ensure_symlink = None
    elif _is_link_or_junction(cfg_path) and cfg_path.exists():
        canonical = cfg_path.resolve()
        ensure_symlink = None
    elif cfg_path.is_dir():
        canonical = cfg_path
        ensure_symlink = ag_path if (antigravity_skills_dir.is_dir() and not ag_path.exists()) else None
    elif ag_path.is_dir():
        canonical = ag_path
        ensure_symlink = None
    else:
        config_skills_dir.mkdir(parents=True, exist_ok=True)
        canonical = cfg_path
        ensure_symlink = ag_path if antigravity_skills_dir.is_dir() else None

    protected_roots = set()
    for root_dir in (antigravity_skills_dir, config_skills_dir):
        if root_dir.exists():
            protected_roots.add(root_dir.resolve())
    gemini_root = (HOME / ".gemini").resolve()
    canonical_res = canonical.resolve()
    if not canonical_res.is_relative_to(gemini_root):
        raise ValueError(f"Refusing to write skill outside ~/.gemini: {canonical_res}")
    if canonical_res in protected_roots:
        raise ValueError(f"Refusing to overwrite skills root directory: {canonical}")

    _swap_dir_atomic(canonical, staged_dir)

    if ag_path.is_dir() and not _is_link_or_junction(ag_path) and ag_path.resolve() != canonical.resolve():
        _swap_dir_atomic(ag_path, staged_dir)

    if ensure_symlink is not None and not ensure_symlink.exists() and not _is_link_or_junction(ensure_symlink):
        try:
            link_or_copy_dir(canonical, ensure_symlink)
        except OSError:
            pass

    return str(canonical)


def _sync_skill_pack_from_github(
    pack_name: str,
    repo_slug: str,
    subdir: str = "skills",
    expected_skills: list[str] | None = None,
) -> tuple[bool, str, str | None, list[str]]:
    """Download the official GitHub tarball of a skill pack and atomically swap its skills."""
    headers = _github_headers()
    ref_tag: str | None = None
    tar_url: str | None = None

    for kind, url in (
        ("release", f"https://api.github.com/repos/{repo_slug}/releases/latest"),
        ("tag", f"https://api.github.com/repos/{repo_slug}/tags?per_page=1"),
        ("commit", f"https://api.github.com/repos/{repo_slug}/commits?per_page=1"),
    ):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    if kind == "release" and isinstance(data, dict) and data.get("tag_name"):
                        ref_tag = str(data["tag_name"])
                        tar_url = str(data.get("tarball_url") or f"https://api.github.com/repos/{repo_slug}/tarball/{ref_tag}")
                        break
                    if kind == "tag" and isinstance(data, list) and data and data[0].get("name"):
                        ref_tag = str(data[0]["name"])
                        tar_url = str(data[0].get("tarball_url") or f"https://api.github.com/repos/{repo_slug}/tarball/{ref_tag}")
                        break
                    if kind == "commit" and isinstance(data, list) and data and data[0].get("sha"):
                        ref_tag = str(data[0]["sha"])[:7]
                        tar_url = f"https://api.github.com/repos/{repo_slug}/tarball/{ref_tag}"
                        break
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and kind == "release":
                continue
            return False, f"GitHub API HTTP {exc.code} ({repo_slug})", None, []
        except Exception as exc:
            return False, f"GitHub API error ({repo_slug}): {exc}", None, []

    if not (ref_tag and tar_url):
        return False, f"impossible de resoudre la version amont pour {repo_slug}", None, []
    if not _is_allowed_github_url(tar_url):
        return False, f"URL tarball non autorisee refusee pour {repo_slug}", ref_tag, []

    ag_skills_dir = HOME / ".gemini" / "antigravity" / "skills"
    cfg_skills_dir = HOME / ".gemini" / "config" / "skills"

    with tempfile.TemporaryDirectory(prefix=f"agy_skillpack_{pack_name}_") as tmp:
        tmp_dir = Path(tmp)
        tar_path = tmp_dir / f"{pack_name}.tar.gz"
        stage_dir = tmp_dir / "stage"
        stage_dir.mkdir()

        try:
            _download_https_bounded(tar_url, tar_path, headers=headers, timeout_s=60.0, max_bytes=MAX_SKILL_TAR_TOTAL_BYTES)
        except Exception as exc:
            return False, f"echec telechargement tarball {repo_slug}@{ref_tag}: {exc}", ref_tag, []

        try:
            staged = _extract_skill_pack_from_tar_gz(
                tar_path,
                stage_dir,
                subdir=subdir,
                allowed_skills=set(expected_skills) if expected_skills else None,
            )
        except Exception as exc:
            return False, f"echec extraction tarball {repo_slug}@{ref_tag}: {exc}", ref_tag, []

        if not staged:
            return False, f"aucune skill (SKILL.md) trouvee dans {repo_slug}@{ref_tag}/{subdir}", ref_tag, []

        updated_names: list[str] = []
        for sname, sdir in sorted(staged.items()):
            _apply_skill_dir_atomic(sname, sdir, ag_skills_dir, cfg_skills_dir)
            updated_names.append(sname)

    pstate = load_skill_packs_state()
    pstate[pack_name] = {
        "repo": repo_slug,
        "installed_version": ref_tag,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "skills_count": len(updated_names),
        "skills": updated_names,
    }
    save_skill_packs_state(pstate)
    return True, f"synced {len(updated_names)} skill(s) from {repo_slug}@{ref_tag}", ref_tag, updated_names


def _install_binary_atomic(src_bytes: bytes, dest_path: Path, mode: int = 0o755) -> None:
    if not IS_WINDOWS:
        atomic_install_binary(src_bytes, dest_path, mode=mode)
        return
    old_path = dest_path.with_name(f"{dest_path.name}.old")
    try:
        old_path.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        atomic_install_binary(src_bytes, dest_path, mode=mode)
        return
    except OSError:
        if not dest_path.exists():
            raise
    if old_path.exists():
        old_path = dest_path.with_name(f"{dest_path.name}.old.{os.getpid()}")
    os.replace(dest_path, old_path)
    try:
        atomic_install_binary(src_bytes, dest_path, mode=mode)
    except Exception:
        try:
            os.replace(old_path, dest_path)
        except OSError:
            pass
        raise
    try:
        old_path.unlink(missing_ok=True)
    except OSError:
        pass


def _download_github_release_binaries(
    repo_slug: str,
    wanted_bins: set[str],
    asset_substrings: list[str],
    smoke_bin: str,
) -> tuple[bool, str]:
    headers = _github_headers()
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    try:
        req = urllib.request.Request(api_url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            rel = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return False, f"github api error: {exc}"

    if IS_WINDOWS:
        ext = ".zip"
        effective_subs = (
            asset_substrings
            if any("windows" in s.lower() for s in asset_substrings)
            else [f"{_release_arch_cpu()}-pc-windows-msvc"]
        )
        effective_wanted = {b if b.lower().endswith(".exe") else f"{b}.exe" for b in wanted_bins}
        effective_smoke = smoke_bin if smoke_bin.lower().endswith(".exe") else f"{smoke_bin}.exe"
    else:
        ext = ".tar.gz"
        effective_subs = asset_substrings
        effective_wanted = set(wanted_bins)
        effective_smoke = smoke_bin

    assets = rel.get("assets") or []
    tag = str(rel.get("tag_name") or "latest")
    chosen = None
    for sub in effective_subs:
        sub_low = sub.lower()
        for a in assets:
            name = str(a.get("name", ""))
            name_low = name.lower()
            if name_low.endswith(ext) and sub_low in name_low and ".sha256" not in name_low:
                chosen = a
                break
        if chosen:
            break

    if not chosen:
        return False, f"no matching {ext} asset for {effective_subs} in {repo_slug}@{tag}"

    asset_name = str(chosen["name"])
    dl_url = str(chosen["browser_download_url"])
    if not _is_allowed_github_url(dl_url):
        return False, f"disallowed download URL rejected for {asset_name}"
    sha_asset = next(
        (
            a
            for a in assets
            if str(a.get("name", "")) in {f"{asset_name}.sha256", f"{asset_name}.sha256sum"}
        ),
        None,
    )

    with tempfile.TemporaryDirectory(prefix="agy_dl_") as tmp:
        tmp_dir = Path(tmp)
        archive_path = tmp_dir / asset_name
        try:
            _download_https_bounded(dl_url, archive_path, headers={"User-Agent": headers["User-Agent"]}, timeout_s=60.0, max_bytes=MAX_DOWNLOAD_BYTES)
        except Exception as exc:
            return False, f"download failed ({asset_name}): {exc}"

        if sha_asset:
            sha_url = str(sha_asset.get("browser_download_url") or "")
            if not _is_allowed_github_url(sha_url):
                return False, f"disallowed SHA-256 URL rejected for {asset_name}"
            try:
                sha_opener = urllib.request.build_opener(_NoAuthCrossHostRedirectHandler())
                sha_req = urllib.request.Request(sha_url, headers={"User-Agent": headers["User-Agent"]})
                with sha_opener.open(sha_req, timeout=15) as sr:
                    raw_sha = sr.read(4096).decode("utf-8", errors="replace").strip()
                expected_hex = raw_sha.split()[0].lower() if raw_sha else ""
                if len(expected_hex) != 64 or not all(ch in "0123456789abcdef" for ch in expected_hex):
                    return False, f"malformed SHA-256 digest for {asset_name}"
                hasher = hashlib.sha256()
                with archive_path.open("rb") as afh:
                    while True:
                        chunk = afh.read(65536)
                        if not chunk:
                            break
                        hasher.update(chunk)
                actual_hex = hasher.hexdigest().lower()
                if actual_hex != expected_hex:
                    return False, f"SHA-256 mismatch for {asset_name}"
            except Exception as exc:
                return False, f"SHA-256 verification failed for {asset_name}: {exc}"

        try:
            if asset_name.lower().endswith(".zip"):
                bins_data = _extract_binaries_from_zip(archive_path, effective_wanted)
            else:
                bins_data = _extract_binaries_from_tar_gz(archive_path, effective_wanted)
        except Exception as exc:
            return False, f"archive extract failed: {exc}"

        if effective_smoke not in bins_data:
            return False, f"binary '{effective_smoke}' not found in {asset_name}"

        stage_bin = tmp_dir / effective_smoke
        stage_bin.write_bytes(bins_data[effective_smoke])
        if not IS_WINDOWS:
            os.chmod(stage_bin, 0o755)
        rc_s, out_s, err_s = run_cmd([str(stage_bin), "--version"], timeout_s=10)
        if rc_s != 0:
            return False, f"smoke-test failed: {(err_s or out_s).strip()[:120]}"

        for bname, content in bins_data.items():
            _install_binary_atomic(content, LOCAL_BIN_DIR / bname, mode=0o755)

        ver_line = out_s.strip().splitlines()[0][:80] if out_s.strip() else tag
        return True, f"installed {repo_slug}@{tag} ({ver_line})"


def _is_security_hold_output(text: str) -> bool:
    low = text.lower()
    return "security check failed" in low or "tag hijack" in low or "force re-tag" in low


def spawn_background_updater(
    targets: list[dict[str, Any]],
    dry_run: bool,
    entry_script: Path | None = None,
) -> bool:
    if dry_run or not targets:
        return False
    payload = json.dumps(targets)
    script = entry_script if entry_script is not None else ENTRYPOINT_PATH
    try:
        spawn_detached(
            [sys.executable, str(script.resolve()), "--_bg-update-payload", payload]
        )
        return True
    except OSError:
        return False


def run_background_updater_worker(payload_json: str) -> int:
    with WorkspaceLock("updater", lock_dir=CACHE_DIR) as lock:
        if not lock.acquired:
            return 0

        try:
            targets = json.loads(payload_json)
        except Exception:
            return 1
        if not isinstance(targets, list):
            return 1

        arch = _detect_linux_arch()
        cpu = _release_arch_cpu()
        log_lines = [f"=== Background Update/Install Run {datetime.now(timezone.utc).isoformat()} ==="]
        outcomes: list[dict[str, Any]] = []

        for item in targets:
            tool = str(item.get("tool", ""))
            method = str(item.get("method", ""))
            path_s = str(item.get("path", ""))
            target_ver = str(item.get("target_version", ""))
            rc = 1
            detail = "unsupported"
            status = "failed"

            if method == "pipx_graphify" and shutil.which("pipx"):
                rc, out, err = run_cmd(["pipx", "upgrade", "graphifyy"], timeout_s=240)
                detail = (out or err).strip().splitlines()[-1][:160] if (out or err).strip() else f"rc={rc}"
                gbin = shutil.which("graphify")
                if rc == 0 and gbin:
                    rc_i, _, _ = run_cmd([gbin, "antigravity", "install"], timeout_s=30)
                    if rc_i == 0:
                        detail += " + skill refreshed"
                status = "ok" if rc == 0 else "failed"
            elif method == "uv_tool_graphify" and shutil.which("uv"):
                rc, out, err = run_cmd(["uv", "tool", "upgrade", "graphifyy"], timeout_s=240)
                detail = (out or err).strip().splitlines()[-1][:160] if (out or err).strip() else f"rc={rc}"
                gbin = shutil.which("graphify")
                if rc == 0 and gbin:
                    rc_i, _, _ = run_cmd([gbin, "antigravity", "install"], timeout_s=30)
                    if rc_i == 0:
                        detail += " + skill refreshed"
                status = "ok" if rc == 0 else "failed"
            elif method == "skill_pack_tarball":
                repo_slug = str(item.get("repo", ""))
                subdir = str(item.get("subdir", "skills"))
                exp_skills = item.get("skills") if isinstance(item.get("skills"), list) else None
                ok_sp, msg_sp, new_ver, _ = _sync_skill_pack_from_github(
                    tool, repo_slug, subdir=subdir, expected_skills=exp_skills
                )
                rc = 0 if ok_sp else 1
                detail = msg_sp
                if new_ver:
                    target_ver = new_ver
                status = "ok" if ok_sp else "failed"
            elif method == "agy_fast_update":
                installer = HOME / ".gemini" / "config" / "plugins" / "agy-fast" / "scripts" / "install.mjs"
                combined_out = ""
                if installer.is_file() and shutil.which("node"):
                    rc, out, err = run_cmd(["node", str(installer), "update"], timeout_s=180)
                    combined_out = f"{out}\n{err}".strip()
                    detail = combined_out.splitlines()[-1][:200] if combined_out else f"rc={rc}"
                if rc != 0 and _is_security_hold_output(combined_out):
                    status = "security_hold"
                else:
                    if rc != 0 and shutil.which("npx"):
                        rc, out, err = run_cmd(["npx", "-y", "agy-fast", "update"], timeout_s=180)
                        combined_out = f"{out}\n{err}".strip()
                        detail = combined_out.splitlines()[-1][:200] if combined_out else f"rc={rc}"
                    status = "ok" if rc == 0 else ("security_hold" if _is_security_hold_output(combined_out) else "failed")
            elif method == "context_mode_update":
                if shutil.which("npx"):
                    rc, out, err = run_cmd(["npx", "-y", "antigravity-plugin-context-mode", "install"], timeout_s=180)
                    combined_out = f"{out}\n{err}".strip()
                    detail = combined_out.splitlines()[-1][:200] if combined_out else f"rc={rc}"
                    status = "ok" if rc == 0 else ("security_hold" if _is_security_hold_output(combined_out) else "failed")
                else:
                    rc, detail, status = 1, "npx introuvable", "failed"
            elif method == "install_uv":
                if IS_WINDOWS:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="astral-sh/uv",
                        wanted_bins={"uv.exe", "uvx.exe"},
                        asset_substrings=[f"{cpu}-pc-windows-msvc"],
                        smoke_bin="uv.exe",
                    )
                else:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="astral-sh/uv",
                        wanted_bins={"uv", "uvx"},
                        asset_substrings=[f"{arch}-unknown-linux-gnu", f"{arch}-unknown-linux-musl"],
                        smoke_bin="uv",
                    )
                if ok:
                    rc, detail, status = 0, msg, "ok"
                elif shutil.which("pipx"):
                    rc, out, err = run_cmd(["pipx", "install", "uv"], timeout_s=180)
                    detail = (out or err).strip().splitlines()[-1][:160] if (out or err).strip() else msg
                    status = "ok" if rc == 0 else "failed"
                else:
                    rc, detail, status = 1, msg, "failed"
            elif method == "install_fd":
                fdfind_bin = None if IS_WINDOWS else shutil.which("fdfind")
                if fdfind_bin:
                    try:
                        LOCAL_BIN_DIR.mkdir(parents=True, exist_ok=True)
                        dest = LOCAL_BIN_DIR / "fd"
                        if dest.is_symlink() or dest.exists():
                            dest.unlink()
                        dest.symlink_to(fdfind_bin)
                        rc, detail, status = 0, f"symlinked {dest} -> {fdfind_bin}", "ok"
                    except OSError as exc:
                        rc, detail, status = 1, f"symlink failed: {exc}", "failed"
                elif IS_WINDOWS:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="sharkdp/fd",
                        wanted_bins={"fd.exe"},
                        asset_substrings=[f"{cpu}-pc-windows-msvc"],
                        smoke_bin="fd.exe",
                    )
                    rc, detail, status = (0 if ok else 1), msg, ("ok" if ok else "failed")
                else:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="sharkdp/fd",
                        wanted_bins={"fd"},
                        asset_substrings=[f"{arch}-unknown-linux-musl", f"{arch}-unknown-linux-gnu"],
                        smoke_bin="fd",
                    )
                    rc, detail, status = (0 if ok else 1), msg, ("ok" if ok else "failed")
            elif method == "install_rg":
                if IS_WINDOWS:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="BurntSushi/ripgrep",
                        wanted_bins={"rg.exe"},
                        asset_substrings=[f"{cpu}-pc-windows-msvc"],
                        smoke_bin="rg.exe",
                    )
                else:
                    ok, msg = _download_github_release_binaries(
                        repo_slug="BurntSushi/ripgrep",
                        wanted_bins={"rg"},
                        asset_substrings=[f"{arch}-unknown-linux-musl", f"{arch}-unknown-linux-gnu"],
                        smoke_bin="rg",
                    )
                rc, detail, status = (0 if ok else 1), msg, ("ok" if ok else "failed")
            elif method == "rustup_update" and shutil.which("rustup"):
                rc, out, err = run_cmd(["rustup", "update"], timeout_s=240)
                detail = (out or err).strip().splitlines()[-1][:160] if (out or err).strip() else f"rc={rc}"
                status = "ok" if rc == 0 else "failed"
            elif method == "git_pull" and path_s and shutil.which("git"):
                repo_dir = Path(path_s)
                rc_st, st_out, _ = run_cmd(["git", "status", "--porcelain"], cwd=repo_dir, timeout_s=10)
                if rc_st == 0 and not st_out.strip():
                    rc, out, err = run_cmd(["git", "pull", "--ff-only"], cwd=repo_dir, timeout_s=60)
                    detail = (out or err).strip().splitlines()[-1][:160] if (out or err).strip() else f"rc={rc}"
                    status = "ok" if rc == 0 else "failed"
                else:
                    rc, detail, status = 2, "skipped: dirty working tree", "skipped"

            detail = redact_secrets(detail)
            outcomes.append(
                {"tool": tool, "method": method, "target_version": target_ver, "status": status, "detail": detail}
            )
            log_lines.append(f"[{status.upper()}] {tool} ({method}): {detail}")

        try:
            with safe_open_append_private(UPDATER_LOG_PATH) as log_fh:
                log_fh.write("\n".join(log_lines) + "\n")
        except OSError:
            pass

        status_payload = {
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "outcomes": outcomes,
        }
        atomic_write(UPDATER_STATUS_PATH, json.dumps(status_payload, indent=2) + "\n", private=True)

        if any(o["status"] == "ok" for o in outcomes):
            GITHUB_CACHE_PATH.unlink(missing_ok=True)

        ok_cnt = sum(1 for o in outcomes if o["status"] == "ok")
        hold_cnt = sum(1 for o in outcomes if o["status"] == "security_hold")
        fail_cnt = sum(1 for o in outcomes if o["status"] == "failed")
        notify_desktop(
            "Agy-Workspace-Sync — MAJ / Install Arriere-Plan",
            f"{ok_cnt} reussi(s) · {hold_cnt} security_hold · {fail_cnt} echec(s)",
            urgency="normal" if (fail_cnt == 0 and hold_cnt == 0) else "critical",
        )
        return 0
