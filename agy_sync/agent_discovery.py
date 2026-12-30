"""agy_sync.agent_discovery — Read-only multi-coder, plugin, skill, root & parity resolver."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from .config import CONFIG_MOD as _cfg
from .platform_compat import IS_LINUX, IS_MACOS, IS_WINDOWS, is_windows_store_stub
from .security import redact_secrets

_MAX_META_BYTES = 65536
_RE_VERSION_ASSIGN = re.compile(r'^VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_RE_DESKTOP_VER = re.compile(r"^(?:X-AppVersion\s*=\s*|Comment=.*\bv)(\d+\.\d+(?:\.\d+)?)", re.MULTILINE)
_RE_YAML_DESC = re.compile(r"^\s*description\s*:\s*['\"]?([^\r\n'\"#]+)", re.MULTILINE)
_PROJECT_AGENT_MARKERS = (".agent", "CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules", ".github/copilot-instructions.md")
_ECO_PREFIXES = ("antigravity-plugin-", "antigravity-skill-", "antigravity-", "claude-code-", "gemini-cli-", "mcp-server-", "codex-")
_ECO_SUFFIXES = ("-antigravity", "-claude-code", "-mcp-server", "-plugin", "-skill", "-codex", "-mcp")
_PLUGIN_META_FILES = ("package.json", "plugin.json", ".claude-plugin/plugin.json", "manifest.json")
_MCP_MARKER_FILES = ("mcp.json", ".mcp.json", "dist/mcp-server.mjs", "dist/mcp-server.js")


def canonicalize_tool_name(name: str) -> str:
    """Strip common coding-agent ecosystem affixes for cross-ecosystem dedup."""
    s = str(name or "").strip().lower()
    changed = bool(s)
    while changed:
        changed = False
        for pfx in _ECO_PREFIXES:
            if s.startswith(pfx) and len(s) > len(pfx):
                s, changed = s[len(pfx):], True
        for sfx in _ECO_SUFFIXES:
            if s.endswith(sfx) and len(s) > len(sfx):
                s, changed = s[:-len(sfx)], True
    return s.strip("-_ ")


def _which(*names: str) -> str | None:
    for name in names:
        found = shutil.which(name)
        if found and not (IS_WINDOWS and is_windows_store_stub(found)):
            return found
    return None


def _read_bounded(path: Path, max_bytes: int = _MAX_META_BYTES) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _safe_resolve(path: Path) -> str:
    try:
        return str(path.resolve())
    except OSError:
        return str(path)


def _xdg(env_key: str, *fallback: str) -> Path:
    raw = os.environ.get(env_key)
    return Path(raw) if raw else _cfg.HOME.joinpath(*fallback)


def _vscode_global_storage() -> Path:
    if IS_WINDOWS:
        return Path(os.environ.get("APPDATA") or (_cfg.HOME / "AppData" / "Roaming")) / "Code" / "User" / "globalStorage"
    if IS_MACOS:
        return _cfg.HOME / "Library" / "Application Support" / "Code" / "User" / "globalStorage"
    return _xdg("XDG_CONFIG_HOME", ".config") / "Code" / "User" / "globalStorage"


def _find_vscode_exts(ext_root: Path, *prefixes: str) -> list[Path]:
    if not ext_root.is_dir():
        return []
    try:
        return [c for c in sorted(ext_root.iterdir(), key=lambda p: p.name.lower()) if c.name.lower().startswith(prefixes)][:8]
    except OSError:
        return []


def _make_agent(
    agent_id: str, name: str, binary: str | None, config_paths: list[Path],
    skill_dirs: list[Path] | None = None, plugin_dirs: list[Path] | None = None,
    mcp_configs: list[Path] | None = None, offload_probes: list[Path] | None = None,
) -> dict[str, Any]:
    ex_cfg = [str(p) for p in config_paths if p.exists() or p.is_symlink()]
    ex_sk = [str(p) for p in (skill_dirs or []) if p.is_dir()]
    ex_pl = [str(p) for p in (plugin_dirs or []) if p.is_dir()]
    ex_mcp = [str(p) for p in (mcp_configs or []) if p.exists() or p.is_symlink()]
    offload = [{"link": str(p), "target": _safe_resolve(p)} for p in (offload_probes or []) if p.is_symlink()]
    return {
        "id": agent_id, "name": name,
        "installed": bool(binary or ex_cfg or ex_sk or ex_pl or ex_mcp),
        "binary": binary, "config_paths": ex_cfg, "skill_dirs": ex_sk,
        "plugin_dirs": ex_pl, "mcp_configs": ex_mcp, "offload_symlinks": offload,
    }


def discover_coding_agents() -> dict[str, Any]:
    """Dynamically probe known AI coding agents and their config/skill/plugin roots."""
    home, xdg_cfg, xdg_data = _cfg.HOME, _xdg("XDG_CONFIG_HOME", ".config"), _xdg("XDG_DATA_HOME", ".local", "share")
    appdata, localappdata = os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")
    vs_gs, vs_ext = _vscode_global_storage(), home / ".vscode" / "extensions"
    ag_cfgs = [home / ".gemini", home / ".gemini" / "config" / "mcp_config.json", xdg_cfg / "Antigravity"]
    if IS_WINDOWS and appdata:
        ag_cfgs.append(Path(appdata) / "Antigravity")
    oc_cfgs = [xdg_cfg / "opencode", xdg_data / "opencode"] + (
        [Path(p) / "opencode" for p in (appdata, localappdata) if p] if IS_WINDOWS else []
    )
    try:
        aider_paths = sorted(home.glob(".aider*"), key=lambda p: p.name.lower())[:8]
    except OSError:
        aider_paths = []
    agents: dict[str, dict[str, Any]] = {
        "antigravity": _make_agent(
            "antigravity", "Google Antigravity", _which("agy", "antigravity"), ag_cfgs,
            skill_dirs=[home / ".gemini" / "config" / "skills", home / ".gemini" / "antigravity" / "skills"],
            plugin_dirs=[home / ".gemini" / "config" / "plugins", home / ".gemini" / "antigravity" / "plugins"],
            mcp_configs=[home / ".gemini" / "config" / "mcp_config.json"],
            offload_probes=[home / ".gemini", home / ".gemini" / "antigravity", home / ".gemini" / "config", xdg_cfg / "Antigravity"],
        ),
        "gemini-cli": _make_agent(
            "gemini-cli", "Gemini CLI", _which("gemini"),
            [home / ".gemini" / "settings.json", home / ".gemini" / "extensions"],
            plugin_dirs=[home / ".gemini" / "extensions"],
        ),
        "claude-code": _make_agent(
            "claude-code", "Claude Code", _which("claude"),
            [home / ".claude", home / ".claude.json", home / ".claude" / "commands", home / ".claude" / "agents"],
            skill_dirs=[home / ".claude" / "skills"], plugin_dirs=[home / ".claude" / "plugins"],
            mcp_configs=[home / ".claude.json"],
        ),
        "codex": _make_agent(
            "codex", "OpenAI Codex CLI", _which("codex"), [home / ".codex", home / ".codex" / "config.toml"],
            skill_dirs=[home / ".codex" / "skills", home / ".agents" / "skills"], mcp_configs=[home / ".codex" / "config.toml"],
        ),
        "cursor": _make_agent(
            "cursor", "Cursor", _which("cursor"), [home / ".cursor", home / ".cursor" / "rules"],
            skill_dirs=[home / ".cursor" / "rules"], mcp_configs=[home / ".cursor" / "mcp.json"],
        ),
        "windsurf": _make_agent(
            "windsurf", "Windsurf", _which("windsurf"), [home / ".codeium" / "windsurf"],
            mcp_configs=[home / ".codeium" / "windsurf" / "mcp_config.json"],
        ),
        "opencode": _make_agent("opencode", "OpenCode", _which("opencode"), oc_cfgs),
        "cline": _make_agent("cline", "Cline", None, [vs_gs / "saoudrizwan.claude-dev", *_find_vscode_exts(vs_ext, "saoudrizwan.claude-dev-")]),
        "roo-code": _make_agent("roo-code", "Roo Code", None, [vs_gs / "rooveterinaryinc.roo-cline", *_find_vscode_exts(vs_ext, "rooveterinaryinc.roo-cline-")]),
        "continue": _make_agent("continue", "Continue", None, [home / ".continue", *_find_vscode_exts(vs_ext, "continue.continue-")]),
        "aider": _make_agent("aider", "Aider", _which("aider"), aider_paths),
        "vscode-copilot": _make_agent("vscode-copilot", "VS Code Copilot", None, _find_vscode_exts(vs_ext, "github.copilot-")),
    }
    detected = [aid for aid, info in agents.items() if info["installed"]]
    if "antigravity" in detected:
        detected = ["antigravity", *[a for a in detected if a != "antigravity"]]
    return {
        "agents": agents, "detected_agents": detected, "detected_count": len(detected),
        "primary_agent": "antigravity" if agents["antigravity"]["installed"] else (detected[0] if detected else None),
        "os": "windows" if IS_WINDOWS else ("macos" if IS_MACOS else "linux"),
    }


def _extract_plugin_meta(plugin_dir: Path) -> tuple[str | None, str, bool, str | None]:
    version: str | None = None
    source, git_slug = "local", None
    has_mcp = any((plugin_dir / rel).exists() for rel in _MCP_MARKER_FILES)
    git_cfg = plugin_dir / ".git" / "config"
    if git_cfg.is_file():
        m = _cfg.RE_GITHUB_URL.search(_read_bounded(git_cfg, 16384))
        if m:
            git_slug, source = m.group(1), f"git:{m.group(1)}"
    for rel in _PLUGIN_META_FILES:
        mf = plugin_dir / rel
        if not mf.is_file():
            continue
        if rel == "package.json" and source == "local":
            source = "npm"
        try:
            data = json.loads(_read_bounded(mf))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        if not version and isinstance(data.get("version"), str) and data["version"].strip():
            version = data["version"].strip()
        if not has_mcp:
            scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
            if "mcp" in str(data.get("name") or "").lower() or "mcpServers" in data or "mcp" in data or any("mcp" in str(k).lower() for k in scripts):
                has_mcp = True
    if not version and (plugin_dir / "VERSION").is_file():
        vtxt = _read_bounded(plugin_dir / "VERSION", 256).strip()
        version = vtxt.splitlines()[0][:32] if vtxt else None
    return version, source, has_mcp, git_slug


def _extract_skill_desc(skill_dir: Path) -> str:
    md = skill_dir / "SKILL.md"
    txt = _read_bounded(md, 4096) if md.is_file() else ""
    if txt.startswith("---"):
        parts = txt.split("---", 2)
        m = _RE_YAML_DESC.search(parts[1]) if len(parts) >= 3 else None
        if m:
            return redact_secrets(" ".join(m.group(1).strip().split())[:160])
    return ""


def discover_installed_plugins_and_skills(agents_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """Enumerate installed plugins and skills across Antigravity and all detected agents."""
    info = agents_info if isinstance(agents_info, dict) else discover_coding_agents()
    agents_map = info.get("agents") if isinstance(info.get("agents"), dict) else {}
    ordered = [a for a in (info.get("detected_agents") or []) if a in agents_map]
    if "antigravity" in agents_map and "antigravity" not in ordered:
        ordered.insert(0, "antigravity")
    pack_lookup = {
        str(s).strip().lower(): str(pn)
        for pn, pc in (_cfg.DEFAULT_SKILL_PACKS or {}).items()
        if isinstance(pc, dict)
        for s in (pc.get("skills") or [])
    }
    plugins: list[dict[str, Any]] = []
    skills: list[dict[str, Any]] = []
    by_agent: dict[str, dict[str, int]] = {}
    installed_slugs: set[str] = set()
    installed_names: set[str] = set()
    seen_p: set[tuple[str, str]] = set()
    seen_s: set[tuple[str, str]] = set()
    sk_res: list[str] = []

    def _add_name(raw: str) -> None:
        low = raw.strip().lower()
        if low:
            installed_names.add(low)
            canon = canonicalize_tool_name(low)
            if len(canon) >= 4:
                installed_names.add(canon)

    def _rec_skill(aid: str, child: Path, pack_hint: str | None = None) -> int:
        is_sym, res = child.is_symlink(), _safe_resolve(child)
        rkey = os.path.normcase(res)
        if (aid, rkey) in seen_s:
            return 0
        seen_s.add((aid, rkey))
        _add_name(child.name)
        skills.append({
            "name": child.name, "agent": aid, "path": str(child),
            "symlink_target": res if is_sym else None, "is_mirrored": False,
            "description": _extract_skill_desc(child) if child.is_dir() else "",
            "pack": pack_hint or pack_lookup.get(child.name.lower()),
        })
        sk_res.append(rkey)
        return 1

    for aid in ordered:
        ag, pc, sc = agents_map[aid], 0, 0
        for pdir_s in ag.get("plugin_dirs") or []:
            pdir = Path(pdir_s)
            try:
                children = sorted(pdir.iterdir(), key=lambda p: p.name.lower()) if pdir.is_dir() else []
            except OSError:
                continue
            for child in children:
                dangling = child.is_symlink() and not child.exists()
                if child.name.startswith(".") or (not dangling and not child.is_dir()):
                    continue
                rkey = os.path.normcase(_safe_resolve(child))
                if (aid, rkey) in seen_p:
                    continue
                seen_p.add((aid, rkey))
                ver, src, has_mcp, gslug, status = (None, "local", False, None, "broken_symlink") if dangling else (*_extract_plugin_meta(child), "active")
                if gslug:
                    installed_slugs.add(gslug.lower())
                _add_name(child.name)
                plugins.append({"name": child.name, "version": ver, "agent": aid, "path": str(child), "source": src, "has_mcp": has_mcp, "status": status})
                pc += 1
                bundled = child / "skills"
                if not dangling and bundled.is_dir():
                    try:
                        for sub in sorted(bundled.iterdir(), key=lambda p: p.name.lower()):
                            if not sub.name.startswith(".") and sub.is_dir() and (sub / "SKILL.md").is_file():
                                sc += _rec_skill(aid, sub, pack_hint=child.name)
                    except OSError:
                        pass
        for sdir_s in ag.get("skill_dirs") or []:
            sdir = Path(sdir_s)
            try:
                children = sorted(sdir.iterdir(), key=lambda p: p.name.lower()) if sdir.is_dir() else []
            except OSError:
                continue
            for child in children:
                if child.name.startswith(".") or (aid == "cursor" and not child.is_dir()):
                    continue
                if child.is_dir() or (child.is_symlink() and child.exists()):
                    sc += _rec_skill(aid, child)
        by_agent[aid] = {"plugins": pc, "skills": sc}

    res_cnt: dict[str, int] = {}
    name_cnt: dict[str, int] = {}
    for rk, sk in zip(sk_res, skills):
        res_cnt[rk] = res_cnt.get(rk, 0) + 1
        nl = sk["name"].lower()
        name_cnt[nl] = name_cnt.get(nl, 0) + 1
    for rk, sk in zip(sk_res, skills):
        sk["is_mirrored"] = res_cnt.get(rk, 0) > 1 or name_cnt.get(sk["name"].lower(), 0) > 1
    return {
        "plugins": plugins, "skills": skills, "plugins_count": len(plugins),
        "skills_count": len(skills), "by_agent": by_agent,
        "installed_slugs": sorted(installed_slugs), "installed_names": sorted(installed_names),
    }


def _agent_markers(repo_dir: Path) -> list[str]:
    return [m for m in _PROJECT_AGENT_MARKERS if (repo_dir / m).exists()]


def discover_agent_marked_repos(roots: list[str]) -> list[dict[str, Any]]:
    """Return immediate subdirectories of roots carrying AI agent config markers."""
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for root_s in roots:
        rpath = Path(root_s)
        try:
            children = sorted(rpath.iterdir(), key=lambda p: p.name.lower())[:64] if rpath.is_dir() else []
        except OSError:
            continue
        for child in children:
            if len(found) >= 100:
                return found
            if child.name.startswith(".") or child.name in _cfg.EXCLUDED_DIRS or not child.is_dir():
                continue
            key = os.path.normcase(_safe_resolve(child))
            markers = _agent_markers(child) if key not in seen else []
            if markers:
                seen.add(key)
                found.append({"name": child.name, "path": str(child), "markers": markers})
    return found


def discover_dynamic_project_roots(cfg: dict[str, Any] | None = None) -> list[str]:
    """Resolve existing project root directories dynamically across Linux, Windows, and macOS."""
    home = _cfg.HOME
    defaults = (
        (home / "Documents" / "Projet", home / "Documents" / "Projects", home / "Projects", home / "source" / "repos", home / "dev", home / "code")
        if IS_WINDOWS
        else (home / "Documents" / "Projet", home / "Documents" / "Projets", home / "Projets", home / "Projects", home / "dev", home / "code", home / "workspace")
    )
    roots: list[str] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        if p.is_dir():
            key = os.path.normcase(_safe_resolve(p))
            if key not in seen:
                seen.add(key)
                roots.append(str(p))

    for raw in ((cfg or {}).get("project_roots") or []):
        if isinstance(raw, str) and raw.strip():
            _add(Path(raw).expanduser())
    for d in defaults:
        _add(d)
    for raw_ex in ((cfg or {}).get("extra_projects") or []):
        if isinstance(raw_ex, str) and raw_ex.strip() and (ep := Path(raw_ex).expanduser()).is_dir():
            _add(ep.parent)
    for base in (home, home / "Documents"):
        try:
            entries = sorted(base.iterdir(), key=lambda p: p.name.lower())[:64] if base.is_dir() else []
        except OSError:
            continue
        for entry in entries:
            if entry.name.startswith(".") or entry.name in _cfg.EXCLUDED_DIRS or not entry.is_dir():
                continue
            if os.path.normcase(_safe_resolve(entry)) in seen:
                continue
            try:
                subs = sorted(entry.iterdir(), key=lambda p: p.name.lower())[:32]
            except OSError:
                continue
            if any(s.is_dir() and not s.name.startswith(".") and _agent_markers(s) for s in subs):
                _add(entry)
    return roots


def _dir_fp(base: Path) -> tuple[str | None, str | None]:
    cfg_py = base / "agy_sync" / "config.py"
    if not cfg_py.is_file():
        return None, None
    m = _RE_VERSION_ASSIGN.search(_read_bounded(cfg_py, 16384))
    files: list[tuple[str, Path]] = []
    if (entry := base / "agy_workspace_sync.py").is_file():
        files.append(("agy_workspace_sync.py", entry))
    if (pkg := base / "agy_sync").is_dir():
        files.extend((f"agy_sync/{p.name}", p) for p in sorted(pkg.glob("*.py"), key=lambda x: x.name) if p.is_file())
    h = hashlib.sha256()
    for rel, path in sorted(files, key=lambda kv: kv[0]):
        try:
            h.update(f"{rel}\0".encode("utf-8") + path.read_bytes())
        except OSError:
            continue
    return (m.group(1) if m else None), h.hexdigest()[:16]


def _pyz_fp(pyz_path: Path) -> tuple[str | None, str | None]:
    if not pyz_path.is_file():
        return None, None
    ver, h = None, hashlib.sha256()
    try:
        with zipfile.ZipFile(pyz_path, "r") as zf:
            members = sorted(n for n in zf.namelist() if n == "agy_workspace_sync.py" or (n.startswith("agy_sync/") and n.endswith(".py") and n.count("/") == 1))
            for name in members:
                data = zf.read(name)
                if name == "agy_sync/config.py" and (m := _RE_VERSION_ASSIGN.search(data[:16384].decode("utf-8", errors="replace"))):
                    ver = m.group(1)
                h.update(f"{name}\0".encode("utf-8") + data)
    except Exception:
        return None, None
    return ver, h.hexdigest()[:16]


def _cmp_target(path: Path, ver: str | None, fp: str | None, src_ver: str | None, src_fp: str | None) -> dict[str, Any]:
    if ver is None and fp is None:
        return {"path": str(path), "status": "missing", "version": None, "fingerprint": None}
    synced = bool(src_ver) and ver == src_ver and (not src_fp or not fp or fp == src_fp)
    return {"path": str(path), "status": "synced" if synced else "outdated", "version": ver, "fingerprint": fp}


def audit_install_parity(src_root: Path | None = None) -> dict[str, Any]:
    """Compare version and source fingerprint across source, CLI, .pyz, .desktop, and .deb."""
    root = Path(src_root).resolve() if src_root is not None else _cfg.APP_ROOT
    src_ver, src_fp = _dir_fp(root)
    targets: dict[str, dict[str, Any]] = {
        "source": {"path": str(root), "status": "synced" if src_ver else "missing", "version": src_ver, "fingerprint": src_fp}
    }
    user_cli = _cfg.HOME / ".local" / "lib" / "agy-workspace-sync"
    if user_cli.is_dir():
        targets["user_cli"] = _cmp_target(user_cli, *_dir_fp(user_cli), src_ver, src_fp)
    else:
        bin_link = _cfg.LOCAL_BIN_DIR / "agy-sync"
        via_src = False
        if bin_link.is_symlink():
            try:
                bin_link.resolve().relative_to(root)
                via_src = True
            except (OSError, ValueError):
                pass
        targets["user_cli"] = (
            {"path": str(bin_link), "status": "synced", "version": src_ver, "fingerprint": src_fp, "via": "symlink_to_source"}
            if via_src and src_ver
            else {"path": str(user_cli), "status": "missing", "version": None, "fingerprint": None}
        )
    pyz_base = Path(os.environ.get("LOCALAPPDATA") or (_cfg.HOME / "AppData" / "Local")) if IS_WINDOWS else _xdg("XDG_DATA_HOME", ".local", "share")
    pyz_path = pyz_base / "agy-workspace-sync-portable" / "agy-workspace-sync.pyz"
    targets["portable_pyz"] = _cmp_target(pyz_path, *_pyz_fp(pyz_path), src_ver, src_fp)
    dt_cands = [
        _xdg("XDG_DATA_HOME", ".local", "share") / "applications" / "agy-workspace-sync-portable.desktop",
        _cfg.HOME / "Bureau" / "Agy-Workspace-Sync-Portable.desktop",
        _cfg.HOME / "Desktop" / "Agy-Workspace-Sync-Portable.desktop",
    ]
    ex_dt = [p for p in dt_cands if p.is_file()]
    if not ex_dt:
        targets["desktop_shortcut"] = {"path": str(dt_cands[0]), "status": "missing", "version": None, "fingerprint": None}
    else:
        dt_vers = [(m.group(1) if (m := _RE_DESKTOP_VER.search(_read_bounded(p, 8192))) else "") for p in ex_dt]
        targets["desktop_shortcut"] = {
            "path": str(ex_dt[0]), "status": "synced" if (bool(src_ver) and all(v == src_ver for v in dt_vers)) else "outdated",
            "version": dt_vers[0] or None, "fingerprint": None,
        }
    deb_dir = Path("/usr/lib/agy-workspace-sync")
    targets["system_deb"] = (
        _cmp_target(deb_dir, *_dir_fp(deb_dir), src_ver, src_fp)
        if (IS_LINUX and deb_dir.is_dir())
        else {"path": str(deb_dir), "status": "missing", "version": None, "fingerprint": None}
    )
    outdated = [k for k, v in targets.items() if v["status"] == "outdated"]
    missing = [k for k, v in targets.items() if v["status"] == "missing"]
    return {
        "in_sync": bool(src_ver) and not outdated, "source_version": src_ver, "source_fingerprint": src_fp,
        "outdated_targets": outdated, "missing_targets": missing, "targets": targets,
    }


__all__ = [
    "audit_install_parity", "canonicalize_tool_name", "discover_agent_marked_repos",
    "discover_coding_agents", "discover_dynamic_project_roots", "discover_installed_plugins_and_skills",
]
