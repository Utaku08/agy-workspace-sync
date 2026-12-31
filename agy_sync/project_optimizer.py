"""agy_sync.project_optimizer — Universal multi-plugin token optimizer per project."""
from __future__ import annotations

import difflib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .agent_discovery import discover_coding_agents, discover_installed_plugins_and_skills
from .audit_log import record_audit_event
from .config import CONFIG_MOD as _cfg
from .platform_compat import IS_WINDOWS
from .security import atomic_backup_file, redact_secrets

AUTO_START = "<!-- AGY-AUTO:START -->"
AUTO_END = "<!-- AGY-AUTO:END -->"
_HOT_DOC_RELS = (
    "AGENTS.md",
    ".agent/RULES.md",
    ".agent/CONCEPT.md",
    ".agent/ACTIVE_PLAN.md",
    ".agent/HANDOFF.md",
)
_MIRROR_MAP: dict[str, tuple[str, str]] = {
    "claude-code": ("CLAUDE.md", "Claude Code"),
    "cursor": (".cursorrules", "Cursor"),
    "windsurf": (".windsurfrules", "Windsurf"),
}
_SKIP_SCAN_DIRS = frozenset(
    {".git", ".agent", "graphify-out", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__"}
)


def _line_count(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def _find_unslop_detect_js() -> Path | None:
    home = _cfg.HOME
    for sub in ("config", "antigravity"):
        cand = home / ".gemini" / sub / "skills" / "unslop-anything" / "scripts" / "detect.js"
        if cand.is_file():
            return cand
    return None


def _detect_active_tools(cfg: dict[str, Any], agents_info: dict[str, Any] | None) -> list[str]:
    enabled_raw = cfg.get("opt_enabled_tools")
    enabled = [
        str(t).strip().lower()
        for t in (
            enabled_raw
            if isinstance(enabled_raw, list)
            else ["graphify", "agy-fast", "context-mode", "unslop-anything", "ponytail"]
        )
        if isinstance(t, str) and t.strip()
    ]
    if not enabled:
        return []
    info = agents_info if isinstance(agents_info, dict) else discover_coding_agents()
    inv = discover_installed_plugins_and_skills(info)
    names = {str(n).lower() for n in (inv.get("installed_names") or [])}
    home = _cfg.HOME
    installed: set[str] = set()
    if shutil.which("graphify") or "graphify" in names:
        installed.add("graphify")
    if (
        "agy-fast" in names
        or (home / ".gemini" / "config" / "plugins" / "agy-fast").is_dir()
        or (home / ".gemini" / "antigravity" / "plugins" / "agy-fast").is_dir()
    ):
        installed.add("agy-fast")
    if (
        "context-mode" in names
        or (home / ".context-mode").is_dir()
        or (home / ".gemini" / "config" / "plugins" / "context-mode").is_dir()
    ):
        installed.add("context-mode")
    if "unslop-anything" in names or _find_unslop_detect_js() is not None:
        installed.add("unslop-anything")
    if (
        "ponytail" in names
        or (home / ".gemini" / "config" / "skills" / "ponytail" / "SKILL.md").is_file()
    ):
        installed.add("ponytail")
    return [t for t in dict.fromkeys(enabled) if t in installed]


def _merge_auto_block(existing: str | None, body: str, *, title: str = "") -> str:
    block = f"{AUTO_START}\n{body.strip()}\n{AUTO_END}"
    if existing is None:
        prefix = f"# {title}\n\n" if title else ""
        return f"{prefix}{block}\n"
    s_idx = existing.find(AUTO_START)
    e_idx = existing.find(AUTO_END, s_idx + len(AUTO_START)) if s_idx != -1 else -1
    if s_idx != -1 and e_idx != -1:
        after = e_idx + len(AUTO_END)
        merged = existing[:s_idx] + block + existing[after:]
    else:
        base = existing.rstrip("\n")
        merged = f"{base}\n\n{block}" if base else block
    return merged if merged.endswith("\n") else merged + "\n"


def _count_hot_lines(proj: Path, overrides: dict[str, str] | None = None) -> tuple[int, dict[str, int]]:
    ov = overrides or {}
    breakdown: dict[str, int] = {}
    total = 0
    for rel in _HOT_DOC_RELS:
        if rel in ov:
            cnt = _line_count(ov[rel])
        else:
            p = proj / rel
            if p.is_file() and not p.is_symlink():
                try:
                    cnt = _line_count(p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    cnt = 0
            else:
                cnt = 0
        if cnt > 0:
            breakdown[rel] = cnt
            total += cnt
    return total, breakdown


def _make_diff_preview(rel_path: str, old: str | None, new: str, max_lines: int = 32) -> str:
    old_lines = (old or "").splitlines()
    new_lines = new.splitlines()
    diff = list(
        difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel_path}", tofile=f"b/{rel_path}", lineterm="")
    )
    if len(diff) > max_lines:
        diff = diff[:max_lines] + [f"... ({len(diff) - max_lines} more line(s))"]
    return redact_secrets("\n".join(diff))


def _scan_shell_and_web(proj: Path) -> tuple[list[str], bool]:
    sh_files: list[str] = []
    has_web = False
    web_exts = {".html", ".htm", ".css", ".scss", ".vue", ".svelte", ".tsx", ".jsx"}
    for root, dirs, files in os.walk(proj):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_SCAN_DIRS)
        rel_dir = Path(root).relative_to(proj)
        if len(rel_dir.parts) > 3:
            dirs[:] = []
            continue
        for fn in sorted(files):
            ext = Path(fn).suffix.lower()
            if ext == ".sh" and len(sh_files) < 12:
                sh_files.append((rel_dir / fn).as_posix().lstrip("./"))
            elif ext in web_exts:
                has_web = True
        if has_web and len(sh_files) >= 12:
            break
    return sh_files, has_web


def detect_project_stack(project_path: Path) -> dict[str, Any]:
    """Detect project languages, T0 build/lint/test commands, cache isolation & HOT doc counts."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    tmp_dir = tempfile.gettempdir()
    stacks: list[str] = []
    commands: dict[str, list[str]] = {}
    critical_paths: list[str] = []

    py_present = any((proj / m).is_file() for m in ("pyproject.toml", "requirements.txt", "setup.py")) or any(
        p.suffix == ".py" for p in proj.glob("*.py")
    )
    if py_present:
        stacks.append("python")
        py_cmds = [f"python3 -m py_compile ..."]
        if (proj / "tests").is_dir() or (proj / "pytest.ini").is_file() or (proj / "pyproject.toml").is_file():
            py_cmds.append(f"pytest -o cache_dir={tmp_dir}/pytest_cache -q tests/")
        if shutil.which("ruff"):
            py_cmds.append("ruff check .")
        commands["python"] = py_cmds
        for cand in ("pyproject.toml", "requirements.txt", "tests", "src"):
            if (proj / cand).exists():
                critical_paths.append(cand)

    if (proj / "Cargo.toml").is_file():
        stacks.append("rust")
        commands["rust"] = ["cargo check", "cargo clippy -- -D warnings", "cargo test"]
        critical_paths.extend(c for c in ("Cargo.toml", "src-tauri", "src") if (proj / c).exists())

    pkg_json = proj / "package.json"
    if pkg_json.is_file():
        stacks.append("node")
        node_cmds: list[str] = []
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
            if isinstance(scripts, dict) and scripts.get("test"):
                node_cmds.append("npm test")
        except (OSError, json.JSONDecodeError):
            pass
        if (proj / "tsconfig.json").is_file():
            node_cmds.append("npx tsc --noEmit")
        if not node_cmds:
            node_cmds.append("npm test")
        commands["node"] = node_cmds
        critical_paths.extend(c for c in ("package.json", "tsconfig.json") if (proj / c).exists())

    if any((proj / m).is_file() for m in ("build.gradle", "build.gradle.kts", "settings.gradle.kts")):
        stacks.append("kotlin")
        gw = "gradlew.bat" if IS_WINDOWS else "./gradlew"
        commands["kotlin"] = [f"{gw} test"]
        critical_paths.extend(c for c in ("build.gradle.kts", "build.gradle") if (proj / c).exists())

    sh_files, has_web = _scan_shell_and_web(proj)
    if sh_files:
        stacks.append("shell")
        commands["shell"] = [f"bash -n {sh_files[0]}"] + ([f"# +{len(sh_files) - 1} .sh file(s)"] if len(sh_files) > 1 else [])

    detect_js = _find_unslop_detect_js()
    if has_web:
        stacks.append("web_ui")
        commands["web_ui"] = [f"node {detect_js} ." if detect_js else "node <unslop-detect.js> ."]

    hot_lines, hot_breakdown = _count_hot_lines(proj)
    cache_env = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPYCACHEPREFIX": str(Path(tmp_dir) / "pycache"),
        "TMPDIR": tmp_dir,
    }
    if (proj / "Cargo.toml").is_file():
        cache_env["CARGO_TARGET_DIR"] = str(Path(tmp_dir) / f"cargo-{proj.name}")

    return {
        "project": str(proj),
        "name": proj.name,
        "stacks": stacks,
        "commands": commands,
        "shell_files": sh_files,
        "critical_paths": list(dict.fromkeys(critical_paths))[:10],
        "cache_isolation": {"tmp_dir": tmp_dir, "env": cache_env},
        "hot_lines": hot_lines,
        "hot_breakdown": hot_breakdown,
        "has_git": (proj / ".git").exists(),
        "has_graphify": bool((proj / "graphify-out" / "graph.json").is_file() and shutil.which("graphify")),
        "unslop_detect_js": str(detect_js) if detect_js else None,
    }


def _build_agents_md_body(stack: dict[str, Any], active_tools: list[str]) -> str:
    lines = [
        f"Project: `{stack['name']}` | Stacks: {', '.join(stack['stacks']) or 'generic'}",
        f"Cache isolation: `{stack['cache_isolation']['tmp_dir']}` (`PYTHONDONTWRITEBYTECODE=1`).",
        "## T0 Commands",
    ]
    for st_name, cmds in (stack.get("commands") or {}).items():
        clean = [c for c in cmds if not c.startswith("#")]
        if clean:
            lines.append(f"- **{st_name}**: " + " | ".join(f"`{c}`" for c in clean[:3]))
    if not (stack.get("commands") or {}):
        lines.append("- Add exact build/lint/test commands here.")
    if stack.get("critical_paths"):
        lines.append("Critical paths: " + ", ".join(f"`{p}`" for p in stack["critical_paths"][:8]))
    lines.append("Context: `.agent/RULES.md`, `.agent/CONCEPT.md`, `.agent/ACTIVE_PLAN.md`, `.agent/TOOLING_BRIEF.md`.")
    if active_tools:
        lines.append("Active AI tools: " + ", ".join(f"`{t}`" for t in active_tools) + ".")
    return "\n".join(lines[:34])


def _build_tooling_brief_body(active_tools: list[str], stack: dict[str, Any]) -> str:
    lines = [
        f"Tailored token-saving brief for `{stack['name']}` (installed tools only).",
        "",
    ]
    if "graphify" in active_tools:
        lines.append("- **graphify**: Query `graphify def|callers|outline|cycles` on `graphify-out/` before raw reads; NEVER rebuild `graphify-out/`.")
    if "agy-fast" in active_tools:
        lines.append("- **agy-fast**: Batch queries via `batch_search` -> `quick_outline` / `read_slices` (`<=160L`) -> `apply_edits`.")
    if "context-mode" in active_tools:
        lines.append("- **context-mode**: Respect read cutoff (`8 KB`); keep bulk reads, logs & searches inside `ctx_search` / `ctx_execute`.")
    if "unslop-anything" in active_tools:
        dj = stack.get("unslop_detect_js")
        hint = f"`node {dj} .`" if dj else "local `detect.js`"
        lines.append(f"- **unslop-anything**: Run deterministic UI audit via {hint} (0 LLM tokens).")
    if "ponytail" in active_tools:
        lines.append("- **ponytail**: Minimal diff, stdlib-first, reuse existing helpers, zero speculative bloat.")
    if not active_tools:
        lines.append("- No optional optimizer plugins detected; use ranged reads and targeted edits only.")
    return "\n".join(lines)


def _build_rules_body(stack: dict[str, Any]) -> str:
    return "\n".join(
        [
            "- Keep changes minimal and strictly scoped to the task.",
            "- Never commit secrets, `.env`, or build artifacts (`dist/`).",
            "- Never use `shell=True`, `sudo`, or force-push.",
            f"- Isolate temp/test caches under `{stack['cache_isolation']['tmp_dir']}`.",
            "- Keep HOT docs compact so total lines stay within budget.",
        ]
    )


def _build_concept_body(stack: dict[str, Any]) -> str:
    st_label = ", ".join(stack["stacks"]) or "generic"
    paths = ", ".join(f"`{p}`" for p in (stack.get("critical_paths") or [])[:6]) or "TBD"
    return "\n".join(
        [
            f"- **Name**: `{stack['name']}`",
            f"- **Stacks**: {st_label}",
            f"- **Entry/Critical paths**: {paths}",
            "- **Architecture**: Document core modules, data flow & invariants here.",
        ]
    )


def _build_active_plan_body(stack: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"- **Project**: `{stack['name']}`",
            "- **Status**: Initialized by `project_optimizer`.",
            "- **Next steps**:",
            "  - [ ] Confirm T0 commands in `AGENTS.md`.",
            "  - [ ] Document architecture invariants in `.agent/CONCEPT.md`.",
        ]
    )


def _build_mirror_body(label: str) -> str:
    return "\n".join(
        [
            f"{label} pointer — canonical instructions live in `AGENTS.md` and `.agent/`.",
            "Read `AGENTS.md`, `.agent/RULES.md`, `.agent/ACTIVE_PLAN.md`, and `.agent/TOOLING_BRIEF.md` first.",
        ]
    )


def optimize_project_for_ai(
    project_path: Path,
    cfg: dict[str, Any],
    *,
    agents_info: dict[str, Any] | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Compute or apply non-destructive token-optimization docs & excludes for a project."""
    proj = Path(project_path).expanduser().resolve(strict=False)
    hot_limit = int(cfg.get("opt_hot_max_lines", 190) or 190)
    hot_limit = max(80, min(300, hot_limit))
    if not proj.is_dir():
        return {
            "ok": False,
            "dry_run": dry_run,
            "project": str(proj),
            "error": "project directory not found",
            "stack": {},
            "hot_lines": 0,
            "hot_limit": hot_limit,
            "hot_ok": True,
            "active_tools": [],
            "planned_files": [],
            "applied_count": 0,
            "backups": [],
        }

    stack = detect_project_stack(proj)
    active_tools = _detect_active_tools(cfg, agents_info)
    targets: list[tuple[str, str]] = []

    if cfg.get("opt_auto_generate_agents_md", True):
        agents_p = proj / "AGENTS.md"
        old = agents_p.read_text(encoding="utf-8", errors="replace") if agents_p.is_file() else None
        new = _merge_auto_block(old, _build_agents_md_body(stack, active_tools), title=f"AGENTS — {proj.name}")
        targets.append(("AGENTS.md", new))

    # Create core .agent/ docs only if missing
    optional_hot: list[tuple[str, str]] = []
    for rel, title, body in (
        (".agent/RULES.md", "RULES", _build_rules_body(stack)),
        (".agent/CONCEPT.md", "CONCEPT", _build_concept_body(stack)),
        (".agent/ACTIVE_PLAN.md", "ACTIVE PLAN", _build_active_plan_body(stack)),
    ):
        if not (proj / rel).exists():
            optional_hot.append((rel, _merge_auto_block(None, body, title=title)))

    # Enforce HOT budget by skipping optional new docs if needed
    provisional: dict[str, str] = {r: txt for r, txt in targets}
    cur_hot, _ = _count_hot_lines(proj, provisional)
    for rel, txt in optional_hot:
        if cur_hot + _line_count(txt) <= hot_limit:
            targets.append((rel, txt))
            provisional[rel] = txt
            cur_hot += _line_count(txt)

    # Always maintain TOOLING_BRIEF.md tailored to installed tools
    tb_p = proj / ".agent" / "TOOLING_BRIEF.md"
    tb_old = tb_p.read_text(encoding="utf-8", errors="replace") if tb_p.is_file() else None
    targets.append((".agent/TOOLING_BRIEF.md", _merge_auto_block(tb_old, _build_tooling_brief_body(active_tools, stack), title="TOOLING BRIEF")))

    # Lightweight mirrors per configured entrypoints
    mirrors_raw = cfg.get("opt_mirror_agent_entrypoints")
    mirror_agents = mirrors_raw if isinstance(mirrors_raw, list) else ["antigravity", "claude-code", "codex"]
    for aid in mirror_agents:
        spec = _MIRROR_MAP.get(str(aid).strip().lower())
        if not spec:
            continue
        m_rel, m_label = spec
        mp = proj / m_rel
        m_old = mp.read_text(encoding="utf-8", errors="replace") if mp.is_file() else None
        targets.append((m_rel, _merge_auto_block(m_old, _build_mirror_body(m_label), title=f"{m_label} Instructions")))

    # Optional .git/info/exclude entries
    if cfg.get("opt_auto_exclude_git_info", True) and (proj / ".git").is_dir():
        excl_rel = ".git/info/exclude"
        excl_p = proj / excl_rel
        old_excl = excl_p.read_text(encoding="utf-8", errors="replace") if excl_p.is_file() else ""
        existing_lines = old_excl.splitlines()
        missing = [e for e in (".agent/", "graphify-out/") if e not in existing_lines]
        if missing:
            base = old_excl.rstrip("\n")
            new_excl = (f"{base}\n" if base else "") + "\n".join(missing) + "\n"
            targets.append((excl_rel, new_excl))

    planned_files: list[dict[str, Any]] = []
    writes: list[tuple[Path, str, str]] = []
    for rel, new_txt in targets:
        target_p = proj / rel
        old_txt = target_p.read_text(encoding="utf-8", errors="replace") if target_p.is_file() else None
        if old_txt == new_txt:
            action = "noop"
        elif old_txt is None:
            action = "create"
        else:
            action = "update"
        planned_files.append(
            {
                "rel_path": rel,
                "action": action,
                "lines": _line_count(new_txt),
                "diff_preview": "" if action == "noop" else _make_diff_preview(rel, old_txt, new_txt),
            }
        )
        if action != "noop":
            writes.append((target_p, new_txt, rel))

    hot_lines, _ = _count_hot_lines(proj, {r: t for r, t in targets})
    hot_ok = hot_lines <= hot_limit
    backups: list[str] = []
    applied_count = 0

    if not dry_run and writes:
        with _cfg.WorkspaceLock("agy-workspace-sync") as lock:
            if hasattr(lock, "acquired") and not lock.acquired:
                return {
                    "ok": False,
                    "dry_run": False,
                    "project": str(proj),
                    "error": "WorkspaceLock busy",
                    "stack": stack,
                    "hot_lines": hot_lines,
                    "hot_limit": hot_limit,
                    "hot_ok": hot_ok,
                    "active_tools": active_tools,
                    "planned_files": planned_files,
                    "applied_count": 0,
                    "backups": [],
                }
            for target_p, new_txt, _rel in writes:
                if target_p.is_file():
                    bak = atomic_backup_file(target_p, dry_run=False)
                    if bak is not None:
                        backups.append(str(bak))
                target_p.parent.mkdir(parents=True, exist_ok=True)
                _cfg.atomic_write(target_p, new_txt, dry_run=False)
                applied_count += 1

    record_audit_event(
        "INFO",
        "project_optimizer",
        f"optimize({'dry-run' if dry_run else 'apply'}): {proj.name} ({applied_count}/{len(writes)} writes, HOT {hot_lines}/{hot_limit}L)",
        project=proj.name,
        code="OPTIMIZE_OK" if hot_ok else "OPTIMIZE_HOT_OVER",
    )
    return {
        "ok": True,
        "dry_run": dry_run,
        "project": str(proj),
        "stack": stack,
        "hot_lines": hot_lines,
        "hot_limit": hot_limit,
        "hot_ok": hot_ok,
        "active_tools": active_tools,
        "planned_files": planned_files,
        "applied_count": applied_count,
        "backups": backups,
    }
