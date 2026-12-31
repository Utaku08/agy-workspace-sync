#!/usr/bin/env python3
"""agy-workspace-sync v9.2.0 — Thin CLI Entrypoint (delegates to modular `agy_sync/` package).

Modules:
- `agy_sync.config`          : constants, regexes, schema 5.2 config, atomic I/O, run_cmd, SemVer, WorkspaceLock
- `agy_sync.forensics`       : multi-lang AST/regex forensics, UI/UX score, ponytail-debt, detect.js, Git & SQLite
- `agy_sync.scanner`         : project discovery, .graphifyignore, incremental/deep SHA-256 scan, Graphify
- `agy_sync.toolchain`       : critical dirs, skills YAML frontmatter & untracked, GitHub checker, reconcile
- `agy_sync.updater`         : detached background updater, safe tarball swap, SECURITY_HOLD
- `agy_sync.reports`         : REPO_MAP/FORENSIC_REPORT/DB_SCHEMA_MAP, global report, ANSI/UTF-8 CLI summary
- `agy_sync.dashboard`       : offline single-file HTML5 dashboard (dark/light, zero CDN, ARIA)
- `agy_sync.radar_installer` : verified deterministic GitHub Radar auto-installer (zero curl|sh)
- `agy_sync.menu`            : interactive --menu control center, sync & toolchain-only coordinators
"""
from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

if not getattr(sys, "frozen", False):
    _LIB_DIR = str(Path(__file__).resolve().parent)
    if _LIB_DIR not in sys.path:
        sys.path.insert(0, _LIB_DIR)

from agy_sync.agent_discovery import (  # noqa: E402, F401
    audit_install_parity,
    discover_coding_agents,
    discover_dynamic_project_roots,
    discover_installed_plugins_and_skills,
)
from agy_sync.audit_log import (  # noqa: E402, F401
    anonymize_for_llm,
    export_audit_logs,
    query_audit_logs,
    record_audit_event,
)
from agy_sync.credentials_bridge import discover_credentials  # noqa: E402, F401
from agy_sync.cleaner import (  # noqa: E402, F401
    TIER_REVIEW,
    TIER_SAFE,
    TIER_SYSTEM_RO,
    _format_bytes,
    build_system_ro_command,
    execute_cleanup,
    scan_cleanup_targets,
)
from agy_sync.config import (  # noqa: E402, F401
    BINARY_EXTS,
    CACHE_DIR,
    CLEANABLE_CACHE_DIRS,
    CODE_EXTS,
    CONFIG_DIR,
    CONFIG_PATH,
    CUSTOM_END,
    CUSTOM_START,
    DEFAULT_GITHUB_REPOS,
    DEFAULT_IMPORTANT_DIRS,
    DEFAULT_SKILL_PACKS,
    DEFAULT_WORKFLOW_MD,
    EXCLUDED_DIRS,
    GITHUB_CACHE_PATH,
    HOME,
    LINE_COUNT_EXTS,
    LOCAL_BIN_DIR,
    PROJECT_MARKERS,
    apply_portable_mode,
    RADAR_CACHE_PATH,
    REPORT_JSON,
    REPORT_MD,
    SCHEMA_VERSION,
    SENSITIVE_BASENAMES,
    SKILL_PACKS_STATE_PATH,
    SQLITE_EXTS,
    UI_WEB_EXTS,
    UPDATER_LOG_PATH,
    UPDATER_STATUS_PATH,
    USE_COLOR,
    VERSION,
    WorkspaceLock,
    _github_headers,
    atomic_install_binary,
    atomic_write,
    c,
    is_newer_version,
    is_version_at_least,
    load_or_init_config,
    parse_semver,
    run_cmd,
)
from agy_sync.forensics import (  # noqa: E402, F401
    _quote_sql_ident,
    advise_project_optimization,
    analyze_file_forensics,
    compute_ui_score,
    find_unslop_detector,
    get_installed_skill_names_fast,
    inspect_git_forensics,
    inspect_sqlite_db,
    is_file_in_use,
    recommend_skills_for_project,
    run_project_security_audit,
    run_unslop_detector,
)
from agy_sync.menu import (  # noqa: E402, F401
    _clear_screen,
    _make_base_ns,
    _menu_diagnostic_and_repair,
    _menu_single_project,
    _menu_skills_manager,
    _run_menu_sync,
    _run_menu_toolchain_update,
    _wait_enter,
    execute_sync_run,
    execute_toolchain_only_run,
    process_project,
    run_interactive_menu,
)
from agy_sync.web_app import (  # noqa: E402, F401
    create_web_server,
    run_web_app,
)
from agy_sync.radar_installer import (  # noqa: E402, F401
    inspect_radar_install_plan,
    install_radar_tool,
)
from agy_sync.remediator import (  # noqa: E402, F401
    execute_remediation,
    list_available_remediations,
)
from agy_sync.reports import (  # noqa: E402, F401
    DASHBOARD_HTML,
    PREV_REPORT_JSON,
    _active_bg_outcomes,
    _active_security_holds,
    _pad_cell,
    _truncate_ellipsis,
    _visible_len,
    compute_run_delta,
    compute_workspace_health_score,
    format_delta_badge,
    load_report_json,
    notify_desktop,
    print_summary,
    write_global_report,
    write_html_dashboard,
    write_repo_and_forensic_maps,
)
from agy_sync.scanner import (  # noqa: E402, F401
    _extract_file_hash_map,
    _glob_to_regex,
    audit_agent_docs_and_hygiene,
    compute_delta,
    detect_unindexed_projects,
    discover_linked_home_paths,
    discover_projects,
    extract_custom_notes,
    is_backup_artifact,
    is_graphify_ignored,
    is_project_dir,
    is_self_project,
    load_graphifyignore,
    run_graphify_step,
    scan_source_tree,
    slug_tokens,
)
from agy_sync.security import (  # noqa: E402, F401
    REDACTED_MASK,
    atomic_backup_file,
    audit_mcp_configs,
    audit_storage_breakdown,
    build_repair_plan,
    redact_secrets,
    scan_project_security,
)
from agy_sync.git_publisher import (  # noqa: E402, F401
    preflight_publish,
    run_project_qa,
)
from agy_sync.project_optimizer import optimize_project_for_ai  # noqa: E402, F401
from agy_sync.telemetry_agy import collect_antigravity_telemetry  # noqa: E402, F401
from agy_sync.toolchain import (  # noqa: E402, F401
    _extract_skill_version,
    _fast_dir_size_mb,
    _fetch_github_latest_single,
    _get_security_held_versions,
    _probe_cli_version,
    _quick_dir_metrics,
    _validate_json_file,
    _validate_skill_frontmatter,
    audit_important_directories,
    audit_skills_and_plugins,
    check_github_updates_parallel,
    check_global_toolchain,
    classify_binary_origin,
    reconcile_updater_status,
)
from agy_sync.platform_compat import (  # noqa: E402, F401
    IS_WINDOWS,
    enable_console_utf8_and_vt,
    get_app_root,
    is_portable_mode,
    link_or_copy_dir,
)
APP_ROOT = get_app_root(Path(__file__))
from agy_sync.updater import (  # noqa: E402, F401
    _apply_skill_dir_atomic,
    _detect_linux_arch,
    _download_github_release_binaries,
    _extract_binaries_from_tar_gz,
    _extract_skill_pack_from_tar_gz,
    _sync_skill_pack_from_github,
    load_skill_packs_state,
    run_background_updater_worker,
    save_skill_packs_state,
    spawn_background_updater,
)


def run_selftest() -> int:
    """Sandboxed self-test validating core v5.0.0 invariants."""
    with tempfile.TemporaryDirectory(prefix="agy_sync_selftest_") as tmp:
        root = Path(tmp)
        proj = root / "demo_proj"
        (proj / "src").mkdir(parents=True)
        (proj / ".agent").mkdir(parents=True)
        (proj / "src" / "app.py").write_text(
            "import os\nfrom helper import run\n\nclass App:\n    pass\n\ndef main():\n    # TODO: check\n    # shortcut: simplify cache when traffic > 1k\n    return run()\n",
            encoding="utf-8",
        )
        (proj / "src" / "helper.py").write_text("def run():\n    return 42\n", encoding="utf-8")
        (proj / "src" / "index.html").write_text(
            '<div style="color:red"><img src="a.png"><button aria-label="ok">OK</button></div>\n',
            encoding="utf-8",
        )
        db_p = proj / "demo.db"
        conn = sqlite3.connect(str(db_p))
        conn.execute('CREATE TABLE "items" (id INTEGER PRIMARY KEY, name TEXT);')
        conn.execute('INSERT INTO "items" (name) VALUES ("test");')
        conn.commit()
        conn.close()

        diag_dir = root / "diag_test"
        diag_dir.mkdir()
        (diag_dir / "ok_comments.json").write_text('// comment\n{"a": 1,}\n', encoding="utf-8")
        (diag_dir / "broken.json").write_text('{"a": [1, 2}\n', encoding="utf-8")
        has_dead_link = False
        if not IS_WINDOWS:
            try:
                (diag_dir / "dead_link").symlink_to(root / "does_not_exist_target")
                has_dead_link = True
            except OSError:
                has_dead_link = False

        cfg = load_or_init_config([root])
        assert cfg["schema_version"] == SCHEMA_VERSION == "9.3"
        assert DEFAULT_GITHUB_REPOS.get("wrappli") == "arikw/wrappli"
        assert "wrappli" in DEFAULT_SKILL_PACKS and DEFAULT_SKILL_PACKS["wrappli"]["repo"] == "arikw/wrappli"
        cfg["important_dirs"] = [{"path": str(diag_dir), "label": "diag", "expect_in_path": False, "check_json": True}]
        ns = _make_base_ns(root=[root], no_updates=True, sqlite_maintain=False)

        # Pass 1
        res = process_project(proj, cfg, ns)
        assert res["code_files"] == 3, f"Expected 3 code files (.agent excluded), got {res['code_files']}"
        assert res["dbs_count"] == 1
        assert res["todos"] == 1
        assert res["ponytail_debt"] == 1, f"Expected 1 ponytail_debt, got {res['ponytail_debt']}"
        assert res["internal_edges"] == 1
        assert res["ui_files"] == 1 and res["ui_score"] is not None

        # Pass 2: verify zero phantom delta from .agent/.agy_sync_state.json
        res_repeat = process_project(proj, cfg, ns)
        assert res_repeat["code_files"] == 3
        assert res_repeat["cache_hits"] == 3, f"Expected 3 cache hits, got {res_repeat['cache_hits']}"

        # Verify important dirs catches exact broken link & invalid JSON while tolerating JSONC
        d_res = audit_important_directories(cfg)
        assert d_res[0]["status"] == "WARN"
        if has_dead_link:
            assert len(d_res[0]["broken_links"]) == 1 and "does_not_exist_target" in d_res[0]["broken_links"][0]["target"]
        assert len(d_res[0]["invalid_json"]) == 1 and d_res[0]["invalid_json"][0]["path"].endswith("broken.json")
        assert len(d_res[0]["jsonc_files"]) == 1

        # Verify WorkspaceLock acquire / contention / release / re-acquire
        with WorkspaceLock("selftest_lock", lock_dir=root) as lock1:
            assert lock1.acquired
            with WorkspaceLock("selftest_lock", lock_dir=root) as lock2:
                assert not lock2.acquired
        with WorkspaceLock("selftest_lock", lock_dir=root) as lock3:
            assert lock3.acquired

        # Verify reconcile_updater_status clears stale security_hold when local >= target
        sample_bg = {
            "completed_at": "2026-12-25T10:00:00+00:00",
            "outcomes": [{"tool": "agy-fast", "target_version": "v0.4.0", "status": "security_hold", "detail": "tag moved"}],
        }
        rec_kept, cleared_kept = reconcile_updater_status(sample_bg, {"agy-fast": "0.3.9"}, dry_run=True)
        assert not cleared_kept and len(rec_kept["outcomes"]) == 1
        rec_done, cleared_done = reconcile_updater_status(sample_bg, {"agy-fast": "0.4.0"}, dry_run=True)
        assert len(cleared_done) == 1 and rec_done["outcomes"] == []

        # Verify reports UTF-8/ANSI-safe padding, ellipsis truncation & resolved hold suppression
        assert _truncate_ellipsis("StreamVault-upstream-extra", 20) == "StreamVault-upstrea…"
        assert _visible_len(_pad_cell(c("OK", "32"), 8)) == 8
        assert len(_active_bg_outcomes({"agy_fast_version": "0.3.9", "last_bg_update": sample_bg})) == 1
        assert _active_bg_outcomes({"agy_fast_version": "0.4.0", "last_bg_update": sample_bg}) == []

        # Verify SKILL.md YAML frontmatter validation
        good_sk = root / "good_SKILL.md"
        good_sk.write_text("---\nname: demo\ndescription: >\n  Valid skill\n---\n# Body\n", encoding="utf-8")
        ok_fm, err_fm, meta_fm = _validate_skill_frontmatter(good_sk)
        assert ok_fm and err_fm is None and meta_fm.get("name") == "demo"
        no_fm = root / "no_fm_SKILL.md"
        no_fm.write_text("# No frontmatter\n", encoding="utf-8")
        assert not _validate_skill_frontmatter(no_fm)[0]
        no_desc = root / "no_desc_SKILL.md"
        no_desc.write_text("---\nname: demo\n---\n# Missing description\n", encoding="utf-8")
        assert not _validate_skill_frontmatter(no_desc)[0]

        # Verify tar extraction
        tar_p = root / "sample.tar.gz"
        fake_bin = root / "fd"
        fake_bin.write_bytes(b"#!/bin/sh\necho fd 10.0.0\n")
        with tarfile.open(tar_p, "w:gz") as tf:
            tf.add(fake_bin, arcname="fd-v10/fd")
        extracted = _extract_binaries_from_tar_gz(tar_p, {"fd"})
        assert "fd" in extracted and b"fd 10.0.0" in extracted["fd"]

        # Verify safe skill pack tarball extraction (rejects traversal)
        sp_tar = root / "pack.tar.gz"
        sk_md = root / "SKILL.md"
        sk_md.write_text("---\nname: demo-skill\nversion: 1.2.3\n---\n# Demo\n", encoding="utf-8")
        with tarfile.open(sp_tar, "w:gz") as tf:
            tf.add(sk_md, arcname="owner-repo-abc1234/skills/demo-skill/SKILL.md")
            tf.add(sk_md, arcname="owner-repo-abc1234/skills/../../evil.txt")
        stage_sp = root / "stage_sp"
        stage_sp.mkdir()
        staged = _extract_skill_pack_from_tar_gz(sp_tar, stage_sp, subdir="skills")
        assert "demo-skill" in staged and len(staged) == 1
        assert not (root / "evil.txt").exists()

        # Verify atomic skill swap preserves symlink between antigravity/skills and config/skills
        fake_home = root / "home"
        ag_d = fake_home / ".gemini" / "antigravity" / "skills"
        cfg_d = fake_home / ".gemini" / "config" / "skills"
        (cfg_d / "demo-skill").mkdir(parents=True)
        (cfg_d / "demo-skill" / "SKILL.md").write_text("old", encoding="utf-8")
        ag_d.mkdir(parents=True)
        link_mode = link_or_copy_dir(cfg_d / "demo-skill", ag_d / "demo-skill")
        from unittest import mock as _mock
        import agy_sync.updater as _updater_mod
        with _mock.patch.object(_updater_mod, "HOME", fake_home):
            _apply_skill_dir_atomic("demo-skill", staged["demo-skill"], ag_d, cfg_d)
        if link_mode == "symlink":
            assert (ag_d / "demo-skill").is_symlink()
        elif link_mode == "junction":
            assert bool(getattr(ag_d / "demo-skill", "is_junction", lambda: True)())
        assert "1.2.3" in (ag_d / "demo-skill" / "SKILL.md").read_text(encoding="utf-8")

        # Verify smart skill auto-routing
        recs = recommend_skills_for_project(
            {"ui_score": 55, "ui_totals": {"files": 5, "missing_alt": 2, "aria_attrs": 0, "composables": 0},
             "monoliths_split": [("big.py", 2500)], "code_stats": {"ponytail_debt": 2, "routes": 4},
             "smells_freq": {"subprocess_shell_true": 1}},
            {"nodes": 6000, "cycles": [["a", "b"]]},
            {"doc_drift_missing": ["x -> y"]},
            {"unslop-anything", "accessibility-engineering", "ponytail-audit", "ponytail-debt", "security-and-hardening", "graphify"},
        )
        rec_keys = [k for k, _ in recs]
        assert "/unslop-anything" in rec_keys and "/ponytail-audit" in rec_keys and "/ponytail-debt" in rec_keys

        # Verify stealth mutation detection
        target = proj / "src" / "helper.py"
        st_before = target.stat()
        target.write_text("def run():\n    return 99\n", encoding="utf-8")
        os.utime(target, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        ns.deep_hash = True
        res2 = process_project(proj, cfg, ns)
        assert res2["stealth_modified_count"] == 1

        # Cycle 2 / Step 1: DLP redaction & weak perms
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        sec_proj = root / "sec_proj"
        sec_proj.mkdir()
        (sec_proj / "leak.py").write_text(f'TOKEN = "{fake_gh}"\n', encoding="utf-8")
        env_f = sec_proj / ".env"
        env_f.write_text("FOO=bar\n", encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(env_f, 0o644)
        sec_out = scan_project_security(sec_proj)
        assert sec_out["findings_count"] >= (1 if IS_WINDOWS else 2)
        sec_json = json.dumps(sec_out)
        assert fake_gh not in sec_json and REDACTED_MASK in sec_json
        assert any(f["location"] == "leak.py:1" and f["rule"] == "github_pat_classic" for f in sec_out["hardcoded_secrets"])
        if not IS_WINDOWS:
            assert any(f["file"] == ".env" for f in sec_out["weak_permissions"])

        # MCP audit catches 0-byte config & missing command
        mcp_dir = root / "mcp_test"
        mcp_dir.mkdir()
        (mcp_dir / "mcp_config.json").write_text("", encoding="utf-8")
        (mcp_dir / "mcp_extra.json").write_text(
            json.dumps({"mcpServers": {"ghost": {"command": "definitely_missing_cmd_xyz"}}}),
            encoding="utf-8",
        )
        mcp_res = audit_mcp_configs([mcp_dir])
        assert mcp_res["status"] == "ERROR"
        assert len(mcp_res["empty_configs"]) == 1 and len(mcp_res["missing_commands"]) == 1

        # Symlinked important_dirs reports real size & zero false broken-link warnings (POSIX / Dev Mode)
        real_dir = root / "real_target_dir"
        real_dir.mkdir()
        (real_dir / "data.py").write_text("x = 1\n" * 50, encoding="utf-8")
        if not IS_WINDOWS:
            sym_dir = root / "sym_target_dir"
            sym_dir.symlink_to(real_dir)
            cfg_sym = dict(cfg)
            cfg_sym["important_dirs"] = [{"path": str(sym_dir), "label": "sym", "expect_in_path": False, "check_json": False}]
            sym_res = audit_important_directories(cfg_sym)
            assert sym_res[0]["is_symlink"] is True and sym_res[0]["status"] == "OK"
            assert sym_res[0]["size_mb"] >= 0.0 and not sym_res[0]["broken_links"]

        # Advisor routing & backup filtering
        adv_big = advise_project_optimization("big", {"code_files": 55, "monoliths_split": 2, "graph": {"nodes": 2000, "cycles": 1}})
        adv_small = advise_project_optimization("small", {"code_files": 4, "monoliths_split": 0, "graph": {"nodes": 20, "cycles": 0}})
        assert adv_big["model_routing"].startswith("ORCHESTRATOR")
        assert adv_small["model_routing"].startswith("DIRECT")
        assert is_backup_artifact("agy_workspace_sync.py.bak.20261225") is True

        # Repair plan & HTML report escaping (zero secret leakage)
        rp = build_repair_plan([{"name": "sec_proj", "path": str(sec_proj), "security": sec_out}], {"mcp_audit": mcp_res, "storage_breakdown": {}})
        assert any(a["category"] == "mcp_config" for a in rp)
        html_out = write_html_dashboard(
            [{"name": "<script>x</script>", "code_files": 1, "graph": {"nodes": 1, "cycles": 0}, "ui_score": None, "security": sec_out, "advisor": adv_small}],
            {"mcp_audit": mcp_res, "storage_breakdown": {}, "repair_plan": rp},
            90,
            out_path=root / "dashboard.html",
            dry_run=False,
        ).read_text(encoding="utf-8")
        assert "<script>x</script>" not in html_out and "&lt;script&gt;" in html_out and fake_gh not in html_out

    print(f"SELFTEST_OK (v{VERSION})")
    return 0


def main(argv: list[str] | None = None) -> int:
    enable_console_utf8_and_vt()
    parser = argparse.ArgumentParser(
        description=f"Agy-Workspace-Sync v{VERSION} — Ultra-Forensic 0-Token Control Center, Workspace & Toolchain Optimizer."
    )
    parser.add_argument("--menu", action="store_true", help="Ouvrir le menu interactif du centre de controle (mode raccourci bureau)")
    parser.add_argument("--web", action="store_true", help="Lancer l'App Web M3 locale (127.0.0.1 + SSE)")
    parser.add_argument("--port", type=int, default=0, metavar="PORT", help="Port TCP local pour --web (0 = ephemere)")
    parser.add_argument("--no-browser", action="store_true", help="Ne pas ouvrir le navigateur automatiquement avec --web")
    parser.add_argument("--keep-alive", action="store_true", help="Garder le serveur --web actif meme apres fermeture de la fenetre")
    parser.add_argument("--app-window", action="store_true", help="Tenter une fenetre navigateur sans barre d'outils (--app=URL) avec --web")
    parser.add_argument("--root", action="append", type=Path, default=[], help="Racine de projets a scanner (repetable)")
    parser.add_argument("--project", type=str, default=None, help="Limiter le scan a un seul projet par nom")
    parser.add_argument("--force", action="store_true", help="Forcer graphify update . --force meme sous le seuil")
    parser.add_argument("--forensic", action="store_true", help="Forcer la relecture + re-hachage SHA-256 complet de tous les fichiers")
    parser.add_argument("--deep-hash", action="store_true", help="Alias de --forensic : detecte les mutations furtives a mtime/taille identiques")
    parser.add_argument("--fast", action="store_true", help="Desactiver l'analyse AST/UI-UX (mode minimal)")
    parser.add_argument("--sqlite-maintain", action="store_true", help="Executer wal_checkpoint(PASSIVE) + optimize sur les DB non verrouillees")
    parser.add_argument("--sync-workflows", action="store_true", help="Creer .agent/agy-fast-workflow.md si absent")
    parser.add_argument("--sync-global", action="store_true", help="Enregistrer chaque graph.json dans graphify global")
    parser.add_argument("--sync-global-only", action="store_true", help="Synchroniser les graph.json existants dans graphify global sans scan complet")
    parser.add_argument("--diff-last", action="store_true", help="Afficher le delta entre prev_report.json et last_report.json")
    parser.add_argument("--clean-caches", action="store_true", help="Nettoyer __pycache__ / .pytest_cache / /tmp/*_pytest_cache")
    parser.add_argument("--clean-scan", action="store_true", help="Scanner les caches PC/Dev (Linux Mint) en lecture seule (table ou --json)")
    parser.add_argument("--clean-safe", action="store_true", help="Nettoyer les cibles SAFE + maintenance SQLite (respecte --dry-run)")
    parser.add_argument("--check-updates", action="store_true", help="Forcer le rafraichissement immediat des releases GitHub (ignore le cache 6h)")
    parser.add_argument("--no-updates", action="store_true", help="Mode 100%% hors-ligne (desactive la verification GitHub)")
    parser.add_argument("--radar", action="store_true", help="Activer le Radar GitHub contextuel 0-token (cache 24h, lecture seule)")
    parser.add_argument("--radar-refresh", action="store_true", help="Forcer le rafraichissement du Radar GitHub contextuel (ignore le cache 24h)")
    parser.add_argument("--radar-install", type=str, default=None, metavar="OWNER/REPO", help="Inspecter et installer un outil GitHub Radar verifie (ex: owner/repo; respecte --dry-run et --yes)")
    parser.add_argument("-y", "--yes", action="store_true", help="Confirmer automatiquement les installations verifiees sans invite interactive")
    parser.add_argument("--no-radar", action="store_true", help="Desactiver le Radar GitHub contextuel pour ce run")
    parser.add_argument("--auto-update", action="store_true", help="Forcer la mise a jour automatique en arriere-plan")
    parser.add_argument("--no-auto-update", action="store_true", help="Desactiver la mise a jour automatique en arriere-plan pour ce run")
    parser.add_argument("--no-auto-install", action="store_true", help="Desactiver le telechargement automatique des outils manquants pour ce run")
    parser.add_argument("--unslop", action="store_true", help="Executer le detecteur local 0-LLM unslop-anything/scripts/detect.js sur les projets UI")
    parser.add_argument("--sync-skills", action="store_true", help="Forcer la synchronisation immediate des packs de skills officiels depuis GitHub")
    parser.add_argument("--audit-tools", action="store_true", help="Afficher les tableaux detailles des dossiers critiques, packs de skills et binaires")
    parser.add_argument("--security-audit", action="store_true", help="Executer l'audit DLP 0-token, MCP JSON et breakdown stockage (~/.gemini, ~/.cargo)")
    parser.add_argument("--export-html", nargs="?", const=str(DASHBOARD_HTML), default=None, metavar="PATH", help="Exporter un rapport HTML5 autonome (secrets masques)")
    parser.add_argument("--repair-dry-run", action="store_true", help="Simuler le plan de reparation (.bak.<ts>) sans rien modifier sur le disque")
    parser.add_argument("--logs-export", choices=("md", "json", "jsonl", "txt", "llm"), default=None, metavar="FMT", help="Exporter les journaux d'audit internes (md, json, jsonl, txt, llm)")
    parser.add_argument("--out", type=Path, default=None, metavar="PATH", help="Chemin de sortie fichier pour --logs-export")
    parser.add_argument("--verbose", action="store_true", help="Inclure les entrees DEBUG/verbose dans --logs-export")
    parser.add_argument("--no-anonymize", action="store_true", help="Desactiver l'anonymisation PII dans --logs-export")
    parser.add_argument("--remediate-list", action="store_true", help="Lister les remediations internes disponibles (lecture seule)")
    parser.add_argument("--parity-check", action="store_true", help="Verifier la parite entre Source, CLI installee, Portable .pyz, .desktop et .deb")
    parser.add_argument("--agents", action="store_true", help="Afficher les agents codeurs IA detectes, plugins et skills installes")
    parser.add_argument("--credentials", action="store_true", help="Lister les identifiants GitHub/API/GPG detectes (masques, lecture seule, supporte --json)")
    parser.add_argument(
        "--telemetry",
        action="store_true",
        help="Afficher l'audit config Antigravity, les quotas (%%), la fenetre de contexte et les tokens par projet (supporte --json)",
    )
    parser.add_argument("--optimize-project", type=str, default=None, metavar="NAME", help="Optimiser les docs tokens AGENTS.md/.agent/ d'un projet (respecte --dry-run et --json)")
    parser.add_argument("--qa-check", type=str, default=None, metavar="NAME", help="Executer les portes QA T0 detectees pour un projet (code retour non-zero si echec, supporte --json)")
    parser.add_argument("--publish-preflight", type=str, default=None, metavar="NAME", help="Verifier en lecture seule la preparabilite Git/GitHub/PII/cycles d'un projet (supporte --json)")
    parser.add_argument("--dry-run", action="store_true", help="Simuler sans rien ecrire ni modifier")
    parser.add_argument("--json", action="store_true", help="Afficher le rapport brut JSON sur stdout")
    parser.add_argument("--portable", action="store_true", help="Mode portable autonome (.agy-portable/{config,cache} a cote de l'application)")
    parser.add_argument("--pause", action="store_true", help="Attendre Entree avant de fermer + notification bureau")
    parser.add_argument("--selftest", action="store_true", help="Executer l'auto-test integre dans un bac a sable temporaire")
    parser.add_argument("--_bg-update-payload", type=str, default=None, help=argparse.SUPPRESS)
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if not effective_argv and getattr(sys, "frozen", False) and IS_WINDOWS:
        effective_argv = ["--web", "--app-window"]
    args = parser.parse_args(effective_argv)

    if args.portable or is_portable_mode(APP_ROOT):
        apply_portable_mode(APP_ROOT, portable=True)

    if not IS_WINDOWS:
        os.umask(0o077)

    if args._bg_update_payload is not None:
        return run_background_updater_worker(args._bg_update_payload)
    if args.selftest:
        return run_selftest()
    if args.menu:
        return run_interactive_menu(selftest_fn=run_selftest)
    if args.web:
        return run_web_app(
            port=args.port,
            open_browser=not args.no_browser,
            app_window=bool(args.app_window),
            auto_shutdown=False if (args.no_browser or args.keep_alive) else None,
            keep_alive=bool(args.keep_alive),
        )

    if args.logs_export:
        log_res = query_audit_logs(verbose=bool(args.verbose), include_legacy_logs=True, limit=5000)
        content, _mime, fname = export_audit_logs(
            list(log_res.get("entries") or []),
            fmt=args.logs_export,
            anonymize=not bool(args.no_anonymize),
            verbose=bool(args.verbose),
        )
        if args.out is not None:
            out_path = args.out.expanduser()
            atomic_write(out_path, content, dry_run=bool(args.dry_run), private=True)
            print(f"[LOGS-EXPORT] {out_path} ({len(log_res.get('entries') or [])} entree(s), {fname})")
        else:
            sys.stdout.write(content)
            if content and not content.endswith("\n"):
                sys.stdout.write("\n")
        return 0

    if args.credentials:
        cfg = load_or_init_config([])
        creds = discover_credentials(cfg, probe_network=False)
        if args.json:
            print(json.dumps(creds, indent=2, ensure_ascii=False))
        else:
            print(f"[CREDENTIALS] github_ready={creds['github_ready']} source={creds['github_source']} gpg_ready={creds['gpg_ready']}")
            for item in creds.get("credentials") or []:
                status = "OK" if item.get("available") else "--"
                print(f"  [{status}] {item.get('provider')}:{item.get('id')} ({item.get('source')}) {item.get('masked', '')}")
        return 0

    if args.optimize_project or args.qa_check or args.publish_preflight:
        target_name = (args.optimize_project or args.qa_check or args.publish_preflight or "").strip()
        if not target_name or "/" in target_name or "\\" in target_name or ".." in target_name:
            print(f"[ERROR] Nom de projet invalide: {target_name}", file=sys.stderr)
            return 2
        cfg = load_or_init_config(args.root)
        report = load_report_json(REPORT_JSON)
        proj_path: Path | None = None
        for p_item in report.get("projects") or []:
            if isinstance(p_item, dict) and p_item.get("name") == target_name and p_item.get("path"):
                cand = Path(str(p_item["path"])).expanduser().resolve(strict=False)
                if cand.is_dir():
                    proj_path = cand
                    break
        if proj_path is None and APP_ROOT.name == target_name and APP_ROOT.is_dir():
            proj_path = APP_ROOT.resolve(strict=False)
        if proj_path is None:
            for r_dir in cfg.get("project_roots") or []:
                cand = (Path(str(r_dir)).expanduser() / target_name).resolve(strict=False)
                if cand.is_dir():
                    proj_path = cand
                    break
        if proj_path is None:
            print(f"[ERROR] Projet introuvable: {target_name}", file=sys.stderr)
            return 1
        if args.optimize_project:
            res = optimize_project_for_ai(proj_path, cfg, dry_run=bool(args.dry_run))
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                print(f"[OPTIMIZE] {target_name} ({'dry-run' if res['dry_run'] else 'apply'}) — HOT {res['hot_lines']}/{res['hot_limit']}L — {res['applied_count']} write(s)")
            return 0 if res.get("ok") else 1
        if args.qa_check:
            res = run_project_qa(proj_path, cfg)
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                for ck in res.get("checks") or []:
                    print(f"  [{ck['status'].upper()}] {ck['name']}: {ck['summary']}")
            return 0 if res.get("ok") else 1
        res = preflight_publish(proj_path, cfg)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"[PREFLIGHT] {target_name} — ready={res['ready']} tag={res['suggested_tag']} gh={res['gh_ready']} gpg={res['gpg_ready']}")
            for b in res.get("blockers") or []:
                print(f"  [BLOCK] {b}")
            for w in res.get("warnings") or []:
                print(f"  [WARN] {w}")
        return 0 if res.get("ready") else 1

    if args.parity_check:
        parity = audit_install_parity(APP_ROOT)
        if args.json:
            print(json.dumps({"version": VERSION, "install_parity": parity}, indent=2, ensure_ascii=False))
            return 0 if parity.get("in_sync") else 1
        print(c(f"Agy-Workspace-Sync v{VERSION} - Parite des installations", "1;36"))
        for key, info in (parity.get("targets") or {}).items():
            st = str(info.get("status") or "missing")
            col = "32" if st == "synced" else ("33" if st == "outdated" else "90")
            ver = f"v{info['version']}" if info.get("version") else "-"
            print(f"  [{c(st.upper().ljust(8), col)}] {key:<18} {ver:<9} {info.get('path') or '-'}")
        print(f"  Global: {'IN_SYNC' if parity.get('in_sync') else 'OUT_OF_SYNC'}")
        return 0 if parity.get("in_sync") else 1

    if args.agents:
        agents_info = discover_coding_agents()
        inventory = discover_installed_plugins_and_skills(agents_info)
        if args.json:
            print(json.dumps({"version": VERSION, **agents_info, **inventory}, indent=2, ensure_ascii=False))
            return 0
        print(c(f"Agy-Workspace-Sync v{VERSION} - Agents IA ({agents_info.get('detected_count', 0)} detecte(s))", "1;36"))
        by_ag = inventory.get("by_agent") or {}
        for aid, ag in (agents_info.get("agents") or {}).items():
            inst = bool(ag.get("installed"))
            badge = c("INSTALLE", "32") if inst else c("ABSENT  ", "90")
            cnts = by_ag.get(aid) or {}
            extra = f" | {cnts.get('plugins', 0)} plugin(s), {cnts.get('skills', 0)} skill(s)" if inst else ""
            print(f"  [{badge}] {ag.get('name', aid):<20}{extra}")
        print(f"  Total inventaire : {inventory.get('plugins_count', 0)} plugin(s), {inventory.get('skills_count', 0)} skill(s)")
        return 0

    if args.telemetry:
        cfg_t = load_or_init_config(args.root)
        rep_t = load_report_json(REPORT_JSON) or {}
        raw_projs = rep_t.get("projects")
        if isinstance(raw_projs, list) and raw_projs:
            projs_t = raw_projs
        else:
            projs_t = [{"name": p.name, "path": str(p)} for p in discover_projects(cfg_t, filter_name=args.project)]
        tc_t = rep_t.get("toolchain") if isinstance(rep_t.get("toolchain"), dict) else {}
        agents_t = tc_t.get("agents_discovery") if isinstance(tc_t.get("agents_discovery"), dict) and tc_t.get("agents_discovery") else discover_coding_agents()
        mcp_t = tc_t.get("mcp_audit") if isinstance(tc_t.get("mcp_audit"), dict) and tc_t.get("mcp_audit") else audit_mcp_configs()
        tel = collect_antigravity_telemetry(projs_t, agents_t, mcp_t, cfg_t)
        if args.json:
            print(json.dumps({"version": VERSION, "antigravity_telemetry": tel, **tel}, indent=2, ensure_ascii=False))
            return 0
        plan = tel.get("plan") or {}
        dbg = tel.get("debug_port") or {}
        cw = tel.get("context_window") or {}
        segs = cw.get("segments") or {}
        cm = tel.get("context_mode") or {}
        st = tel.get("static_load") or {}
        quotas = tel.get("quotas") or {}
        print(c(f"Agy-Workspace-Sync v{VERSION} - Antigravity Telemetry & Config Audit", "1;36"))
        print(f"  Model      : {tel.get('model') or '-'} | Plan: {plan.get('label') or '-'} ({plan.get('context_scope_mode') or '-'})")
        print(f"  Debug Port : {dbg.get('status') or '-'} (port={dbg.get('port')}) | Sources: {', '.join(tel.get('sources') or []) or '-'}")
        print(f"  Static     : {st.get('mcp_servers', 0)} MCP ({st.get('mcp_tokens', 0)} tok) | rules={st.get('rules_tokens', 0)} tok | skills={st.get('skills_count', 0)} | plugins={st.get('plugins_count', 0)}")
        print(f"  Context    : {cw.get('total', 0)}/{cw.get('limit', 200000)} ({cw.get('pct', 0.0):.1f}%) [sys={segs.get('system_prompt', 0)}, mcp={segs.get('mcp', 0)}, tools={segs.get('tools', 0)}, msg={segs.get('messages', 0)}] | calls={cw.get('live_calls', 0)}")
        print(f"  Ctx-Mode   : avail={cm.get('available', False)} | saved={cm.get('saved_tokens', 0)} tok ({cm.get('saved_pct', 0.0):.1f}%) | indexed={cm.get('indexed_sources', 0)} | cutoff={cm.get('cutoff_kb', 0)} KB | db={cm.get('db_size_mb', 0.0)} MiB")
        q_parts = []
        for qk in ("gemini_7d", "gemini_5h", "claude_gpt_7d", "claude_gpt_5h"):
            qv = (quotas.get(qk) or {}).get("remaining_pct")
            q_parts.append(f"{qk}={f'{float(qv):.1f}%' if isinstance(qv, (int, float)) else 'N/A'}")
        print(f"  Quotas     : {' | '.join(q_parts)}")
        bp = sorted((tel.get("by_project") or []), key=lambda x: int(x.get("total_tokens") or 0), reverse=True)
        print(c(f"\n  Tokens par projet (top {min(25, len(bp))}/{len(bp)}):", "1;36"))
        for row in bp[:25]:
            hb = "OK" if row.get("hot_budget_ok", True) else "OVER"
            print(f"    {str(row.get('project') or '-'):<28} {int(row.get('total_tokens') or 0):>8} tok | hot={int(row.get('hot_lines') or 0):>3}L ({hb:<4}) | cm_saved={int(row.get('saved_tokens_cm') or 0):>7} | sess={int(row.get('sessions_count') or 0):>2} | {row.get('source_kind') or '-'}")
        anomalies = tel.get("anomalies") or []
        print(c(f"\n  Anomalies ({len(anomalies)}):", "1;33" if anomalies else "1;32"))
        if not anomalies:
            print("    Aucune anomalie detectee.")
        for an in anomalies:
            print(f"    [{str(an.get('severity') or 'info').upper()}] {an.get('title') or an.get('id')}: {an.get('detail') or ''}")
            if an.get("fix_hint"):
                print(f"      -> {an['fix_hint']}")
        return 0

    if args.remediate_list:
        cfg_r = load_or_init_config(args.root)
        rep_r = load_report_json(REPORT_JSON) or {}
        items = list_available_remediations(rep_r, cfg_r)
        if args.json:
            print(json.dumps({"version": VERSION, "count": len(items), "remediations": items}, indent=2, ensure_ascii=False))
            return 0
        if not items:
            print(c("Aucune remediation interne disponible.", "32"))
            return 0
        print(c(f"Agy-Workspace-Sync v{VERSION} - Remediations internes ({len(items)})", "1;36"))
        for it in items:
            sev = str(it.get("severity") or "low").upper()
            kind = str(it.get("kind") or "")
            title = str(it.get("title") or kind)
            target = str(it.get("target") or "-")
            print(f"  [{sev:<8}] {kind:<24} {title} -> {target}")
        return 0

    if args.radar_install:
        slug = args.radar_install.strip()
        repo_item: dict[str, object] = {"full_name": slug}
        if RADAR_CACHE_PATH.is_file():
            try:
                rcache = json.loads(RADAR_CACHE_PATH.read_text(encoding="utf-8"))
                for rec in (rcache.get("recommendations") or []) if isinstance(rcache, dict) else []:
                    if isinstance(rec, dict) and str(rec.get("full_name") or "").strip().lower() == slug.lower():
                        repo_item = dict(rec)
                        break
            except Exception:
                pass
        plan = inspect_radar_install_plan(repo_item)
        if args.json:
            if args.dry_run:
                res = install_radar_tool(plan, dry_run=True)
                print(json.dumps({"version": VERSION, "plan": plan, "result": res}, indent=2, ensure_ascii=False))
                return 0
            if not plan.get("supports_auto"):
                res = install_radar_tool(plan, dry_run=False)
                print(json.dumps({"version": VERSION, "plan": plan, "result": res}, indent=2, ensure_ascii=False))
                return 0 if plan.get("repo") != "invalid" else 1
            if not args.yes:
                print(json.dumps({"version": VERSION, "status": "confirmation_required", "plan": plan}, indent=2, ensure_ascii=False))
                return 2
            res = install_radar_tool(plan, dry_run=False)
            print(json.dumps({"version": VERSION, "plan": plan, "result": res}, indent=2, ensure_ascii=False))
            return 0 if res.get("status") == "ok" else 1

        print(c(f"[RADAR-INSTALL] Preview: {plan.get('repo', slug)}", "1;36"))
        print(f"  URL      : {plan.get('html_url') or '-'}")
        print(f"  Strategy : {plan.get('strategy', 'manual_only')}")
        print(f"  Target   : {plan.get('target_path') or '-'}")
        print(f"  Command  : {plan.get('command_preview') or '-'}")
        print(f"  Notes    : {plan.get('notes') or '-'}")
        if plan.get("strategy") == "mcp_server" and plan.get("mcp_entry"):
            print(f"  MCP JSON : {plan.get('mcp_server_name')} -> {json.dumps(plan['mcp_entry'], ensure_ascii=False)}")
        if not plan.get("supports_auto"):
            print(c(f"[MANUAL-ONLY] {plan.get('notes') or plan.get('html_url', '')}", "33"))
            return 0 if plan.get("repo") != "invalid" else 1
        if args.dry_run:
            res = install_radar_tool(plan, dry_run=True)
            print(c(f"[DRY-RUN] {res.get('detail', '')}", "36"))
            return 0
        if not args.yes:
            try:
                ans = input("Confirmer l'installation verifiee ? [o/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n[ANNULE] Installation interrompue.")
                return 1
            if ans not in {"o", "oui", "y", "yes"}:
                print("[ANNULE] Aucune modification effectuee.")
                return 1
            if plan.get("strategy") == "mcp_server" and plan.get("mcp_entry"):
                try:
                    ans_mcp = input("Enregistrer automatiquement dans mcp_config.json (.bak.<ts>) ? [O/n] ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans_mcp = "n"
                plan["register_mcp"] = ans_mcp not in {"n", "non", "no"}
        res = install_radar_tool(plan, dry_run=False)
        st = str(res.get("status") or "failed").upper()
        col = "1;32" if st == "OK" else ("33" if st in {"DRY_RUN", "MANUAL_ONLY", "LOCKED"} else "1;31")
        print(c(f"[RADAR-INSTALL:{st}] {res.get('detail', '')}", col))
        if res.get("verified_path"):
            print(f"  Verified : {res['verified_path']}")
        if res.get("version"):
            print(f"  Version  : {res['version']}")
        return 0 if st == "OK" else 1

    if args.diff_last:
        prev_r = load_report_json(PREV_REPORT_JSON)
        cur_r = load_report_json(REPORT_JSON)
        if not cur_r:
            print(c("[INFO] Aucun last_report.json trouve — lancez un scan d'abord.", "33"))
            return 0
        if not prev_r:
            print(c("[INFO] Aucun prev_report.json trouve — un second scan est requis pour le diff.", "33"))
            return 0
        delta = compute_run_delta(prev_r, cur_r)
        if args.json:
            print(json.dumps({"version": VERSION, "delta": delta}, indent=2, ensure_ascii=False))
        else:
            print(c(f"Agy-Workspace-Sync v{VERSION} — Delta vs dernier scan", "1;36"))
            print(f"  {format_delta_badge(delta) or 'aucun changement'}")
            print(f"  Graphify  : N {delta['nodes_prev']}->{delta['nodes_cur']} ({delta['nodes_delta']:+d}) · E {delta['edges_prev']}->{delta['edges_cur']} ({delta['edges_delta']:+d})")
            if delta.get("gemini_mb_delta") is not None:
                print(f"  ~/.gemini : {delta['gemini_mb_prev']}->{delta['gemini_mb_cur']} MiB ({delta['gemini_mb_delta']:+.1f})")
            if delta.get("cargo_mb_delta") is not None:
                print(f"  ~/.cargo  : {delta['cargo_mb_prev']}->{delta['cargo_mb_cur']} MiB ({delta['cargo_mb_delta']:+.1f})")
            if delta["projects_added"] or delta["projects_removed"]:
                print(f"  Projets   : +{delta['projects_added']} -{delta['projects_removed']}")
            if delta["warnings_new"]:
                print(c(f"  +Warnings ({len(delta['warnings_new'])}): {', '.join(delta['warnings_new'][:5])}", "33"))
            if delta["warnings_resolved"]:
                print(c(f"  -Warnings ({len(delta['warnings_resolved'])}): {', '.join(delta['warnings_resolved'][:5])}", "32"))
            if delta["drift_new"]:
                print(c(f"  +Drift ({len(delta['drift_new'])}): {', '.join(delta['drift_new'][:5])}", "33"))
            if delta["drift_resolved"]:
                print(c(f"  -Drift ({len(delta['drift_resolved'])}): {', '.join(delta['drift_resolved'][:5])}", "32"))
        return 0

    if args.sync_global_only:
        cfg_g = load_or_init_config(args.root)
        projs_g = discover_projects(cfg_g, filter_name=args.project)
        g_bin = shutil.which("graphify")
        if not g_bin:
            print(c("[ERREUR] binaire graphify introuvable dans PATH.", "31"))
            return 1
        synced: list[str] = []
        failed: list[str] = []
        if args.dry_run:
            for proj in projs_g:
                if (proj / "graphify-out" / "graph.json").is_file():
                    synced.append(proj.name)
        else:
            with WorkspaceLock("agy-workspace-sync") as lock:
                if not lock.acquired:
                    print("[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", file=sys.stderr)
                    return 1
                for proj in projs_g:
                    gj = proj / "graphify-out" / "graph.json"
                    if not gj.is_file():
                        continue
                    rc, _out, err = run_cmd([g_bin, "global", "add", str(gj)], timeout_s=15)
                    if rc == 0:
                        synced.append(proj.name)
                    else:
                        failed.append(f"{proj.name}: {err.strip() or rc}")
        if args.json:
            print(json.dumps({"version": VERSION, "synced": synced, "failed": failed, "dry_run": bool(args.dry_run)}, indent=2, ensure_ascii=False))
        else:
            print(c(f"[SYNC-GLOBAL] {len(synced)} projet(s) enregistre(s)" + (" (dry-run)" if args.dry_run else ""), "1;32"))
            for f_err in failed:
                print(c(f"  [WARN] {f_err}", "33"))
        return 0 if not failed else 1

    if args.clean_scan or args.clean_safe:
        cfg_clean = load_or_init_config(args.root)
        proj_clean = discover_projects(cfg_clean, filter_name=args.project)
        grouped = scan_cleanup_targets(cfg_clean, proj_clean)
        sys_cmd = build_system_ro_command(grouped.get(TIER_SYSTEM_RO) or [])
        disk_before = shutil.disk_usage(HOME)

        if args.clean_scan and not args.clean_safe:
            totals = {t: sum(it.size_bytes for it in grouped.get(t, [])) for t in (TIER_SAFE, TIER_REVIEW, TIER_SYSTEM_RO)}
            if args.json:
                print(
                    json.dumps(
                        {
                            "version": VERSION,
                            "dry_run": True,
                            "disk_free_bytes": disk_before.free,
                            "disk_total_bytes": disk_before.total,
                            "totals_bytes": totals,
                            "system_ro_command": sys_cmd,
                            "tiers": {t: [it.to_dict() for it in grouped.get(t, [])] for t in (TIER_SAFE, TIER_REVIEW, TIER_SYSTEM_RO)},
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                from agy_sync.menu import _print_cleaner_table

                _print_cleaner_table(grouped, disk_before.free, disk_before.total)
                if sys_cmd:
                    print(c(f"\n[SYSTEM_RO] Commande sudo (copier-coller) : {sys_cmd}", "36"))
            return 0

        safe_items = [it for it in grouped.get(TIER_SAFE, []) if it.selected_by_default and not it.busy]
        clean_res = execute_cleanup(
            safe_items,
            dry_run=bool(args.dry_run),
            cfg=cfg_clean,
            acquire_lock=not args.dry_run,
        )
        disk_after = shutil.disk_usage(HOME)
        if args.json:
            print(
                json.dumps(
                    {
                        "version": VERSION,
                        "dry_run": bool(args.dry_run),
                        "disk_free_before_bytes": disk_before.free,
                        "disk_free_after_bytes": disk_after.free,
                        "system_ro_command": sys_cmd,
                        **clean_res,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            from agy_sync.menu import _print_cleaner_table

            _print_cleaner_table(grouped, disk_before.free, disk_before.total)
            mode_tag = "[DRY-RUN]" if args.dry_run else "[CLEAN-SAFE]"
            print(c(f"\n{mode_tag} Libere : {_format_bytes(clean_res['freed_bytes'])}", "1;32" if not args.dry_run else "1;36"))
            print(f"  Disque libre : {_format_bytes(disk_before.free)} -> {_format_bytes(disk_after.free)}")
            print(
                f"  Bilan        : {clean_res['cleaned_count']} nettoye(s) · "
                f"{clean_res['skipped_count']} ignore(s) · {clean_res['error_count']} erreur(s)"
            )
            if not args.dry_run:
                print(f"  Journal      : {clean_res['log_path']}")
            if sys_cmd:
                print(c(f"  SYSTEM_RO    : {sys_cmd}", "36"))
        return 0 if clean_res.get("locked", True) else 1

    read_only_run = bool((args.dry_run or args.repair_dry_run) and not args.sync_skills)
    same_pid_lock = os.environ.get("AGY_SYNC_LOCK_HELD") == str(os.getpid())

    if read_only_run or same_pid_lock:
        results, toolchain, health_score, total_s = execute_sync_run(args)
    else:
        with WorkspaceLock("agy-workspace-sync") as lock:
            if not lock.acquired:
                print("[WARN] Une autre instance d'agy-workspace-sync est deja en cours.", file=sys.stderr)
                return 1
            os.environ["AGY_SYNC_LOCK_HELD"] = str(os.getpid())
            try:
                if args.sync_skills and not args.dry_run:
                    cfg_sync = load_or_init_config(args.root)
                    sp_cfg = cfg_sync.get("skill_packs") or DEFAULT_SKILL_PACKS
                    for pname, pcfg in sp_cfg.items():
                        if pcfg.get("mode") == "tarball_skills":
                            ok_sp, msg_sp, _, _ = _sync_skill_pack_from_github(
                                pname,
                                str(pcfg["repo"]),
                                subdir=str(pcfg.get("subdir", "skills")),
                                expected_skills=list(pcfg.get("skills") or []),
                            )
                            print(c(f"[SYNC-SKILLS] {pname}: {'OK' if ok_sp else 'WARN'} — {msg_sp}", "32" if ok_sp else "33"), file=sys.stderr)
                    GITHUB_CACHE_PATH.unlink(missing_ok=True)

                results, toolchain, health_score, total_s = execute_sync_run(args)
            finally:
                os.environ.pop("AGY_SYNC_LOCK_HELD", None)

    if getattr(args, "radar_refresh", False) and isinstance(toolchain.get("radar"), dict):
        from agy_sync.radar import translate_radar_descriptions_fr

        r_recs = toolchain["radar"].get("recommendations")
        cfg_r = load_or_init_config(args.root)
        if isinstance(r_recs, list) and r_recs and bool(cfg_r.get("radar_translate_fr", True)):
            translate_radar_descriptions_fr(r_recs, enabled=True, dry_run=bool(args.dry_run))

    if args.json:
        print(
            json.dumps(
                {
                    "version": VERSION,
                    "health_score": health_score,
                    "toolchain": toolchain,
                    "projects": results,
                    "elapsed_s": round(total_s, 2),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print_summary(
            results,
            toolchain,
            health_score,
            total_s,
            dry_run=args.dry_run,
            forensic=not args.fast,
            deep_hash=bool(args.deep_hash or args.forensic),
            audit_tools=args.audit_tools,
        )
        if args.audit_tools and isinstance(toolchain.get("telemetry_summary"), dict):
            tsum = toolchain["telemetry_summary"]
            qmin = f"{float(tsum['quotas_min_pct']):.1f}%" if isinstance(tsum.get("quotas_min_pct"), (int, float)) else "N/A"
            print(c(f"\n[TELEMETRY-SUMMARY] model={tsum.get('model') or '-'} | ctx={float(tsum.get('context_pct') or 0.0):.1f}% | mcp={int(tsum.get('mcp_tokens') or 0)} tok", "1;36"))
            print(f"  cm_saved={int(tsum.get('tokens_saved_cm') or 0)} tok ({float(tsum.get('cm_saved_pct') or 0.0):.1f}%) | quotas_min={qmin} | anomalies={int(tsum.get('anomalies_count') or 0)}")
        if args.security_audit:
            mcp = toolchain.get("mcp_audit") or {}
            print(c(f"\n[SECURITY-AUDIT] MCP={mcp.get('status', 'N/A')} · agy-fast={(mcp.get('agy_fast_health') or {}).get('healthy')}", "1;36"))
            for skey, sinfo in (toolchain.get("storage_breakdown") or {}).items():
                top_str = ", ".join(f"{d['name']}:{d['size_mb']}M" for d in (sinfo.get("top_subdirs") or [])[:5])
                print(f"  Storage ~/{'.' + skey}: {sinfo.get('total_mb', 0.0)} MiB (cleanable: {sinfo.get('cleanable_total_mb', 0.0)} MiB) [{top_str}]")
            for r in results:
                sec = r.get("security") or {}
                adv = r.get("advisor") or {}
                print(f"  {r['name']}: DLP={sec.get('findings_count', 0)} · Routing={adv.get('model_routing', '-')}")
                for f in (sec.get("findings") or [])[:10]:
                    print(f"    - [{f.get('severity')}] {f.get('location')} ({f.get('rule')}) -> {REDACTED_MASK}")
        if args.repair_dry_run:
            plan = toolchain.get("repair_plan") or []
            print(c(f"\n[REPAIR-DRY-RUN] {len(plan)} action(s) planifiee(s) (aucune modification disque) :", "1;33"))
            for act in plan[:25]:
                bak = f" [bak: {act['backup_path']}]" if act.get("backup_path") else ""
                print(f"  - [{act['severity']}] {act['category']}: {act['target']} — {act['action']}{bak}")
        if args.export_html and toolchain.get("html_report_path"):
            print(c(f"\n[HTML] Rapport exporte: {toolchain['html_report_path']}", "1;32"))

    warns = sum(len(r["warnings"]) for r in results)
    updated = sum(1 for r in results if r["graph"]["action"] in {"init", "update"})
    bg_cnt = len(toolchain.get("bg_update_launched") or [])
    if args.pause:
        extra = f" · {bg_cnt} MAJ/install BG" if bg_cnt else ""
        notify_desktop(
            f"Agy-Workspace-Sync v{VERSION} ({health_score}/100)",
            f"{len(results)} projets · {updated} graphes MAJ · {warns} avertissement(s){extra}",
            urgency="normal" if warns == 0 else "critical",
        )
        try:
            input("\nAppuyez sur Entree pour fermer cette fenetre...")
        except EOFError:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
