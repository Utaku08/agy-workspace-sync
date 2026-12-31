"""agy_sync v9.2.0 — Modular 0-token workspace forensic & toolchain package."""
from __future__ import annotations

from .agent_discovery import (
    audit_install_parity,
    discover_coding_agents,
    discover_dynamic_project_roots,
    discover_installed_plugins_and_skills,
)
from .audit_log import (
    anonymize_for_llm,
    export_audit_logs,
    query_audit_logs,
    record_audit_event,
)
from .config import (
    SCHEMA_VERSION,
    VERSION,
    WorkspaceLock,
    atomic_install_binary,
    atomic_write,
    is_newer_version,
    is_version_at_least,
    load_or_init_config,
    parse_semver,
    run_cmd,
)
from .credentials_bridge import discover_credentials
from .forensics import (
    analyze_file_forensics,
    compute_ui_score,
    find_unslop_detector,
    get_installed_skill_names_fast,
    inspect_git_forensics,
    inspect_sqlite_db,
    is_file_in_use,
    recommend_skills_for_project,
    run_unslop_detector,
)
from .git_publisher import (
    execute_publish,
    preflight_publish,
    run_project_build,
    run_project_qa,
)
from .menu import (
    execute_sync_run,
    execute_toolchain_only_run,
    process_project,
    run_interactive_menu,
)
from .project_optimizer import (
    detect_project_stack,
    optimize_project_for_ai,
)
from .release_hygiene import (
    audit_built_artifacts_hygiene,
    audit_source_and_staged_hygiene,
)
from .remediator import (
    execute_remediation,
    list_available_remediations,
)
from .reports import (
    compute_workspace_health_score,
    notify_desktop,
    print_summary,
    write_global_report,
    write_repo_and_forensic_maps,
)
from .scanner import (
    audit_agent_docs_and_hygiene,
    compute_delta,
    detect_unindexed_projects,
    discover_linked_home_paths,
    discover_projects,
    extract_custom_notes,
    is_graphify_ignored,
    is_project_dir,
    load_graphifyignore,
    run_graphify_step,
    scan_source_tree,
    slug_tokens,
)
from .telemetry_agy import collect_antigravity_telemetry
from .toolchain import (
    audit_important_directories,
    audit_skills_and_plugins,
    check_github_updates_parallel,
    check_global_toolchain,
    classify_binary_origin,
    reconcile_updater_status,
)
from .updater import (
    load_skill_packs_state,
    run_background_updater_worker,
    save_skill_packs_state,
    spawn_background_updater,
)
from .web_app import (
    create_web_server,
    run_web_app,
)

__all__ = [
    "SCHEMA_VERSION",
    "VERSION",
    "WorkspaceLock",
    "analyze_file_forensics",
    "anonymize_for_llm",
    "atomic_install_binary",
    "atomic_write",
    "audit_agent_docs_and_hygiene",
    "audit_built_artifacts_hygiene",
    "audit_important_directories",
    "audit_install_parity",
    "audit_skills_and_plugins",
    "audit_source_and_staged_hygiene",
    "check_github_updates_parallel",
    "check_global_toolchain",
    "classify_binary_origin",
    "collect_antigravity_telemetry",
    "compute_delta",
    "compute_ui_score",
    "compute_workspace_health_score",
    "create_web_server",
    "detect_project_stack",
    "detect_unindexed_projects",
    "discover_coding_agents",
    "discover_credentials",
    "discover_dynamic_project_roots",
    "discover_installed_plugins_and_skills",
    "discover_linked_home_paths",
    "discover_projects",
    "execute_publish",
    "execute_remediation",
    "execute_sync_run",
    "execute_toolchain_only_run",
    "export_audit_logs",
    "extract_custom_notes",
    "find_unslop_detector",
    "get_installed_skill_names_fast",
    "inspect_git_forensics",
    "inspect_sqlite_db",
    "is_file_in_use",
    "is_graphify_ignored",
    "is_newer_version",
    "is_project_dir",
    "is_version_at_least",
    "list_available_remediations",
    "load_graphifyignore",
    "load_or_init_config",
    "load_skill_packs_state",
    "notify_desktop",
    "optimize_project_for_ai",
    "parse_semver",
    "preflight_publish",
    "print_summary",
    "process_project",
    "query_audit_logs",
    "recommend_skills_for_project",
    "reconcile_updater_status",
    "record_audit_event",
    "run_background_updater_worker",
    "run_cmd",
    "run_graphify_step",
    "run_interactive_menu",
    "run_project_build",
    "run_project_qa",
    "run_unslop_detector",
    "run_web_app",
    "save_skill_packs_state",
    "scan_source_tree",
    "slug_tokens",
    "spawn_background_updater",
    "write_global_report",
    "write_repo_and_forensic_maps",
]
