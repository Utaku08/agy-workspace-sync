"""Cycle 3 verification suite for agy-workspace-sync v4.2.0."""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agy_sync import cleaner, config, forensics, menu, reports, scanner, security, toolchain, updater


class _HTMLValidityChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.external_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag.lower())
        for k, v in attrs:
            if k in {"src", "href"} and v and re.match(r"^https?://", v.strip(), re.I):
                self.external_urls.append(v.strip())


def _make_tarball(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))


# ---------------------------------------------------------------------------
# 1. MCP Classifier
# ---------------------------------------------------------------------------

def test_mcp_classifier_remote_disabled_node_script_and_empty_config(tmp_path: Path) -> None:
    cfg_root = tmp_path / "cfg"
    cfg_root.mkdir()
    real_script = tmp_path / "mcp-server.mjs"
    real_script.write_text("// ok\n", encoding="utf-8")
    missing_script = tmp_path / "does-not-exist-mcp.mjs"

    mcp_file = cfg_root / "mcp_config.json"
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote-http": {"url": "https://example.invalid/mcp"},
                    "remote-srv": {"serverUrl": "https://example.invalid/sse"},
                    "turned-off": {"command": "nonexistent-bin-xyz", "disabled": True},
                    "node-ok": {"command": "node", "args": [str(real_script)]},
                    "node-missing-script": {"command": "node", "args": [str(missing_script)]},
                }
            }
        ),
        encoding="utf-8",
    )

    audit = security.audit_mcp_configs(config_roots=[cfg_root])
    by_name = {s["name"]: s for s in audit["servers"]}

    # Remote url/serverUrl servers -> OK (never missing_command)
    assert by_name["remote-http"]["status"] == "OK"
    assert by_name["remote-http"]["transport"] in {"http", "sse"}
    assert by_name["remote-srv"]["status"] == "OK"
    assert by_name["remote-srv"]["transport"] == "sse"
    assert not any("missing_command ()" in w for w in audit["warnings"])
    assert not any(mc["server"] in {"remote-http", "remote-srv"} for mc in audit["missing_commands"])

    # disabled: true -> DISABLED
    assert by_name["turned-off"]["status"] == "DISABLED"
    assert by_name["turned-off"]["disabled"] is True
    assert not any(mc["server"] == "turned-off" for mc in audit["missing_commands"])

    # node + args script checks script path, NOT just node binary
    assert by_name["node-ok"]["status"] == "OK"
    assert by_name["node-ok"]["script_ok"] is True
    assert by_name["node-missing-script"]["status"] in {"ERROR", "WARN"}
    assert by_name["node-missing-script"]["script_ok"] is False
    miss_entry = next(mc for mc in audit["missing_commands"] if mc["server"] == "node-missing-script")
    assert miss_entry["reason"] == "missing_script"
    assert miss_entry["script_path"] == str(missing_script.resolve(strict=False))


def test_mcp_zero_byte_detected_and_safe_repair_initializes_valid_json(tmp_path: Path) -> None:
    cfg_root = tmp_path / "cfg"
    cfg_root.mkdir()
    mcp_file = cfg_root / "mcp_config.json"
    mcp_file.write_bytes(b"")

    audit = security.audit_mcp_configs(config_roots=[cfg_root])
    assert str(mcp_file) in audit["empty_configs"]
    assert audit["status"] == "ERROR"

    with (
        mock.patch.object(menu, "HOME", tmp_path),
        mock.patch.object(menu, "audit_important_directories", return_value=[]),
        mock.patch.object(menu, "audit_mcp_configs", return_value=audit),
        mock.patch.object(menu, "audit_storage_breakdown", return_value={"gemini": {}}),
        mock.patch.object(menu, "WorkspaceLock") as lock_cls,
        mock.patch("builtins.input", return_value="o"),
    ):
        lock_cls.return_value.__enter__.return_value.acquired = True
        lock_cls.return_value.__exit__.return_value = False
        menu._menu_diagnostic_and_repair({})

    parsed = json.loads(mcp_file.read_text(encoding="utf-8"))
    assert parsed == {"mcpServers": {}}
    backups = list(cfg_root.glob("mcp_config.json.bak.*"))
    assert len(backups) == 1


# ---------------------------------------------------------------------------
# 2. Antigravity Advisor
# ---------------------------------------------------------------------------

def test_advisor_never_outputs_monolith_split_first_when_only_warn() -> None:
    res = forensics.advise_project_optimization(
        "DemoWarnOnly",
        {
            "code_files": 12,
            "monoliths_split": 0,
            "monoliths_warn": 3,
            "graph": {"nodes": 120, "edges": 200, "cycles": 0},
        },
    )
    tags = [str(a.get("tag", "")) for a in res.get("priority_actions") or []]
    assert not any("Monolith Split-First" in t for t in tags)

    res_list = forensics.advise_project_optimization(
        "DemoWarnList",
        {
            "code_files": 12,
            "monoliths_split": [],
            "monoliths_warn": [("src/big.py", 950)],
            "graph": {"nodes": 120, "edges": 200, "cycles": 0},
        },
    )
    tags_list = [str(a.get("tag", "")) for a in res_list.get("priority_actions") or []]
    assert not any("Monolith Split-First" in t for t in tags_list)


# ---------------------------------------------------------------------------
# 3. wrappli root-level tarball sync
# ---------------------------------------------------------------------------

def test_wrappli_root_level_tarball_extracts_and_stamps_state(tmp_path: Path) -> None:
    tar_path = tmp_path / "wrappli.tar.gz"
    stage = tmp_path / "stage"
    stage.mkdir()
    _make_tarball(
        tar_path,
        {
            "arikw-wrappli-abc1234/SKILL.md": b"---\nname: wrappli\ndescription: wrap sites\n---\n",
            "arikw-wrappli-abc1234/references/guide.md": b"# guide\n",
            "arikw-wrappli-abc1234/scripts/run.sh": b"#!/bin/sh\necho ok\n",
        },
    )

    staged = updater._extract_skill_pack_from_tar_gz(
        tar_path,
        stage,
        subdir="",
        allowed_skills={"wrappli"},
    )
    assert list(staged.keys()) == ["wrappli"]
    assert (stage / "wrappli" / "SKILL.md").is_file()
    assert (stage / "wrappli" / "references" / "guide.md").is_file()
    assert (stage / "wrappli" / "scripts" / "run.sh").is_file()

    # Full sync path stamps skill_packs_state.json
    state_file = tmp_path / "skill_packs_state.json"
    fake_home = tmp_path / "home"
    (fake_home / ".gemini" / "config" / "skills").mkdir(parents=True)
    (fake_home / ".gemini" / "antigravity" / "skills").mkdir(parents=True)
    tar_bytes = tar_path.read_bytes()

    class _FakeResp:
        def __init__(self, body: bytes, status: int = 200) -> None:
            self._buf = io.BytesIO(body)
            self.status = status

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args) -> bool:
            return False

    def _fake_urlopen(req, timeout=15):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "/releases/latest" in url:
            return _FakeResp(
                json.dumps(
                    {
                        "tag_name": "v1.2.3",
                        "tarball_url": "https://api.github.com/repos/arikw/wrappli/tarball/v1.2.3",
                    }
                ).encode("utf-8")
            )
        return _FakeResp(tar_bytes)

    class _FakeOpener:
        def open(self, req, timeout=15):
            return _fake_urlopen(req, timeout=timeout)

    with (
        mock.patch.object(updater, "HOME", fake_home),
        mock.patch.object(updater, "SKILL_PACKS_STATE_PATH", state_file),
        mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen),
        mock.patch("urllib.request.build_opener", return_value=_FakeOpener()),
    ):
        ok, _msg, ver, names = updater._sync_skill_pack_from_github(
            "wrappli",
            "arikw/wrappli",
            subdir="",
            expected_skills=["wrappli"],
        )

    assert ok is True
    assert ver == "v1.2.3"
    assert names == ["wrappli"]
    assert state_file.is_file()
    stamped = json.loads(state_file.read_text(encoding="utf-8"))
    assert stamped["wrappli"]["installed_version"] == "v1.2.3"
    assert stamped["wrappli"]["skills"] == ["wrappli"]


# ---------------------------------------------------------------------------
# 4. Fuzzy Doc-Drift
# ---------------------------------------------------------------------------

def test_fuzzy_doc_drift_suggests_moved_file(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / ".agent").mkdir(parents=True)
    (proj / "src" / "new").mkdir(parents=True)
    (proj / "src" / "new" / "old.py").write_text("VALUE = 1\n", encoding="utf-8")
    (proj / ".agent" / "notes.md").write_text("See `src/old.py` for details.\n", encoding="utf-8")

    files_meta = {"src/new/old.py": {"lines": 1, "sha256": "abc"}}
    res = scanner.audit_agent_docs_and_hygiene(proj, sync_workflows=False, dry_run=True, files_meta=files_meta)

    assert any("src/old.py" in m and "src/new/old.py" in m for m in res["doc_drift_missing"])
    assert any(
        s.get("missing") == "src/old.py" and s.get("suggestion") == "src/new/old.py"
        for s in res["doc_drift_suggestions"]
    )


# ---------------------------------------------------------------------------
# 5. Offload symlink safety
# ---------------------------------------------------------------------------

def test_cargo_symlink_offload_allows_registry_cache_blocks_sanctuaries(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    offload_cargo = tmp_path / "offload" / ".cargo"
    cache_dir = offload_cargo / "registry" / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "crate.crate").write_bytes(b"z" * 4096)
    (fake_home / ".cargo").symlink_to(offload_cargo)

    mesa_dir = fake_home / ".cache" / "mesa_shader_cache"
    mesa_dir.mkdir(parents=True)
    gemini_ag = fake_home / ".gemini" / "antigravity"
    gemini_ag.mkdir(parents=True)

    with (
        mock.patch.object(cleaner, "HOME", fake_home),
        mock.patch.object(
            cleaner,
            "_TOP_USER_ROOTS",
            tuple(fake_home / name for name in ("Documents", "Desktop", "Downloads", "Pictures", "Videos", "Music")),
        ),
        mock.patch.object(
            cleaner,
            "_STATIC_PROTECTED_TREES",
            (
                fake_home / ".ssh",
                fake_home / ".gnupg",
                fake_home / ".gemini",
                fake_home / ".cargo" / "bin",
            ),
        ),
    ):
        cargo_cache_path = fake_home / ".cargo" / "registry" / "cache"
        assert cleaner.is_sanctuary_path(cargo_cache_path) is False
        assert cleaner.is_sanctuary_path(mesa_dir) is True
        assert cleaner.is_sanctuary_path(gemini_ag) is True
        items = cleaner._scan_safe_rust([], [])
        assert any(it.id == "safe:cargo_registry_cache" for it in items)


# ---------------------------------------------------------------------------
# 6. Table formatting & Health Breakdown
# ---------------------------------------------------------------------------

def test_table_formatting_separation_and_separator_width(capsys: pytest.CaptureFixture[str]) -> None:
    toolchain_data = {
        "graphify_ok": True,
        "graphify_version": "0.9.133",
        "agy_fast_ok": True,
        "agy_fast_version": "0.4.1",
        "skills_count": 10,
        "untracked_skills": [],
        "important_dirs": [
            {
                "path": "~/.gemini/antigravity",
                "status": "OK",
                "in_path": None,
                "entries": 42,
                "size_mb": 1680.6,
                "warnings": [],
            }
        ],
        "skill_packs": {},
        "binaries": {},
    }

    with mock.patch("shutil.get_terminal_size", return_value=mock.Mock(columns=108, lines=30)):
        reports.print_summary(
            [],
            toolchain_data,
            100,
            0.1,
            dry_run=True,
            forensic=False,
            deep_hash=False,
            audit_tools=True,
        )

    out = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
    lines = out.splitlines()
    hdr_idx = next(i for i, ln in enumerate(lines) if "DOSSIER CRITIQUE" in ln and "NOTES" in ln)
    sep_line = lines[hdr_idx + 1]
    row_line = lines[hdr_idx + 2]

    assert set(sep_line) == {"─"}
    assert len(sep_line) == 108
    assert re.search(r"1680\.6 MiB\s+RAS", row_line), f"Expected whitespace between size and NOTES: {row_line!r}"
    assert "TAILLE" in lines[hdr_idx] and re.search(r"TAILLE\s+NOTES", lines[hdr_idx])


def test_health_breakdown_sum_matches_final_score() -> None:
    tc_data = {
        "graphify_ok": False,
        "important_dirs": [
            {"label": "mcp", "path": "~/.gemini/mcp_config.json", "status": "MISSING", "warnings": ["missing"]},
            {"label": "skills", "path": "~/.gemini/skills", "status": "WARN", "warnings": ["broken symlink"]},
        ],
    }
    proj_results = [
        {"name": "Alpha", "warnings": ["w1", "w2"], "stealth_modified_count": 1, "doc_drift_count": 2},
        {"name": "Beta", "warnings": ["w1", "w2", "w3", "w4"], "stealth_modified_count": 0, "doc_drift_count": 0},
    ]

    score_tc, breakdown = toolchain.compute_health_breakdown(tc_data, results=proj_results)
    expected_from_bd = max(0, min(100, 100 + sum(int(item["delta"]) for item in breakdown)))
    score_reports = reports.compute_workspace_health_score(proj_results, tc_data)

    assert score_tc == expected_from_bd
    assert score_tc == score_reports


# ---------------------------------------------------------------------------
# 7. --diff-last & HTML Dashboard v4.2
# ---------------------------------------------------------------------------

def test_compute_run_delta_accuracy() -> None:
    prev = {
        "generated_at": "2026-12-27T10:00:00+00:00",
        "health_score": 80,
        "projects": [
            {
                "name": "Alpha",
                "warnings": ["old warn"],
                "doc_drift_count": 2,
                "doc_drift_missing": ["a.md -> src/old.py"],
                "graph": {"nodes": 100, "edges": 200},
            }
        ],
        "toolchain": {
            "storage_breakdown": {
                "gemini": {"total_mb": 1000.0},
                "cargo": {"total_mb": 500.5},
            }
        },
    }
    cur = {
        "generated_at": "2026-12-28T10:00:00+00:00",
        "health_score": 92,
        "projects": [
            {
                "name": "Alpha",
                "warnings": ["new warn"],
                "doc_drift_count": 1,
                "doc_drift_missing": ["a.md -> src/moved.py"],
                "graph": {"nodes": 120, "edges": 240},
            },
            {
                "name": "Beta",
                "warnings": [],
                "doc_drift_count": 0,
                "doc_drift_missing": [],
                "graph": {"nodes": 30, "edges": 40},
            },
        ],
        "toolchain": {
            "storage_breakdown": {
                "gemini": {"total_mb": 850.0},
                "cargo": {"total_mb": 600.0},
            }
        },
    }

    d = reports.compute_run_delta(prev, cur)
    assert d["health_delta"] == 12
    assert d["warnings_new"] == ["Alpha: new warn"]
    assert d["warnings_resolved"] == ["Alpha: old warn"]
    assert d["drift_delta"] == -1
    assert d["projects_added"] == ["Beta"]
    assert d["projects_removed"] == []
    assert d["nodes_delta"] == 50
    assert d["edges_delta"] == 80
    assert d["gemini_mb_delta"] == -150.0
    assert d["cargo_mb_delta"] == 99.5

    badge = reports.format_delta_badge(d)
    assert "92/100 (+12)" in badge
    assert "Drift 1 (-1)" in badge


def test_html_dashboard_v42_escapes_xss_offline_filters_and_copy_prompt(tmp_path: Path) -> None:
    out_html = tmp_path / "dashboard.html"
    xss = "<script>alert('xss')</script>"
    results = [
        {
            "name": f"Proj {xss}",
            "path": f"/tmp/{xss}",
            "code_files": 10,
            "graph": {"nodes": 5, "edges": 6, "cycles": 0},
            "ui_score": 88,
            "doc_drift_count": 1,
            "doc_drift_missing": [f"doc.md -> {xss}"],
            "warnings": [f"warn {xss}"],
            "security": {"scanned": True, "findings_count": 0, "findings": []},
            "advisor": {
                "model_routing": "DIRECT (Helium Med)",
                "priority_actions": [{"tag": f"Tag {xss}"}],
            },
        }
    ]
    toolchain_data = {
        "skills_count": 5,
        "untracked_skills": [],
        "mcp_audit": {
            "status": "OK",
            "servers": [{"name": f"srv-{xss}", "transport": "http", "status": "OK", "disabled": False}],
            "empty_configs": [],
            "invalid_configs": [],
            "missing_commands": [],
        },
        "storage_breakdown": {},
        "security_summary": {"dlp_findings_total": 0},
    }

    written = reports.write_html_dashboard(results, toolchain_data, 90, out_path=out_html, dry_run=False)
    assert written == out_html
    content = out_html.read_text(encoding="utf-8")

    # Strict XSS escaping
    assert xss not in content
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content

    # Zero external CDN / http(s) URLs (author profile link excepted)
    sanitized = content.replace("https://github.com/Utaku08", "").replace("https://github.com/", "")
    assert not re.search(r"https?://", sanitized, re.I)
    checker = _HTMLValidityChecker()
    checker.feed(content)
    assert [u for u in checker.external_urls if u != "https://github.com/Utaku08"] == []

    # Filter controls & copy-prompt handler
    assert 'aria-label="Project filters"' in content
    assert "Copy Antigravity Prompt" in content
    assert "navigator.clipboard" in content
