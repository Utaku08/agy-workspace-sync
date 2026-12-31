"""Cross-platform v6.0.0 verification suite (POSIX & mocked Windows)."""
from __future__ import annotations

import ast
from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import sys
import zipfile

import pytest

from agy_sync import (
    cleaner,
    config,
    platform_compat,
    radar,
    security,
    updater,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
AGY_SYNC_DIR = REPO_ROOT / "agy_sync"
ENTRY_SCRIPT = REPO_ROOT / "agy_workspace_sync.py"
WIN_SCRIPTS_DIR = REPO_ROOT / "scripts" / "windows"

_POSIX_ONLY_MODS = frozenset({"fcntl", "termios", "tty"})


def _iter_source_files() -> list[Path]:
    return [ENTRY_SCRIPT, *sorted(AGY_SYNC_DIR.glob("*.py"))]


def _collect_top_level_unconditional_imports(tree: ast.Module) -> list[str]:
    found: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in _POSIX_ONLY_MODS:
                    found.append(root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in _POSIX_ONLY_MODS:
                found.append(root)
    return found


def test_zero_unconditional_posix_only_imports() -> None:
    """fcntl, termios, tty must NEVER be imported unconditionally at module top level."""
    violations: list[str] = []
    for path in _iter_source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        bad = _collect_top_level_unconditional_imports(tree)
        for mod in bad:
            violations.append(f"{path.relative_to(REPO_ROOT)}: {mod}")
    assert not violations, f"Unconditional POSIX-only imports found: {violations}"


def test_strict_dag_zero_import_cycles() -> None:
    """platform_compat has 0 internal agy_sync imports; entire package has 0 circular imports."""
    graph: dict[str, set[str]] = {}
    for py_file in sorted(AGY_SYNC_DIR.glob("*.py")):
        mod_name = py_file.stem
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level == 1 and node.module is None:
                    raise AssertionError(
                        f"Forbidden package-level 'from . import ...' in {py_file.name}"
                    )
                if node.level == 1 and node.module:
                    deps.add(node.module.split(".", 1)[0])
                elif node.level == 0 and node.module and node.module.startswith("agy_sync."):
                    deps.add(node.module.split(".", 2)[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("agy_sync."):
                        deps.add(alias.name.split(".", 2)[1])
        graph[mod_name] = deps

    # platform_compat must be a strict stdlib leaf
    assert graph.get("platform_compat") == set(), (
        f"platform_compat must have 0 internal imports, got: {graph.get('platform_compat')}"
    )

    # DFS cycle detection
    visiting: set[str] = set()
    visited: set[str] = set()
    cycles: list[list[str]] = []

    def dfs(node: str, stack: list[str]) -> None:
        if node in visiting:
            idx = stack.index(node)
            cycles.append(stack[idx:] + [node])
            return
        if node in visited:
            return
        visiting.add(node)
        for dep in graph.get(node, ()):
            if dep in graph:
                dfs(dep, stack + [dep])
        visiting.remove(node)
        visited.add(node)

    for node in sorted(graph):
        dfs(node, [node])

    assert not cycles, f"Circular imports detected: {cycles}"


def test_portable_mode_and_windows_app_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Portable mode routes inside .agy-portable; Windows mode routes to %APPDATA%/%LOCALAPPDATA%."""
    cfg_dir, cache_dir, bin_dir = platform_compat.resolve_app_dirs(tmp_path, portable=True)
    portable_root = tmp_path / ".agy-portable"
    assert cfg_dir == portable_root / "config"
    assert cache_dir == portable_root / "cache"
    assert bin_dir == portable_root / "bin"

    # Standard Windows mode
    appdata = tmp_path / "AppData" / "Roaming"
    localappdata = tmp_path / "AppData" / "Local"
    monkeypatch.setattr(platform_compat, "IS_WINDOWS", True)
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("LOCALAPPDATA", str(localappdata))
    w_cfg, w_cache, _w_bin = platform_compat.resolve_app_dirs(tmp_path, portable=False)
    assert w_cfg == appdata / "agy-workspace-sync"
    assert w_cache == localappdata / "agy-workspace-sync" / "cache"


def test_windows_cleaner_sanctuary_and_tasklist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Mocked Windows sanctuary blocks system/GPU/config/debug deps; parses tasklist CSV."""
    monkeypatch.setattr(cleaner, "IS_WINDOWS", True)
    monkeypatch.setattr(cleaner, "HOME", tmp_path)
    local_app = tmp_path / "AppData" / "Local"
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    # Sanctuary checks
    assert cleaner.is_sanctuary_path(Path(r"C:\Windows\System32"))
    assert cleaner.is_sanctuary_path(local_app / "NVIDIA" / "DXCache")
    assert cleaner.is_sanctuary_path(tmp_path / ".gemini" / "config")
    assert cleaner.is_sanctuary_path(tmp_path / ".context-mode" / "db")
    assert cleaner.is_sanctuary_path(tmp_path / "proj" / "target" / "debug" / "deps")

    # Mock tasklist /FO CSV /NH
    csv_out = (
        '"Code.exe","1234","Console","1","100,000 K"\n'
        '"firefox.exe","5678","Console","1","250,000 K"\n'
        '"INFO: No tasks are running"\n'
    )
    monkeypatch.setattr(
        cleaner,
        "run_cmd_platform",
        lambda cmd, timeout_s=10.0: (0, csv_out, ""),
    )
    names, tokens, ok = cleaner._get_running_processes()
    assert ok is True
    assert "code.exe" in names and "code" in names
    assert "firefox.exe" in names and "firefox" in names
    assert "code.exe" in tokens


def test_windows_zip_extractor_and_link_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Bounded _extract_binaries_from_zip blocks traversal & extracts clean binaries; link_or_copy_dir falls back."""
    good_zip = tmp_path / "tools.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("bin/rg.exe", b"RG_BIN")
        zf.writestr("fd.exe", b"FD_BIN")
        zf.writestr("uv.exe", b"UV_BIN")
    extracted = updater._extract_binaries_from_zip(good_zip, {"rg.exe", "fd.exe", "uv.exe"})
    assert extracted == {"rg.exe": b"RG_BIN", "fd.exe": b"FD_BIN", "uv.exe": b"UV_BIN"}

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../evil.exe", b"BAD")
    with pytest.raises(ValueError):
        updater._extract_binaries_from_zip(evil_zip, {"evil.exe"})

    # link_or_copy_dir fallback when symlink_to raises OSError (WinError 1314)
    src = tmp_path / "src_dir"
    dst = tmp_path / "dst_dir"
    src.mkdir()
    (src / "SKILL.md").write_text("# skill\n", encoding="utf-8")

    def fail_symlink(src_p: Path, dst_p: Path, target_is_directory: bool = False) -> None:
        raise OSError(1314, "A required privilege is not held by the client")

    monkeypatch.setattr(os, "symlink", fail_symlink)
    monkeypatch.setattr(platform_compat, "IS_WINDOWS", False)
    mode = platform_compat.link_or_copy_dir(src, dst)
    assert mode == "copy"
    assert (dst / "SKILL.md").read_text(encoding="utf-8") == "# skill\n"


def test_windows_radar_os_penalty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mocked Windows radar penalizes Linux-only repos and does not penalize Windows-friendly repos."""
    monkeypatch.setattr(radar, "IS_WINDOWS", True)
    now = datetime.now(timezone.utc)
    base = {
        "stargazers_count": 500,
        "pushed_at": now.isoformat().replace("+00:00", "Z"),
        "license": {"spdx_id": "MIT"},
        "topics": ["cli", "python"],
    }
    linux_only = radar._score_and_normalize_item(
        {**base, "full_name": "acme/linux-tool", "description": "Linux only tool for systemd"},
        query_ids={"q1"},
        stack_set={"python", "windows"},
        now_dt=now,
    )
    win_ok = radar._score_and_normalize_item(
        {**base, "full_name": "acme/cross-tool", "description": "Cross-platform Windows and Linux tool"},
        query_ids={"q1"},
        stack_set={"python", "windows"},
        now_dt=now,
    )
    assert linux_only is not None and win_ok is not None
    assert win_ok["relevance_score"] > linux_only["relevance_score"]
    assert win_ok["relevance_score"] - linux_only["relevance_score"] >= 30


def test_windows_store_stub_and_dlp_perms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """is_windows_store_stub filters WindowsApps; Windows DLP skips false-positive 0o077 warnings."""
    assert platform_compat.is_windows_store_stub(
        r"C:\Users\dev\AppData\Local\Microsoft\WindowsApps\python3.exe"
    )
    assert not platform_compat.is_windows_store_stub(r"C:\Python312\python.exe")

    monkeypatch.setattr(security, "IS_WINDOWS", True)
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    st = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 10, 0, 0, 0))
    assert security.check_sensitive_file_perms(".env", ".env", st) is None


def test_windows_scripts_hygiene() -> None:
    """Windows scripts exist, are non-empty, valid UTF-8, and contain no hardcoded /home/<user> paths."""
    import re
    expected = ("agy-sync.cmd", "agy-sync-desktop.cmd", "install-windows.ps1")
    for name in expected:
        p = WIN_SCRIPTS_DIR / name
        assert p.is_file(), f"Missing {p}"
        text = p.read_text(encoding="utf-8")
        assert text.strip(), f"Empty script: {p}"
        assert re.search(r"/home/[A-Za-z0-9_.-]+", text) is None, f"Hardcoded Linux path in {p}"


def test_agy_sync_modules_under_1600_lines() -> None:
    """Every .py module under agy_sync/ stays under 1,600 lines (MONO = 0)."""
    oversized: list[str] = []
    for py_file in sorted(AGY_SYNC_DIR.glob("*.py")):
        line_count = len(py_file.read_text(encoding="utf-8").splitlines())
        if line_count >= 1600:
            oversized.append(f"{py_file.name}: {line_count}")
    assert not oversized, f"Monolith modules >= 1600 lines: {oversized}"


def test_build_portable_zip_with_marker_and_sha256(tmp_path: Path) -> None:
    """build_portable_zip.py emits a verified portable ZIP + matching .sha256 with strict exclusions."""
    import hashlib
    import importlib.util

    packager_path = REPO_ROOT / "scripts" / "build_portable_zip.py"
    spec = importlib.util.spec_from_file_location("build_portable_zip", packager_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    rc = mod.main(["--out-dir", str(tmp_path), "--portable-marker"])
    assert rc == 0

    zips = list(tmp_path.glob("agy-workspace-sync-v*-portable.zip"))
    assert len(zips) == 1
    zip_path = zips[0]
    sha_path = tmp_path / f"{zip_path.name}.sha256"
    assert sha_path.is_file()

    expected_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_line = sha_path.read_text(encoding="utf-8").strip()
    assert sha_line == f"{expected_sha}  {zip_path.name}"

    with zipfile.ZipFile(zip_path, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())

    for required in (
        "agy_workspace_sync.py",
        "agy_sync/platform_compat.py",
        "scripts/windows/install-windows.ps1",
        ".portable",
    ):
        assert required in names, f"Missing required archive entry: {required}"

    forbidden_tokens = (".git", ".agent", "__pycache__", "graphify-out", "tests", "dist", ".agy-portable", ".pytest_cache")
    for name in names:
        parts = name.replace("\\", "/").split("/")
        assert not any(p in forbidden_tokens for p in parts), f"Forbidden directory in archive: {name}"
        assert ".bak" not in parts[-1].lower(), f"Backup file leaked into archive: {name}"


def test_build_portable_linux_pyz_and_selftest(tmp_path: Path) -> None:
    """build_portable_linux.py builds an executable .pyz + .sha256 that passes --portable --selftest."""
    import hashlib
    import importlib.util
    import subprocess
    import sys

    builder_path = REPO_ROOT / "scripts" / "build_portable_linux.py"
    spec = importlib.util.spec_from_file_location("build_portable_linux", builder_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pyz_path = tmp_path / "agy-workspace-sync.pyz"
    rc = mod.main(["--out", str(pyz_path)])
    assert rc == 0
    assert pyz_path.is_file()
    assert os.access(pyz_path, os.X_OK)

    sha_path = tmp_path / f"{pyz_path.name}.sha256"
    assert sha_path.is_file()
    expected_sha = hashlib.sha256(pyz_path.read_bytes()).hexdigest()
    assert sha_path.read_text(encoding="utf-8").strip() == f"{expected_sha}  {pyz_path.name}"

    with zipfile.ZipFile(pyz_path, "r") as zf:
        assert zf.testzip() is None

    proc = subprocess.run(
        [sys.executable, str(pyz_path), "--portable", "--selftest"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"pyz selftest failed: {proc.stdout}\n{proc.stderr}"
    assert "SELFTEST_OK" in proc.stdout


def test_build_portable_zip_with_fake_exe(tmp_path: Path) -> None:
    """build_portable_zip.py --portable-marker --include-exe embeds expected entries and passes verify_archive()."""
    import hashlib
    import importlib.util

    packager_path = REPO_ROOT / "scripts" / "build_portable_zip.py"
    spec = importlib.util.spec_from_file_location("build_portable_zip_exe", packager_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    fake_exe = tmp_path / "Agy-Workspace-Sync.exe"
    fake_exe.write_bytes(b"MZ_FAKE_EXE_PAYLOAD")
    out_dir = tmp_path / "out"

    rc = mod.main(["--out-dir", str(out_dir), "--portable-marker", "--include-exe", str(fake_exe)])
    assert rc == 0

    zips = list(out_dir.glob("agy-workspace-sync-v*-portable.zip"))
    assert len(zips) == 1
    zip_path = zips[0]
    expected_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    names = set(mod.verify_archive(zip_path, expected_sha))

    for required in (
        "Agy-Workspace-Sync.exe",
        "Lancer-Agy-Workspace-Sync.bat",
        ".portable",
        "packaging/agy-workspace-sync.spec",
        "scripts/windows/build_windows_exe.ps1",
    ):
        assert required in names, f"Missing required archive entry: {required}"


def test_packaging_artifacts_exist_and_valid_syntax() -> None:
    """Packaging spec, workflow, SVG icon, and Linux launcher scripts exist with valid syntax."""
    import ast
    import subprocess
    import xml.etree.ElementTree as ET

    spec_path = REPO_ROOT / "packaging" / "agy-workspace-sync.spec"
    wf_path = REPO_ROOT / ".github" / "workflows" / "build-portable.yml"
    svg_path = REPO_ROOT / "assets" / "agy-workspace-sync.svg"
    live_sh = REPO_ROOT / "scripts" / "linux" / "agy-sync-portable-live"
    install_sh = REPO_ROOT / "scripts" / "linux" / "install_portable_desktop.sh"

    for p in (spec_path, wf_path, svg_path, live_sh, install_sh):
        assert p.is_file(), f"Missing packaging artifact: {p}"
        assert p.read_text(encoding="utf-8").strip(), f"Empty packaging artifact: {p}"

    ast.parse(spec_path.read_text(encoding="utf-8"), filename=str(spec_path))
    ET.fromstring(svg_path.read_text(encoding="utf-8"))

    wf_text = wf_path.read_text(encoding="utf-8")
    assert "workflow_dispatch" in wf_text
    assert "build-windows" in wf_text and "build-linux" in wf_text
    assert 'cache: "pip"' not in wf_text
    assert "publish-release:" in wf_text

    import shutil
    import sys

    bash_bin: str | None = None
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            bash_bin = str(git_bash)
        else:
            cand = shutil.which("bash")
            if cand and "system32" not in cand.lower():
                bash_bin = cand
    else:
        bash_bin = shutil.which("bash")

    if bash_bin is not None:
        for sh_path in (live_sh, install_sh):
            res = subprocess.run([bash_bin, "-n", str(sh_path)], capture_output=True, text=True, check=False)
            assert res.returncode == 0, f"bash -n failed for {sh_path}: {res.stderr}"


def test_build_portable_linux_pyz_deterministic(tmp_path: Path) -> None:
    """Building the Linux .pyz twice yields the exact same SHA-256."""
    import hashlib
    import importlib.util

    builder_path = REPO_ROOT / "scripts" / "build_portable_linux.py"
    spec = importlib.util.spec_from_file_location("build_portable_linux_det", builder_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pyz_a = tmp_path / "a" / "agy-workspace-sync.pyz"
    pyz_b = tmp_path / "b" / "agy-workspace-sync.pyz"
    assert mod.main(["--out", str(pyz_a)]) == 0
    assert mod.main(["--out", str(pyz_b)]) == 0

    sha_a = hashlib.sha256(pyz_a.read_bytes()).hexdigest()
    sha_b = hashlib.sha256(pyz_b.read_bytes()).hexdigest()
    assert sha_a == sha_b


def test_pyz_portable_real_write(tmp_path: Path) -> None:
    """Running .pyz --portable --root <proj> --no-updates writes .agy-portable/{config,cache} beside the .pyz."""
    import importlib.util
    import subprocess
    import sys

    builder_path = REPO_ROOT / "scripts" / "build_portable_linux.py"
    spec = importlib.util.spec_from_file_location("build_portable_linux_rw", builder_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    bin_dir = tmp_path / "portable_bin"
    bin_dir.mkdir()
    pyz_path = bin_dir / "agy-workspace-sync.pyz"
    assert mod.main(["--out", str(pyz_path)]) == 0

    proj_dir = tmp_path / "sample_proj"
    proj_dir.mkdir()
    (proj_dir / "main.py").write_text("print('hi')\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(pyz_path), "--portable", "--root", str(proj_dir), "--no-updates"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"pyz --portable failed: {proc.stdout}\n{proc.stderr}"
    assert (bin_dir / ".agy-portable" / "config").is_dir()
    assert (bin_dir / ".agy-portable" / "cache").is_dir()


def test_build_windows_standalone_offline_mock(tmp_path: Path) -> None:
    """build_windows_standalone.py builds a verified standalone ZIP + .sha256 from a local mock embed zip."""
    import hashlib
    import importlib.util
    import zipfile

    builder_path = REPO_ROOT / "scripts" / "build_windows_standalone.py"
    spec = importlib.util.spec_from_file_location("build_windows_standalone_test", builder_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    mock_embed = tmp_path / "python-3.12.9-embed-amd64.zip"
    with zipfile.ZipFile(mock_embed, "w") as zf:
        zf.writestr("pythonw.exe", b"MZ-MOCK-PYTHONW")
        zf.writestr("python.exe", b"MZ-MOCK-PYTHON")
        zf.writestr("python312._pth", "python312.zip\r\n.\r\n#import site\r\n")
    embed_sha = hashlib.sha256(mock_embed.read_bytes()).hexdigest()

    out_zip = tmp_path / "out" / "agy-workspace-sync-windows-standalone.zip"
    rc = mod.main([
        "--embed-zip", str(mock_embed),
        "--sha256", embed_sha,
        "--cache-dir", str(tmp_path / "cache"),
        "--out", str(out_zip),
    ])
    assert rc == 0
    assert out_zip.is_file()
    sha_file = out_zip.with_name(out_zip.name + ".sha256")
    assert sha_file.is_file()
    actual_sha = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    assert sha_file.read_text(encoding="utf-8").startswith(actual_sha + "  ")

    with zipfile.ZipFile(out_zip, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        for req in (
            "runtime/pythonw.exe",
            "runtime/python312._pth",
            ".portable",
            "Lancer-Agy-Workspace-Sync.vbs",
            "Lancer-Agy-Workspace-Sync-TUI.bat",
            "agy_sync/web_lifecycle.py",
        ):
            assert req in names, f"missing {req}"
        pth_text = zf.read("runtime/python312._pth").decode("utf-8")
        pth_lines = [ln.strip() for ln in pth_text.splitlines()]
        assert ".." in pth_lines
        assert "import site" in pth_lines
        assert not any(
            ".git/" in n or ".agent/" in n or "__pycache__" in n or ".bak" in n.lower()
            for n in names
        )


def test_github_publication_kit_present() -> None:
    """Release kit docs and CI workflow exist and are non-empty."""
    required = (
        "README.md",
        "LICENSE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "docs/ARCHITECTURE.md",
        ".github/workflows/ci.yml",
    )
    for rel in required:
        p = REPO_ROOT / rel
        assert p.is_file(), f"Missing publication kit file: {rel}"
        assert p.stat().st_size > 0, f"Empty publication kit file: {rel}"


def test_is_sanctuary_path_cross_platform_under_mocked_windows() -> None:
    """Drive roots, POSIX runtime/tmp/context-mode paths stay sanctuary even when IS_WINDOWS=True."""
    from unittest import mock

    from agy_sync import cleaner_rules

    protected = (
        "/",
        "C:\\",
        "/run/user/1000/foo",
        "/tmp/rclone_vfs",
        "/data/antigravity-data/app/.context-mode",
    )
    with mock.patch.object(cleaner_rules, "IS_WINDOWS", True):
        for target in protected:
            assert cleaner_rules.is_sanctuary_path(target) is True, f"Not sanctuary under IS_WINDOWS=True: {target}"
