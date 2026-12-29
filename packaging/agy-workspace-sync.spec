# -*- mode: python ; coding: utf-8 -*-
"""Deterministic PyInstaller --onefile spec for Agy-Workspace-Sync."""
from pathlib import Path

SPEC_ROOT = Path(SPECPATH).resolve().parent
REPO_ROOT = SPEC_ROOT

HIDDEN_IMPORTS = ["agy_sync"] + sorted(
    f"agy_sync.{p.stem}"
    for p in (SPEC_ROOT / "agy_sync").glob("*.py")
    if p.stem != "__init__"
)

a = Analysis(
    [str(REPO_ROOT / "agy_workspace_sync.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "pytest", "tests"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Agy-Workspace-Sync",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
