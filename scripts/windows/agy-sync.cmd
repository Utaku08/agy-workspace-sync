@echo off
setlocal EnableExtensions
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

rem Locate agy_workspace_sync.py relative to script dir or %LOCALAPPDATA%
set "APP_SCRIPT="
if exist "%~dp0..\..\agy_workspace_sync.py" (
    for %%I in ("%~dp0..\..\agy_workspace_sync.py") do set "APP_SCRIPT=%%~fI"
)
if not defined APP_SCRIPT if exist "%LOCALAPPDATA%\agy-workspace-sync\agy_workspace_sync.py" (
    set "APP_SCRIPT=%LOCALAPPDATA%\agy-workspace-sync\agy_workspace_sync.py"
)
if not defined APP_SCRIPT if exist "%~dp0agy_workspace_sync.py" (
    set "APP_SCRIPT=%~dp0agy_workspace_sync.py"
)
if not defined APP_SCRIPT (
    echo [ERROR] agy_workspace_sync.py not found relative to "%~dp0" or "%%LOCALAPPDATA%%\agy-workspace-sync".
    exit /b 1
)

rem Locate Python 3 (prefer py -3 launcher, skip Microsoft Store WindowsApps stub)
set "PY_CMD="
where py >nul 2>&1
if %ERRORLEVEL% equ 0 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if %ERRORLEVEL% equ 0 (
        set "PY_CMD=py -3"
    )
)

if not defined PY_CMD (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        echo "%%P" | findstr /I /C:"\Microsoft\WindowsApps\" >nul
        if errorlevel 1 (
            if not defined PY_CMD (
                "%%P" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
                if not errorlevel 1 set "PY_CMD="%%P""
            )
        )
    )
)

if not defined PY_CMD (
    echo [ERROR] Python 3.11+ not found (Microsoft Store alias stubs are ignored).
    exit /b 9009
)

%PY_CMD% "%APP_SCRIPT%" %*
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%
