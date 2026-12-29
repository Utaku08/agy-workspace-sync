@echo off
setlocal EnableExtensions
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

if "%~1"=="--_run" (
    shift
    goto :run_direct
)

set "IS_WEB=0"
for %%A in (%*) do (
    if /I "%%~A"=="--web" set "IS_WEB=1"
)
if "%IS_WEB%"=="1" goto :run_web

set "SELF=%~f0"
set "SELF_PS=%SELF:'=''%"

where wt.exe >nul 2>&1
if %ERRORLEVEL% equ 0 (
    start "" wt.exe --title "Agy-Workspace-Sync" cmd.exe /c ""%SELF%" --_run %*"
    exit /b 0
)

where pwsh.exe >nul 2>&1
if %ERRORLEVEL% equ 0 (
    start "Agy-Workspace-Sync" pwsh.exe -NoLogo -NoProfile -Command "& { & '%SELF_PS%' --_run %*; exit $LASTEXITCODE }"
    exit /b 0
)

where powershell.exe >nul 2>&1
if %ERRORLEVEL% equ 0 (
    start "Agy-Workspace-Sync" powershell.exe -NoLogo -NoProfile -Command "& { & '%SELF_PS%' --_run %*; exit $LASTEXITCODE }"
    exit /b 0
)

:run_web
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

if defined APP_SCRIPT (
    where pyw >nul 2>&1
    if %ERRORLEVEL% equ 0 (
        py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
        if %ERRORLEVEL% equ 0 (
            start "" /B pyw -3 "%APP_SCRIPT%" %*
            endlocal & exit /b 0
        )
    )
    for /f "delims=" %%P in ('where pythonw 2^>nul') do (
        echo "%%P" | findstr /I /C:"\Microsoft\WindowsApps\" >nul
        if errorlevel 1 (
            start "" /B "%%P" "%APP_SCRIPT%" %*
            endlocal & exit /b 0
        )
    )
)

set "SHIM="
if exist "%~dp0agy-sync.cmd" set "SHIM=%~dp0agy-sync.cmd"
if not defined SHIM if exist "%USERPROFILE%\.local\bin\agy-sync.cmd" set "SHIM=%USERPROFILE%\.local\bin\agy-sync.cmd"
if not defined SHIM (
    echo [ERROR] agy-sync.cmd not found next to "%~dp0" or in "%USERPROFILE%\.local\bin".
    pause
    endlocal & exit /b 1
)
start "" /B cmd.exe /c ""%SHIM%" %*"
endlocal & exit /b 0

:run_direct
set "SHIM="
if exist "%~dp0agy-sync.cmd" set "SHIM=%~dp0agy-sync.cmd"
if not defined SHIM if exist "%USERPROFILE%\.local\bin\agy-sync.cmd" set "SHIM=%USERPROFILE%\.local\bin\agy-sync.cmd"

if not defined SHIM (
    echo [ERROR] agy-sync.cmd not found next to "%~dp0" or in "%USERPROFILE%\.local\bin".
    pause
    exit /b 1
)

if "%~1"=="" (
    call "%SHIM%" --menu
) else (
    call "%SHIM%" %*
)
set "EXIT_CODE=%ERRORLEVEL%"
if %EXIT_CODE% neq 0 (
    echo.
    echo [ERROR] Agy-Workspace-Sync exited with code %EXIT_CODE%.
    pause
)
endlocal & exit /b %EXIT_CODE%
