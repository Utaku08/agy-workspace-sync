<#
.SYNOPSIS
    Zero-admin Windows installer for Agy-Workspace-Sync v7.1.0.
.DESCRIPTION
    Supports -Portable (creates .portable marker and runs strictly self-contained),
    -WebShortcut (creates a Desktop shortcut launching the local M3 Web App with --web --app-window),
    or standard per-user install (%LOCALAPPDATA%\agy-workspace-sync + %USERPROFILE%\.local\bin shims,
    idempotent User PATH update, Desktop .lnk shortcuts via WScript.Shell).
#>
[CmdletBinding()]
param(
    [switch]$Portable,
    [switch]$WebShortcut
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

function Resolve-Python311 {
    $pyLauncher = Get-Command 'py' -ErrorAction SilentlyContinue
    if ($null -ne $pyLauncher) {
        try {
            & $pyLauncher.Source -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                return @{ Exe = $pyLauncher.Source; Args = @('-3') }
            }
        } catch { }
    }

    $candidates = Get-Command 'python' -All -ErrorAction SilentlyContinue
    foreach ($cand in @($candidates)) {
        if ($null -eq $cand -or [string]::IsNullOrWhiteSpace($cand.Source)) { continue }
        if ($cand.Source -match '\\Microsoft\\WindowsApps\\') { continue }
        try {
            & $cand.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" | Out-Null
            if ($LASTEXITCODE -eq 0) {
                return @{ Exe = $cand.Source; Args = @() }
            }
        } catch { }
    }

    throw "Python >= 3.11 is required (Microsoft Store WindowsApps stubs are ignored)."
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptDir '..\..')).Path
$entryScript = Join-Path $repoRoot 'agy_workspace_sync.py'
if (-not (Test-Path -LiteralPath $entryScript)) {
    throw "Cannot locate agy_workspace_sync.py at: $entryScript"
}

$python = Resolve-Python311
$verOutput = & $python.Exe @($python.Args) -c "import sys; print(sys.version.split()[0])"
Write-Host "[OK] Python $verOutput detected ($($python.Exe))" -ForegroundColor Green

if ($Portable) {
    $markerPath = Join-Path $repoRoot '.portable'
    if (-not (Test-Path -LiteralPath $markerPath)) {
        Set-Content -LiteralPath $markerPath -Value "portable=1`n" -Encoding Ascii -NoNewline
    }
    Write-Host "[OK] Portable marker ensured at: $markerPath" -ForegroundColor Cyan
    Write-Host "[INFO] Running self-test in portable mode..." -ForegroundColor Cyan
    & $python.Exe @($python.Args) $entryScript --portable --selftest
    if ($LASTEXITCODE -ne 0) {
        throw "Portable selftest failed with exit code $LASTEXITCODE."
    }
    if ($WebShortcut) {
        $desktopDir = [Environment]::GetFolderPath('Desktop')
        if (-not [string]::IsNullOrWhiteSpace($desktopDir) -and (Test-Path -LiteralPath $desktopDir)) {
            $lnkWeb = Join-Path $desktopDir 'Agy-Workspace-Sync Web.lnk'
            $wsh = New-Object -ComObject WScript.Shell
            $scWeb = $wsh.CreateShortcut($lnkWeb)
            $scWeb.TargetPath = Join-Path $scriptDir 'agy-sync-desktop.cmd'
            $scWeb.Arguments = '--portable --web --app-window'
            $scWeb.WorkingDirectory = $repoRoot
            $scWeb.WindowStyle = 7
            $scWeb.Description = 'Agy-Workspace-Sync v7.1.0 Web App (Portable)'
            $scWeb.Save()
            Write-Host "[OK] Portable Web shortcut created: $lnkWeb" -ForegroundColor Green
        }
    }
    Write-Host "[OK] Portable setup complete. Launch with: $scriptDir\agy-sync.cmd --portable --menu" -ForegroundColor Green
    exit 0
}

# Standard zero-admin per-user install
$installRoot = Join-Path $env:LOCALAPPDATA 'agy-workspace-sync'
$localBin = Join-Path $env:USERPROFILE '.local\bin'
New-Item -ItemType Directory -Force -Path $installRoot | Out-Null
New-Item -ItemType Directory -Force -Path $localBin | Out-Null

# Copy runtime payload into %LOCALAPPDATA%\agy-workspace-sync when installing from another dir
$srcResolved = (Resolve-Path $repoRoot).Path.TrimEnd('\')
$dstResolved = (Resolve-Path $installRoot).Path.TrimEnd('\')
if (-not $srcResolved.Equals($dstResolved, [System.StringComparison]::OrdinalIgnoreCase)) {
    Copy-Item -LiteralPath $entryScript -Destination (Join-Path $installRoot 'agy_workspace_sync.py') -Force
    $dstPkg = Join-Path $installRoot 'agy_sync'
    if (Test-Path -LiteralPath $dstPkg) {
        Remove-Item -LiteralPath $dstPkg -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $repoRoot 'agy_sync') -Destination $dstPkg -Recurse -Force

    $dstScripts = Join-Path $installRoot 'scripts\windows'
    New-Item -ItemType Directory -Force -Path $dstScripts | Out-Null
    Copy-Item -LiteralPath (Join-Path $scriptDir 'agy-sync.cmd') -Destination (Join-Path $dstScripts 'agy-sync.cmd') -Force
    Copy-Item -LiteralPath (Join-Path $scriptDir 'agy-sync-desktop.cmd') -Destination (Join-Path $dstScripts 'agy-sync-desktop.cmd') -Force
    Copy-Item -LiteralPath (Join-Path $scriptDir 'install-windows.ps1') -Destination (Join-Path $dstScripts 'install-windows.ps1') -Force
}

$shimCli = Join-Path $localBin 'agy-sync.cmd'
$shimDesktop = Join-Path $localBin 'agy-sync-desktop.cmd'
Copy-Item -LiteralPath (Join-Path $scriptDir 'agy-sync.cmd') -Destination $shimCli -Force
Copy-Item -LiteralPath (Join-Path $scriptDir 'agy-sync-desktop.cmd') -Destination $shimDesktop -Force
Write-Host "[OK] Installed shims to $localBin" -ForegroundColor Green

# Idempotent User PATH update (zero Admin)
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($null -eq $userPath) { $userPath = '' }
$targetNorm = $localBin.TrimEnd('\')
$parts = @($userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$alreadyPresent = $false
foreach ($part in $parts) {
    if ($part.Trim().TrimEnd('\').Equals($targetNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        $alreadyPresent = $true
        break
    }
}
if (-not $alreadyPresent) {
    $newPath = ($parts + $localBin) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    if (-not ($env:Path -split ';' | Where-Object { $_.Trim().TrimEnd('\').Equals($targetNorm, [System.StringComparison]::OrdinalIgnoreCase) })) {
        $env:Path = "$env:Path;$localBin"
    }
    Write-Host "[OK] Added $localBin to User PATH" -ForegroundColor Green
} else {
    Write-Host "[OK] $localBin already in User PATH" -ForegroundColor Cyan
}

# Create Desktop .lnk shortcut(s) via WScript.Shell
$desktopDir = [Environment]::GetFolderPath('Desktop')
if (-not [string]::IsNullOrWhiteSpace($desktopDir) -and (Test-Path -LiteralPath $desktopDir)) {
    $lnkPath = Join-Path $desktopDir 'Agy-Workspace-Sync.lnk'
    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($lnkPath)
    $shortcut.TargetPath = $shimDesktop
    $shortcut.WorkingDirectory = $env:USERPROFILE
    $shortcut.Description = 'Agy-Workspace-Sync v7.1.0 Control Center'
    $shortcut.Save()
    Write-Host "[OK] Desktop shortcut created: $lnkPath" -ForegroundColor Green

    if ($WebShortcut) {
        $lnkWeb = Join-Path $desktopDir 'Agy-Workspace-Sync Web.lnk'
        $scWeb = $wsh.CreateShortcut($lnkWeb)
        $scWeb.TargetPath = $shimDesktop
        $scWeb.Arguments = '--web --app-window'
        $scWeb.WorkingDirectory = $env:USERPROFILE
        $scWeb.WindowStyle = 7
        $scWeb.Description = 'Agy-Workspace-Sync v7.1.0 Web App'
        $scWeb.Save()
        Write-Host "[OK] Web App shortcut created: $lnkWeb" -ForegroundColor Green
    }
}

Write-Host "[INFO] Running agy-sync --selftest..." -ForegroundColor Cyan
& $shimCli --selftest
if ($LASTEXITCODE -ne 0) {
    throw "agy-sync --selftest failed with exit code $LASTEXITCODE."
}
Write-Host "[OK] Installation complete. Open a new terminal and run: agy-sync --menu" -ForegroundColor Green
