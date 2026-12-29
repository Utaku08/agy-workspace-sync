<#
.SYNOPSIS
    Zero-admin local Windows .exe builder for Agy-Workspace-Sync.
.DESCRIPTION
    Locates Python >= 3.11 (ignoring Microsoft Store WindowsApps stubs), compiles
    dist\Agy-Workspace-Sync.exe via uvx or python -m PyInstaller using
    packaging\agy-workspace-sync.spec, runs --portable --selftest, writes .sha256,
    and packages the complete portable ZIP with --portable-marker --include-exe.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

function Resolve-Python311 {
    $pyLauncher = Get-Command 'py' -ErrorAction SilentlyContinue
    if ($null -ne $pyLauncher) {
        try {
            $exe = & $pyLauncher.Source -3 -c "import sys; print(sys.executable) if sys.version_info >= (3, 11) else sys.exit(1)" 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($exe)) {
                return ($exe | Select-Object -First 1).Trim()
            }
        } catch { }
    }

    $candidates = Get-Command 'python' -All -ErrorAction SilentlyContinue
    foreach ($cand in @($candidates)) {
        if ($null -eq $cand -or [string]::IsNullOrWhiteSpace($cand.Source)) { continue }
        if ($cand.Source -match '\\Microsoft\\WindowsApps\\') { continue }
        try {
            $exe = & $cand.Source -c "import sys; print(sys.executable) if sys.version_info >= (3, 11) else sys.exit(1)" 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($exe)) {
                return ($exe | Select-Object -First 1).Trim()
            }
        } catch { }
    }

    throw "Python >= 3.11 is required (Microsoft Store WindowsApps stubs are ignored)."
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $scriptDir '..\..')).Path
$specPath = Join-Path $repoRoot 'packaging\agy-workspace-sync.spec'
$distDir = Join-Path $repoRoot 'dist'
$exePath = Join-Path $distDir 'Agy-Workspace-Sync.exe'
$shaPath = "$exePath.sha256"
$zipBuilder = Join-Path $repoRoot 'scripts\build_portable_zip.py'

if (-not (Test-Path -LiteralPath $specPath)) {
    throw "Missing PyInstaller spec: $specPath"
}
if (-not (Test-Path -LiteralPath $zipBuilder)) {
    throw "Missing portable ZIP builder: $zipBuilder"
}

$pythonExe = Resolve-Python311
$verOutput = & $pythonExe -c "import sys; print(sys.version.split()[0])"
Write-Host "[OK] Python $verOutput detected ($pythonExe)" -ForegroundColor Green

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-pyi-" + [Guid]::NewGuid().ToString('N'))

try {
    $uvx = Get-Command 'uvx' -ErrorAction SilentlyContinue
    if ($null -ne $uvx) {
        Write-Host "[INFO] Building with uvx pyinstaller..." -ForegroundColor Cyan
        & $uvx.Source --python $pythonExe --from pyinstaller pyinstaller `
            --noconfirm --clean --distpath $distDir --workpath $workDir $specPath
    } else {
        & $pythonExe -c "import PyInstaller" 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw "Neither uvx nor PyInstaller is available. Install user-scoped PyInstaller: `"$pythonExe`" -m pip install --user pyinstaller"
        }
        Write-Host "[INFO] Building with python -m PyInstaller..." -ForegroundColor Cyan
        & $pythonExe -m PyInstaller `
            --noconfirm --clean --distpath $distDir --workpath $workDir $specPath
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exePath)) {
        throw "PyInstaller build failed (exit code $LASTEXITCODE)."
    }
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[INFO] Running portable self-test on $exePath..." -ForegroundColor Cyan
& $exePath --portable --selftest
if ($LASTEXITCODE -ne 0) {
    throw "Portable selftest failed with exit code $LASTEXITCODE."
}

$hash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
$shaContent = "$hash  $(Split-Path -Leaf $exePath)`n"
$tmpSha = Join-Path $distDir (".tmp-" + [Guid]::NewGuid().ToString('N') + ".sha256")
try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($tmpSha, $shaContent, $utf8NoBom)
    Move-Item -LiteralPath $tmpSha -Destination $shaPath -Force
} finally {
    if (Test-Path -LiteralPath $tmpSha) {
        Remove-Item -LiteralPath $tmpSha -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "[OK] $exePath sha256=$hash" -ForegroundColor Green
Write-Host "[OK] $shaPath" -ForegroundColor Green

Write-Host "[INFO] Packaging portable Windows ZIP..." -ForegroundColor Cyan
& $pythonExe $zipBuilder --portable-marker --include-exe $exePath --out-dir $distDir
if ($LASTEXITCODE -ne 0) {
    throw "build_portable_zip.py failed with exit code $LASTEXITCODE."
}
