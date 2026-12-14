<#
  build_windows_native.ps1 - builds dist\LanDropNative.exe
  (native-window LanDrop: real window frame, taskbar icon, no browser chrome; no Python needed to RUN it).

  Run from anywhere on Windows:
      powershell -ExecutionPolicy Bypass -File .\scripts\build_windows_native.ps1

  What it does:
    1. Finds Python 3 (py launcher / python). If none is installed it tries "winget install Python.Python.3.12".
    2. Installs python\requirements.txt (pywebview, pystray, Pillow, cryptography, pyinstaller).
    3. Runs PyInstaller in a temp build folder and writes the result to dist\LanDropNative.exe.
    4. Verifies dist\LanDropNative.exe exists.
  The finished app uses the built-in Microsoft Edge WebView2 runtime (present on Windows 11) for its window.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PyDir    = Join-Path $RepoRoot "python"
$Entry    = Join-Path $PyDir "landrop_native.py"
$Icon     = Join-Path $RepoRoot "assets\landrop.ico"
$DistDir  = Join-Path $RepoRoot "dist"
$BuildDir = Join-Path $RepoRoot "build"

function Find-Python {
    $cands = @(
        @{ exe = "py";      args = @("-3") },
        @{ exe = "python";  args = @() },
        @{ exe = "python3"; args = @() }
    )
    foreach ($c in $cands) {
        if (-not (Get-Command $c.exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $v = (& $c.exe @($c.args) --version 2>&1 | Out-String)
            if ($LASTEXITCODE -eq 0 -and $v -match "Python 3\.(\d+)") { return $c }
        } catch { }
    }
    # Per-user install location used by winget / python.org installers
    foreach ($p in (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)) {
        return @{ exe = $p.FullName; args = @() }
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    Write-Host "Python 3 not found." -ForegroundColor Yellow
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Installing Python 3.12 with winget (per-user)..." -ForegroundColor Cyan
        winget install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
        $py = Find-Python
    }
}
if (-not $py) {
    throw "Python 3 is required to BUILD the exe. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then re-run this script."
}
$pyExe = $py.exe; $pyArgs = @($py.args)
Write-Host ("Using Python: " + (& $pyExe @pyArgs --version 2>&1)) -ForegroundColor Green

function Ensure-Pkg([string]$pkg) {
    & $pyExe @pyArgs -m pip show $pkg *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Installing $pkg ..." -ForegroundColor Cyan
        & $pyExe @pyArgs -m pip install --upgrade $pkg
        if ($LASTEXITCODE -ne 0) { throw "pip install $pkg failed" }
    } else {
        Write-Host "$pkg already installed." -ForegroundColor DarkGray
    }
}
$Req = Join-Path $PyDir "requirements.txt"
if (Test-Path $Req) {
    Write-Host "Installing requirements.txt (pywebview, pystray, Pillow, cryptography, pyinstaller) ..." -ForegroundColor Cyan
    & $pyExe @pyArgs -m pip install --upgrade -r $Req
    if ($LASTEXITCODE -ne 0) { throw "pip install -r requirements.txt failed" }
} else {
    foreach ($p in @("pywebview", "pystray", "Pillow", "cryptography", "pyinstaller")) { Ensure-Pkg $p }
}

if (-not (Test-Path $Entry)) { throw "Missing $Entry" }

$iconArgs = @()
if (Test-Path $Icon) { $iconArgs = @("--icon=$Icon") }
# tray icon image used by pystray (the app also draws one with Pillow if it is missing)
$TrayPng = Join-Path $RepoRoot "assets\landrop.png"
if (Test-Path $TrayPng) { $iconArgs += @("--add-data", "$TrayPng;.") }
$iconArgs += @("--hidden-import", "pystray._win32")

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Write-Host "Building LanDropNative.exe ..." -ForegroundColor Cyan
# equivalent to: pyinstaller --noconfirm --onefile --windowed --icon=assets\landrop.ico --name LanDropNative python\landrop_native.py
& $pyExe @pyArgs -m PyInstaller --noconfirm --onefile --windowed @iconArgs --name LanDropNative `
    --distpath $DistDir --workpath $BuildDir --specpath $BuildDir $Entry
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed (exit $LASTEXITCODE)" }

$exe = Join-Path $DistDir "LanDropNative.exe"
if (-not (Test-Path $exe)) { throw "Build finished but $exe was not created." }
$mb = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Host ""
Write-Host "SUCCESS: $exe  ($mb MB)" -ForegroundColor Green
Write-Host "Double-click it to open LanDrop in its own window. Windows Firewall: tick 'Private networks' and Allow."
Write-Host "Tip: copy dist\LanDropNative.exe to your Desktop. Use --headless for a no-window server."
