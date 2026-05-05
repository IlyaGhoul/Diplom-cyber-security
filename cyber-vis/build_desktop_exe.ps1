Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $repoRoot ".tools\\python312\\python.exe"
$appScript = Join-Path $PSScriptRoot "desktop_app.py"
$iconPath = Join-Path $PSScriptRoot "assets\\desktop_icon.ico"
$desktopExe = Join-Path ([Environment]::GetFolderPath("Desktop")) "Cyber Vis Desktop.exe"

if (-not (Test-Path $pythonExe)) {
    throw "Python interpreter not found: $pythonExe"
}

if (-not (Test-Path $iconPath)) {
    throw "Desktop icon not found: $iconPath"
}

& $pythonExe -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name "Cyber Vis Desktop" `
    --icon $iconPath `
    --add-data "$PSScriptRoot\\assets;assets" `
    $appScript

$builtExe = Join-Path $repoRoot "dist\\Cyber Vis Desktop.exe"
if (-not (Test-Path $builtExe)) {
    throw "Build output not found: $builtExe"
}

Copy-Item $builtExe $desktopExe -Force
Write-Host "Desktop build copied to: $desktopExe"
