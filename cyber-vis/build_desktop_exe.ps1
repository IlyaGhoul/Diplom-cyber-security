Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$appScript = Join-Path $PSScriptRoot "desktop_app.py"
$iconPath = Join-Path $PSScriptRoot "assets\\desktop_icon.ico"
$desktopExe = Join-Path ([Environment]::GetFolderPath("Desktop")) "Cyber Vis Desktop.exe"

function Get-AvailablePython {
    $candidates = @(
        (Join-Path $repoRoot ".tools\\python312\\python.exe"),
        "C:\\Users\\user\\AppData\\Local\\Programs\\Python\\Python311\\python.exe",
        "C:\\Users\\user\\AppData\\Local\\Programs\\Python\\Python312\\python.exe",
        "C:\\Users\\user\\AppData\\Local\\Programs\\Python\\Python313\\python.exe"
    )

    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }

    return $null
}

$pythonExe = Get-AvailablePython
if (-not $pythonExe) {
    throw "Python interpreter not found. Checked bundled and common local Python paths."
}

if (-not (Test-Path $iconPath)) {
    throw "Desktop icon not found: $iconPath"
}

& $pythonExe -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --exclude-module PyQt5 `
    --exclude-module PySide2 `
    --exclude-module PySide6 `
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
