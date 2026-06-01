Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $repoRoot ".tools\\python38-win32\\python.exe"
$appScript = Join-Path $PSScriptRoot "desktop_app.py"
$iconPath = Join-Path $PSScriptRoot "assets\\desktop_icon.ico"
$distDir = Join-Path $repoRoot "dist_win7"
$buildDir = Join-Path $repoRoot "build_win7"
$desktopFolder = Join-Path ([Environment]::GetFolderPath("Desktop")) "Cyber Vis Desktop Win7 Portable"
$desktopExe = Join-Path $desktopFolder "Cyber Vis Desktop Win7.exe"

if (-not (Test-Path $pythonExe)) {
    throw "Python 3.8 win32 not found: $pythonExe"
}

if (-not (Test-Path $iconPath)) {
    throw "Desktop icon not found: $iconPath"
}

Remove-Item $distDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $buildDir -Recurse -Force -ErrorAction SilentlyContinue

& $pythonExe -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --exclude-module PyQt6 `
    --exclude-module PySide2 `
    --exclude-module PySide6 `
    --name "Cyber Vis Desktop Win7" `
    --icon $iconPath `
    --distpath $distDir `
    --workpath $buildDir `
    --specpath $buildDir `
    --add-data "$PSScriptRoot\\assets;assets" `
    $appScript

$builtExe = Join-Path $distDir "Cyber Vis Desktop Win7.exe"
if (-not (Test-Path $builtExe)) {
    throw "Build output not found: $builtExe"
}

New-Item -ItemType Directory -Force -Path $desktopFolder | Out-Null
Copy-Item $builtExe $desktopExe -Force

$readmePath = Join-Path $desktopFolder "README.txt"
$readmeWriter = Join-Path $buildDir "write_win7_readme.py"
@'
from pathlib import Path
import sys

text = (
    "Cyber Vis Desktop Win7\\n\\n"
    "\\u042d\\u0442\\u0430 \\u0441\\u0431\\u043e\\u0440\\u043a\\u0430 \\u043f\\u043e\\u0434\\u0433\\u043e\\u0442\\u043e\\u0432\\u043b\\u0435\\u043d\\u0430 "
    "\\u043f\\u043e\\u0434 \\u0431\\u043e\\u043b\\u0435\\u0435 \\u0441\\u0442\\u0430\\u0440\\u0443\\u044e \\u0441\\u0440\\u0435\\u0434\\u0443 Windows, "
    "\\u0432\\u043a\\u043b\\u044e\\u0447\\u0430\\u044f Windows 7.\\n\\n"
    "\\u0422\\u0440\\u0435\\u0431\\u043e\\u0432\\u0430\\u043d\\u0438\\u044f:\\n"
    "- Windows 7/8/10/11\\n"
    "- \\u0434\\u043e\\u0441\\u0442\\u0443\\u043f \\u043a https://api.cybattack.ru\\n\\n"
    "\\u0423\\u0447\\u0435\\u0442\\u043d\\u044b\\u0435 \\u0437\\u0430\\u043f\\u0438\\u0441\\u0438 \\u0434\\u043b\\u044f \\u0434\\u0435\\u043c\\u043e\\u043d\\u0441\\u0442\\u0440\\u0430\\u0446\\u0438\\u0438:\\n"
    "- ilya / 1111\\n"
    "- admin / admin123\\n"
    "- test / test123\\n"
    "- user / password\\n"
    "- operator / operator123\\n"
    "- analyst / analyst123\\n\\n"
    "\\u041f\\u0440\\u0438\\u043c\\u0435\\u0447\\u0430\\u043d\\u0438\\u0435:\\n"
    "\\u0421\\u0431\\u043e\\u0440\\u043a\\u0430 \\u043f\\u043e\\u0434\\u0433\\u043e\\u0442\\u043e\\u0432\\u043b\\u0435\\u043d\\u0430 \\u043d\\u0430 Python 3.8 (win32) \\u0438 PyQt5.\\n"
    "\\u0414\\u043b\\u044f \\u043e\\u043a\\u043e\\u043d\\u0447\\u0430\\u0442\\u0435\\u043b\\u044c\\u043d\\u043e\\u0439 \\u0433\\u0430\\u0440\\u0430\\u043d\\u0442\\u0438\\u0438 "
    "\\u0441\\u043e\\u0432\\u043c\\u0435\\u0441\\u0442\\u0438\\u043c\\u043e\\u0441\\u0442\\u0438 \\u0436\\u0435\\u043b\\u0430\\u0442\\u0435\\u043b\\u044c\\u043d\\u043e "
    "\\u043f\\u0440\\u043e\\u0442\\u0435\\u0441\\u0442\\u0438\\u0440\\u043e\\u0432\\u0430\\u0442\\u044c \\u0438\\u043c\\u0435\\u043d\\u043d\\u043e \\u043d\\u0430 "
    "\\u0446\\u0435\\u043b\\u0435\\u0432\\u043e\\u0439 Windows 7.\\n"
)

Path(sys.argv[1]).write_text(text, encoding="cp1251")
'@ | Set-Content -Path $readmeWriter -Encoding ASCII

& $pythonExe $readmeWriter $readmePath

Write-Host "Win7 build copied to: $desktopExe"
