$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$outputPath = Join-Path $PSScriptRoot "Cyber_Vis_full_listing.txt"

$files = @(
    @{ Path = "app.py"; Role = "Backend entry point."; Notes = @("Bootstrap module for FastAPI export.", "Used by Docker and uvicorn as the top-level application module.") }
    @{ Path = "Dockerfile"; Role = "Container build file."; Notes = @("Builds the backend runtime image.", "Defines how the Python service is packaged.") }
    @{ Path = "compose.yaml"; Role = "Base docker compose file."; Notes = @("Starts the core application services.") }
    @{ Path = "compose.caddy.yaml"; Role = "Reverse proxy compose file."; Notes = @("Adds Caddy for HTTPS, static frontend hosting and WebSocket support.") }
    @{ Path = "Caddyfile"; Role = "Caddy reverse proxy config."; Notes = @("Routes frontend pages and backend API requests.", "Keeps the public web entrypoint in sync with the backend.") }
    @{ Path = "requirements.txt"; Role = "Root dependency list."; Notes = @("Contains Python dependencies for the deployed application.") }
    @{ Path = "update_api_urls.py"; Role = "Frontend API URL sync utility."; Notes = @("Updates API and WebSocket URLs when the deployment address changes.") }
    @{ Path = "cyber-vis\server.py"; Role = "Main FastAPI server module."; Notes = @("Receives auth events and log lines, classifies them and stores them in SQLite.", "Publishes REST API, WebSocket stream, analytics and IP auto-blocking logic.") }
    @{ Path = "cyber-vis\database.py"; Role = "SQLite data access layer."; Notes = @("Creates tables and provides history, filtering, analytics and block operations.", "Stores auth events and active IP blocks.") }
    @{ Path = "cyber-vis\log_parser.py"; Role = "Security log parser."; Notes = @("Transforms raw auth log lines into structured security events.", "Used by the server when log_watcher sends a new line.") }
    @{ Path = "cyber-vis\log_watcher.py"; Role = "Auth log watcher."; Notes = @("Reads appended lines from a log file and sends them to the backend.", "Demonstrates the log -> backend -> database -> web pipeline.") }
    @{ Path = "cyber-vis\desktop_app.py"; Role = "Desktop client."; Notes = @("Sends an auth event to the server through the API.", "Provides the local login-and-password form for demonstrations.") }
    @{ Path = "cyber-vis\loginui.py"; Role = "Generated desktop UI base."; Notes = @("Contains the base PyQt UI structure which desktop_app.py extends and styles.") }
    @{ Path = "cyber-vis\build_desktop_exe.ps1"; Role = "Desktop build script."; Notes = @("Builds the Windows executable for the desktop client.") }
    @{ Path = "cyber-vis\update_api_urls.py"; Role = "Local API URL update helper."; Notes = @("Keeps frontend endpoint URLs aligned with the deployment target.") }
    @{ Path = "cyber-vis\requirements.txt"; Role = "Module dependency list."; Notes = @("Used for local Python installation outside Docker.") }
    @{ Path = "cyber-vis\pyproject.toml"; Role = "Python project metadata."; Notes = @("Describes package settings and dependency configuration.") }
    @{ Path = "cyber-vis\src\cyber_vis\__init__.py"; Role = "Package marker."; Notes = @("Defines the nested Python package namespace.") }
    @{ Path = "cyber-vis\src\cyber_vis\app\scripts\websocket_client.py"; Role = "WebSocket helper client."; Notes = @("Used as an auxiliary script for WebSocket testing.") }
    @{ Path = "cyber-vis\src\cyber_vis\app\scripts\loginui.ui"; Role = "Qt Designer source UI."; Notes = @("XML UI source used to build the desktop form.") }
    @{ Path = "cyber-vis\tests\test_theory_alignment.py"; Role = "Automated tests."; Notes = @("Checks parsing, classification, filtering and API flow.", "Supports validation of the current auth-only version.") }
    @{ Path = "cyber-vis\tests\__init__.py"; Role = "Tests package marker."; Notes = @("Supports Python imports inside the test package.") }
    @{ Path = "cybattack-main\index.html"; Role = "Overview page."; Notes = @("Shows the system overview and entry links to key sections.") }
    @{ Path = "cybattack-main\summary.js"; Role = "Overview page logic."; Notes = @("Loads overview data and runs the visual effects on the landing page.") }
    @{ Path = "cybattack-main\monitor.html"; Role = "Operational monitoring page."; Notes = @("Defines the page structure for counters, archive, live feed and blocked IPs.") }
    @{ Path = "cybattack-main\app.js"; Role = "Operational panel logic."; Notes = @("Works with REST API and WebSocket to render events, filters, archive and blocks.") }
    @{ Path = "cybattack-main\analytics.html"; Role = "Analytics page."; Notes = @("Defines charts and summary blocks for the analytics section.") }
    @{ Path = "cybattack-main\analytics.js"; Role = "Analytics logic."; Notes = @("Builds charts, refreshes summary data and updates analytics in real time.") }
    @{ Path = "cybattack-main\detail.html"; Role = "Detail page."; Notes = @("Provides a page for more detailed event and stream views.") }
    @{ Path = "cybattack-main\detail.js"; Role = "Detail page logic."; Notes = @("Loads extra event data and renders deeper technical views.") }
    @{ Path = "cybattack-main\system.html"; Role = "Architecture page."; Notes = @("Explains how the backend, database and frontend cooperate.") }
    @{ Path = "cybattack-main\project.html"; Role = "Project description page."; Notes = @("Contains descriptive information about the Cyber Vis project.") }
    @{ Path = "cybattack-main\styles.css"; Role = "Main frontend stylesheet."; Notes = @("Controls the visual appearance of all web pages.") }
    @{ Path = "cybattack-main\favicon.svg"; Role = "Frontend icon asset."; Notes = @("Provides the site icon shown by the browser.") }
)

function Read-SourceText {
    param([string]$Path)

    try {
        return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    }
    catch {
        return Get-Content -Path $Path -Raw
    }
}

function Normalize-ListingText {
    param([string]$Text)

    $normalized = $Text -replace "`r`n", "`n"
    $normalized = $normalized -replace "`r", "`n"
    $normalized = $normalized -replace "`t", "    "

    $lines = $normalized -split "`n", -1
    $result = New-Object System.Collections.Generic.List[string]
    $previousWasEmpty = $false

    foreach ($line in $lines) {
        $cleanLine = $line -replace "[ \t]+$", ""
        $isEmpty = [string]::IsNullOrWhiteSpace($cleanLine)

        if ($isEmpty) {
            if (-not $previousWasEmpty) {
                [void]$result.Add("")
            }
            $previousWasEmpty = $true
            continue
        }

        [void]$result.Add($cleanLine)
        $previousWasEmpty = $false
    }

    return ($result -join "`r`n").TrimEnd()
}

function Append-Line {
    param(
        [System.Text.StringBuilder]$Builder,
        [string]$Text = ""
    )

    [void]$Builder.AppendLine($Text)
}

$builder = New-Object System.Text.StringBuilder

Append-Line $builder "CYBER VIS - FULL PROGRAM LISTING"
Append-Line $builder "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Append-Line $builder "Listing formatting was tightened: repeated blank lines and trailing spaces were removed."
Append-Line $builder "The working source code was not edited; extra comments were added only around file sections in this listing."
Append-Line $builder "Total files included: $($files.Count)"
Append-Line $builder ""
Append-Line $builder "TABLE OF CONTENTS:"

$index = 1
foreach ($file in $files) {
    Append-Line $builder ("{0,2}. {1}" -f $index, $file.Path)
    $index += 1
}

Append-Line $builder ""
Append-Line $builder ("=" * 120)
Append-Line $builder ""

foreach ($file in $files) {
    $absolutePath = Join-Path $repoRoot $file.Path
    if (-not (Test-Path $absolutePath)) {
        continue
    }

    $content = Normalize-ListingText (Read-SourceText $absolutePath)

    Append-Line $builder ("=" * 120)
    Append-Line $builder "FILE: $($file.Path)"
    Append-Line $builder "ROLE: $($file.Role)"
    Append-Line $builder "NOTES:"
    foreach ($note in $file.Notes) {
        Append-Line $builder "- $note"
    }
    Append-Line $builder ("-" * 120)
    Append-Line $builder $content
    Append-Line $builder ""
    Append-Line $builder ""
}

[System.IO.File]::WriteAllText($outputPath, $builder.ToString(), [System.Text.UTF8Encoding]::new($true))
Write-Output "Created: $outputPath"
