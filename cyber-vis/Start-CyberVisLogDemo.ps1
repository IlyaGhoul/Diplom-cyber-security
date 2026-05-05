param(
    [ValidateSet("linux-auth", "nginx-access")]
    [string]$Scenario = "nginx-access",
    [string]$ApiBase = "http://127.0.0.1:8000",
    [int]$DelayMs = 900,
    [switch]$NoReplay,
    [switch]$ShowWatcherWindow
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$runtimeDir = Join-Path $scriptDir ".runtime\\demo"
$demoDir = Join-Path $scriptDir "demo_logs"

$pythonCandidates = @(
    (Join-Path $repoRoot ".tools\\python312\\python.exe"),
    "python"
)

$pythonExe = $null
foreach ($candidate in $pythonCandidates) {
    if ($candidate -eq "python") {
        $pythonExe = $candidate
        break
    }
    if (Test-Path $candidate) {
        $pythonExe = $candidate
        break
    }
}

if (-not $pythonExe) {
    throw "Python interpreter not found."
}

$scenarioMap = @{
    "linux-auth" = @{
        SourceLog = Join-Path $demoDir "linux_auth_demo.log"
        LiveLog = Join-Path $runtimeDir "linux_auth_live.log"
        StateFile = Join-Path $runtimeDir "linux_auth_state.json"
        LogSource = "linux_auth"
        ServiceName = "sshd"
        SourceHost = "demo-linux"
    }
    "nginx-access" = @{
        SourceLog = Join-Path $demoDir "nginx_access_demo.log"
        LiveLog = Join-Path $runtimeDir "nginx_access_live.log"
        StateFile = Join-Path $runtimeDir "nginx_access_state.json"
        LogSource = "nginx_access"
        ServiceName = "nginx"
        SourceHost = "demo-web"
    }
}

$config = $scenarioMap[$Scenario]
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
Set-Content -Path $config.LiveLog -Value "" -Encoding utf8
if (Test-Path $config.StateFile) {
    Remove-Item -LiteralPath $config.StateFile -Force
}

$watcherArgs = @(
    (Join-Path $scriptDir "log_watcher.py"),
    "--file", $config.LiveLog,
    "--api-base", $ApiBase,
    "--log-source", $config.LogSource,
    "--source-host", $config.SourceHost,
    "--service-name", $config.ServiceName,
    "--state-file", $config.StateFile,
    "--poll-interval", "0.4",
    "--encoding", "utf-8"
)

$windowStyle = if ($ShowWatcherWindow) { "Normal" } else { "Hidden" }
$watcher = Start-Process -FilePath $pythonExe -ArgumentList $watcherArgs -PassThru -WindowStyle $windowStyle

Write-Host "Watcher started. PID: $($watcher.Id)"
Write-Host "Scenario: $Scenario"
Write-Host "Live log: $($config.LiveLog)"

Start-Sleep -Milliseconds 800

if (-not $NoReplay) {
    & $pythonExe (Join-Path $scriptDir "replay_demo_log.py") `
        --source $config.SourceLog `
        --target $config.LiveLog `
        --delay-ms $DelayMs `
        --reset-target
}

Write-Host "To stop watcher: Stop-Process -Id $($watcher.Id)"
