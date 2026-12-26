param(
    [switch]$Foreground,
    [switch]$Restart,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$pidFile = Join-Path $PSScriptRoot "server.pid"
$outLog = Join-Path $PSScriptRoot "server.out.log"
$errLog = Join-Path $PSScriptRoot "server.err.log"

if (-not (Test-Path $venvPython)) {
    Write-Error "Virtual environment .venv not found. Run: python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt"
}

$bindHost = "127.0.0.1"
$bindPort = "18765"
$envFile = Join-Path $PSScriptRoot ".env"
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile -Encoding UTF8) {
        if ($line -match "^\s*MCP_HOST\s*=\s*(.+)$") { $bindHost = $Matches[1].Trim() }
        if ($line -match "^\s*MCP_PORT\s*=\s*(.+)$") { $bindPort = $Matches[1].Trim() }
    }
}

if ($Restart) {
    $stopScript = Join-Path $PSScriptRoot "stop_http.ps1"
    if (Test-Path $stopScript) {
        & $stopScript
        Start-Sleep -Milliseconds 500
    }
}

if (Test-Path $pidFile) {
    $oldPid = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
    if ($oldPid -match "^\d+$") {
        $existing = Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue
        if ($existing -and $existing.ProcessName -like "python*") {
            Write-Host "[OK] MCP server is already running in background (PID=$oldPid, http://${bindHost}:${bindPort})" -ForegroundColor Green
            if (Test-Path $outLog) {
                Get-Content $outLog -Encoding UTF8
            }
            Write-Host "Tip: Use .\start_http.ps1 -Restart to restart, or .\stop_http.ps1 to stop." -ForegroundColor Cyan
            exit 0
        }
    }
    Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}

if ($Foreground) {
    & $venvPython -u "server.py" --transport streamable-http @ExtraArgs
    exit $LASTEXITCODE
}

Remove-Item $outLog, $errLog -Force -ErrorAction SilentlyContinue
$argList = @("-u", "server.py", "--transport", "streamable-http")
if ($ExtraArgs) { $argList += $ExtraArgs }

$proc = Start-Process -FilePath $venvPython `
    -ArgumentList $argList `
    -WorkingDirectory $PSScriptRoot `
    -WindowStyle Hidden `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog `
    -PassThru

$proc.Id | Set-Content -Path $pidFile -Encoding ASCII

$healthUrl = "http://${bindHost}:${bindPort}/health"
$ready = $false
for ($i = 0; $i -lt 25; $i++) {
    Start-Sleep -Milliseconds 200
    if ($proc.HasExited) { break }
    try {
        $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 1 -ErrorAction Stop
        if ($resp.status -eq "ok") {
            $ready = $true
            break
        }
    } catch {}
}

if (-not $ready) {
    Write-Host "[ERROR] MCP server failed to start!" -ForegroundColor Red
    if (Test-Path $outLog) { Get-Content $outLog -Encoding UTF8 }
    if (Test-Path $errLog) { Get-Content $errLog -Encoding UTF8 }
    Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
    exit 1
}

if (Test-Path $outLog) {
    Get-Content $outLog -Encoding UTF8
}
Write-Host ""
Write-Host "[OK] MCP server started in background (terminal released)." -ForegroundColor Green
Write-Host " - Background PID : $($proc.Id)"
Write-Host " - Tail Logs      : Get-Content .\server.log -Wait -Tail 50"
Write-Host " - Restart Server : .\start_http.ps1 -Restart"
Write-Host " - Stop Server    : .\stop_http.ps1"
Write-Host " - Foreground Mode: .\start_http.ps1 -Foreground"
