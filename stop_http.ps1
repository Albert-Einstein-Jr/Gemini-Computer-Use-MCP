$ErrorActionPreference = "SilentlyContinue"
Set-Location -Path $PSScriptRoot

$pidFile = Join-Path $PSScriptRoot "server.pid"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$stopped = $false

# Kill a process together with its children (the venv python.exe launcher spawns
# the real interpreter as a child process that actually holds the port).
function Stop-Tree([int]$TargetPid) {
    & taskkill.exe /PID $TargetPid /T /F *> $null
}

if (Test-Path $pidFile) {
    $savedPid = (Get-Content $pidFile | Select-Object -First 1).Trim()
    if ($savedPid -match "^\d+$") {
        $cimProc = Get-CimInstance Win32_Process -Filter "ProcessId=$savedPid" -ErrorAction SilentlyContinue
        if (
            $cimProc -and
            $cimProc.Name -like "python*" -and
            $cimProc.CommandLine -like "*server.py*" -and
            ($cimProc.ExecutablePath -eq $venvPython -or $cimProc.CommandLine -like "*$PSScriptRoot*")
        ) {
            Stop-Tree ([int]$savedPid)
            Write-Host "[OK] Stopped background MCP server (PID=$savedPid)." -ForegroundColor Green
            $stopped = $true
        } elseif ($cimProc) {
            Write-Host "[INFO] Skipped PID=$savedPid in server.pid (belongs to another process, not this MCP server)." -ForegroundColor Yellow
        }
    }
    Remove-Item $pidFile -Force
}

# Also stop servers started elsewhere (e.g. foreground start_http.bat) from THIS folder.
$all = Get-CimInstance Win32_Process
$roots = $all | Where-Object {
    $_.Name -like "python*" -and $_.CommandLine -like "*server.py*" -and (
        $_.ExecutablePath -eq $venvPython -or $_.CommandLine -like "*$PSScriptRoot*"
    )
}
foreach ($o in $roots) {
    Stop-Tree $o.ProcessId
    Write-Host "[OK] Stopped MCP server process tree (PID=$($o.ProcessId))." -ForegroundColor Green
    $stopped = $true
}

if (-not $stopped) {
    Write-Host "[INFO] No running MCP server found." -ForegroundColor Yellow
}
