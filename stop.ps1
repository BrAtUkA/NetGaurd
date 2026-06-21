# =============================================================================
# NetGuard - clean shutdown (Windows / PowerShell)
#
# Stops any running NetGuard process group:
#   - uvicorn (FastAPI backend on :8000)
#   - capture_subprocess (NFStream child process)
#   - node / vite dev server (frontend on :5173)
#
# Leaves MongoDB running (it's a system service; not ours to stop).
#
# Usage: .\stop.ps1
# =============================================================================

$ErrorActionPreference = 'Continue'

function Write-Step { param($Text) Write-Host "[netguard] $Text" -ForegroundColor Cyan }
function Write-Ok   { param($Text) Write-Host "  OK  $Text" -ForegroundColor Green }
function Write-Info { param($Text) Write-Host "      $Text" -ForegroundColor DarkGray }

Write-Host ""
Write-Step "Stopping NetGuard"

$pyKilled = 0
$nodeKilled = 0

# ----- Uvicorn + capture subprocess -----
Get-CimInstance Win32_Process -Filter "name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'uvicorn|capture_subprocess|app\.api\.main' } |
    ForEach-Object {
        $tag = if ($_.CommandLine -match 'capture_subprocess') { 'capture' } else { 'backend' }
        try {
            Stop-Process -Id $_.ProcessId -Force
            Write-Info ("killed " + $tag + " pid " + $_.ProcessId)
            $script:pyKilled++
        } catch {
            Write-Info ("could not kill " + $tag + " pid " + $_.ProcessId + ": " + $_.Exception.Message)
        }
    }

# ----- Vite / node dev server -----
Get-CimInstance Win32_Process -Filter "name='node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'vite|netguard-dashboard' } |
    ForEach-Object {
        try {
            Stop-Process -Id $_.ProcessId -Force
            Write-Info ("killed frontend pid " + $_.ProcessId)
            $script:nodeKilled++
        } catch {
            Write-Info ("could not kill frontend pid " + $_.ProcessId + ": " + $_.Exception.Message)
        }
    }

$total = $pyKilled + $nodeKilled
if ($total -eq 0) {
    Write-Ok "Nothing was running"
} else {
    Write-Ok ("Stopped " + $total + " process(es) (" + $pyKilled + " python, " + $nodeKilled + " node)")
    Write-Info "(Two PowerShell windows the start script opened can now be closed)"
}
Write-Host ""
