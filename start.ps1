# =============================================================================
# NetGuard - one-shot launcher (Windows / PowerShell)
#
# What it does:
#   1. Sanity-checks: MongoDB service, Track C models, frontend deps installed
#   2. Stops any leftover NetGuard processes from a previous run
#   3. Launches the FastAPI backend in its own window (elevated, for capture)
#   4. Launches the Vite dev server in its own window
#   5. Waits a moment, opens the dashboard in the default browser
#
# Each server runs in its own PowerShell window so you can:
#   - Read live logs in real time
#   - Press Ctrl+C in either window to stop just that server
#   - Close the window to terminate the server
#
# Usage:
#   .\start.ps1                    # default: full launch with elevated backend
#   .\start.ps1 -NoElevate         # skip UAC; dashboard works but capture wont
#   .\start.ps1 -NoBrowser         # don't auto-open the browser
#   .\start.ps1 -KeepExisting      # don't kill existing server processes first
#
# To stop everything:
#   .\stop.ps1
# =============================================================================

[CmdletBinding()]
param(
    [switch]$NoElevate,
    [switch]$NoBrowser,
    [switch]$KeepExisting
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$BackendDir = Join-Path $Root 'backend'
$FrontendDir = Join-Path $Root 'frontend'

function Write-Step { param($Text) Write-Host "[netguard] $Text" -ForegroundColor Cyan }
function Write-Ok   { param($Text) Write-Host "  OK  $Text" -ForegroundColor Green }
function Write-Warn { param($Text) Write-Host "  !!  $Text" -ForegroundColor Yellow }
function Write-Bad  { param($Text) Write-Host "  XX  $Text" -ForegroundColor Red }

Write-Host ""
Write-Host "==========================================" -ForegroundColor DarkGray
Write-Host "          NetGuard / IDS Console          " -ForegroundColor White
Write-Host "==========================================" -ForegroundColor DarkGray
Write-Host ""

# -----------------------------------------------------------------------------
# Preflight checks
# -----------------------------------------------------------------------------

Write-Step "Preflight checks"

# 1. MongoDB service
$mongo = Get-Service -Name MongoDB -ErrorAction SilentlyContinue
if (-not $mongo) {
    Write-Bad "MongoDB service not found. Install MongoDB and re-run."
    exit 1
}
if ($mongo.Status -ne 'Running') {
    Write-Warn ("MongoDB is " + $mongo.Status + "; starting service...")
    try { Start-Service MongoDB; Write-Ok "MongoDB started" }
    catch { Write-Bad ("Could not start MongoDB: " + $_.Exception.Message); exit 1 }
} else {
    Write-Ok "MongoDB running"
}

# 2. Track C models
$modelsC = Join-Path $BackendDir 'app\ml\models_c\xgboost.joblib'
if (-not (Test-Path $modelsC)) {
    Write-Bad "Track C models missing. Run: python backend/app/ml/train_production.py"
    exit 1
}
Write-Ok "Track C models present"

# 3. Frontend deps
$nodeModules = Join-Path $FrontendDir 'node_modules'
if (-not (Test-Path $nodeModules)) {
    Write-Warn "Frontend dependencies not installed. Running 'npm install' (one-time)..."
    Push-Location $FrontendDir
    try {
        & npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
        Write-Ok "Dependencies installed"
    } catch {
        Write-Bad $_.Exception.Message
        Pop-Location
        exit 1
    }
    Pop-Location
} else {
    Write-Ok "Frontend dependencies present"
}

# 4. Python + node on PATH
try {
    $pyOut = (& python --version) 2>&1
    Write-Ok ("Python: " + $pyOut)
} catch {
    Write-Bad "python.exe not on PATH"
    exit 1
}
try {
    $nodeOut = (& node --version) 2>&1
    Write-Ok ("Node: " + $nodeOut)
} catch {
    Write-Bad "node.exe not on PATH"
    exit 1
}

# -----------------------------------------------------------------------------
# Stop any leftover servers
# -----------------------------------------------------------------------------

if (-not $KeepExisting) {
    Write-Step "Stopping any existing NetGuard processes"
    $killed = 0

    Get-CimInstance Win32_Process -Filter "name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'uvicorn|capture_subprocess' } |
        ForEach-Object {
            try { Stop-Process -Id $_.ProcessId -Force; $script:killed++ } catch {}
        }

    Get-CimInstance Win32_Process -Filter "name='node.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'vite|netguard-dashboard' } |
        ForEach-Object {
            try { Stop-Process -Id $_.ProcessId -Force; $script:killed++ } catch {}
        }

    if ($killed -gt 0) {
        Write-Ok ("Stopped " + $killed + " leftover process(es)")
        Start-Sleep -Milliseconds 800
    } else {
        Write-Ok "Nothing to stop"
    }
}

# -----------------------------------------------------------------------------
# Build temp launch scripts and spawn windows
# -----------------------------------------------------------------------------
# We write the per-server launch sequence to a temp .ps1 file and spawn
# powershell.exe with `-File <path>` instead of inlining via `-Command`.
# That avoids quoting / encoding pitfalls when passing multi-line strings
# through Start-Process argument lists, especially with -Verb RunAs.

Write-Step "Launching servers"

$TmpDir = Join-Path $env:TEMP 'netguard'
if (-not (Test-Path $TmpDir)) { New-Item -ItemType Directory -Path $TmpDir | Out-Null }

# ---- Backend launch script (written as ASCII, no fancy chars) ----
# Loads backend/.env (KEY=VALUE per line, # comments) into $env: so
# secrets like IPINFO_TOKEN reach the FastAPI process. No external
# python-dotenv dependency needed.
$backendBody = @'
$Host.UI.RawUI.WindowTitle = 'NetGuard / FastAPI backend :8000'
Write-Host '==========================================' -ForegroundColor DarkGray
Write-Host '   NetGuard / FastAPI backend on :8000   ' -ForegroundColor Cyan
Write-Host '==========================================' -ForegroundColor DarkGray
Write-Host 'Press Ctrl+C to stop this server only.'
Write-Host ''
Set-Location -LiteralPath '__BACKEND_DIR__'
$envFile = Join-Path '__BACKEND_DIR__' '.env'
if (Test-Path $envFile) {
    Write-Host ('Loading env from: ' + $envFile) -ForegroundColor DarkGray
    Get-Content $envFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith('#')) {
            $kv = $line -split '=', 2
            if ($kv.Length -eq 2) {
                $name = $kv[0].Trim()
                $value = $kv[1].Trim().Trim('"').Trim("'")
                [Environment]::SetEnvironmentVariable($name, $value, 'Process')
            }
        }
    }
}
python -u -m uvicorn app.api.main:app --host 127.0.0.1 --port 8000 --reload
Write-Host ''
Write-Host '[backend exited - press Enter to close window]' -ForegroundColor Yellow
$null = Read-Host
'@
$backendBody = $backendBody.Replace('__BACKEND_DIR__', $BackendDir)
$backendTmp = Join-Path $TmpDir 'backend.ps1'
Set-Content -Path $backendTmp -Value $backendBody -Encoding UTF8

# ---- Frontend launch script ----
$frontendBody = @'
$Host.UI.RawUI.WindowTitle = 'NetGuard / Vite dev :5173'
Write-Host '==========================================' -ForegroundColor DarkGray
Write-Host '  NetGuard / Vite dev server on :5173    ' -ForegroundColor Cyan
Write-Host '==========================================' -ForegroundColor DarkGray
Write-Host 'Press Ctrl+C to stop this server only.'
Write-Host ''
Set-Location -LiteralPath '__FRONTEND_DIR__'
npm run dev
Write-Host ''
Write-Host '[frontend exited - press Enter to close window]' -ForegroundColor Yellow
$null = Read-Host
'@
$frontendBody = $frontendBody.Replace('__FRONTEND_DIR__', $FrontendDir)
$frontendTmp = Join-Path $TmpDir 'frontend.ps1'
Set-Content -Path $frontendTmp -Value $frontendBody -Encoding UTF8

# ---- Spawn backend ----
$backendArgs = @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $backendTmp)
if ($NoElevate) {
    Start-Process powershell.exe -ArgumentList $backendArgs -WindowStyle Normal | Out-Null
    Write-Ok "Backend launched (NOT elevated; live capture will fail)"
} else {
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList $backendArgs -ErrorAction Stop | Out-Null
        Write-Ok "Backend launched (elevated; UAC prompt may have appeared)"
    } catch {
        Write-Warn "Elevation cancelled or failed; falling back to non-elevated."
        Write-Warn "Live capture will NOT work without admin. Re-run as admin if needed."
        Start-Process powershell.exe -ArgumentList $backendArgs -WindowStyle Normal | Out-Null
    }
}

# ---- Spawn frontend ----
$frontendArgs = @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $frontendTmp)
Start-Process powershell.exe -ArgumentList $frontendArgs -WindowStyle Normal | Out-Null
Write-Ok "Frontend launched"

# -----------------------------------------------------------------------------
# Wait for backend, open browser
# -----------------------------------------------------------------------------

Write-Step "Waiting for backend health endpoint"
$ready = $false
for ($i = 0; $i -lt 40; $i++) {
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/health' `
            -UseBasicParsing -TimeoutSec 1 -ErrorAction Stop
        if ($r.StatusCode -eq 200) { $ready = $true; break }
    } catch {}
    Start-Sleep -Milliseconds 500
}
if ($ready) { Write-Ok "Backend ready" }
else { Write-Warn "Backend didn't respond within 20s. Check the backend window for errors." }

if (-not $NoBrowser) {
    Start-Sleep -Seconds 2
    Start-Process "http://localhost:5173"
    Write-Ok "Dashboard opened in default browser"
}

Write-Host ""
Write-Host "==========================================" -ForegroundColor DarkGray
Write-Host "  NetGuard is running                     " -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor DarkGray
Write-Host "  Dashboard:  http://localhost:5173"
Write-Host "  API health: http://127.0.0.1:8000/api/health"
Write-Host ""
Write-Host "  Two new PowerShell windows opened:"
Write-Host "    - 'NetGuard / FastAPI backend :8000'"
Write-Host "    - 'NetGuard / Vite dev :5173'"
Write-Host ""
Write-Host "  To stop everything:  .\stop.ps1   (or close the two windows)"
Write-Host ""
