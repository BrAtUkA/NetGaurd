@echo off
REM Double-click launcher for NetGuard. Delegates to start.ps1.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
if errorlevel 1 pause
