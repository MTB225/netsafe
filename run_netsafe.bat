@echo off
rem Runs NETSAFE from the source code, so it always has your latest changes (NetSafe.exe is a built copy).
rem Double-click it. Windows asks for administrator rights, which live capture needs.
rem run_netsafe.bat --demo   simulated traffic, no administrator rights
cd /d "%~dp0"

rem --- Purge stale Python bytecode so edits to .py files always take effect ---
rem (A stale ml.cpython-314.pyc was running old code and causing the scipy error.)
set PYTHONDONTWRITEBYTECODE=1
if exist "%~dp0__pycache__" rd /s /q "%~dp0__pycache__" 2>nul
for %%p in (nips backend serve frontend viz train) do (
  for /d /r "%~dp0%%p" %%d in (__pycache__) do @if exist "%%d" rd /s /q "%%d" 2>nul
)

if "%~1"=="--demo" goto run
net session >nul 2>&1
if not errorlevel 1 goto run
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
exit /b

:run
rem Stop a backend left running from an earlier session, so the UI starts a fresh one with the current code
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"
python frontend\main.py %*
if errorlevel 1 pause
