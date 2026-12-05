@echo off
setlocal EnableDelayedExpansion
title CyberGuard RT-IDS Console
cd /d "%~dp0"

set "CG_REQUEST_LIVE=0"
if /I "%~1"=="--live" set "CG_REQUEST_LIVE=1"

REM --- 1. Check Administrator privileges (optional; only elevate if --live is requested) ---
net session >nul 2>&1
if %errorlevel% equ 0 (
    set "CG_IS_ADMIN=1"
) else (
    set "CG_IS_ADMIN=0"
    if "%CG_REQUEST_LIVE%"=="1" (
        echo [*] Requesting Administrator privileges for Live Raw Sniffer mode...
        set "CG_SELF=%~f0"
        powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:CG_SELF -ArgumentList '--live' -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
        if !errorlevel! equ 0 (
            exit /b 0
        )
        echo [!] UAC elevation was cancelled. Continuing in standard user mode.
    )
)

chcp 65001 >nul 2>&1
set "PYTHONUTF8=1"
set "PYTHONPATH=%~dp0;%PYTHONPATH%"

if "%CG_HOST%"=="" set "CG_HOST=127.0.0.1"
if "%CG_PORT%"=="" set "CG_PORT=8000"
set "CG_ENV=development"
if "%CG_ACTIVE_BUNDLE%"=="" (
    if exist "%~dp0data\models\candidates\candidate-universal-ics-v4-plus\artifacts.json" (
        set "CG_ACTIVE_BUNDLE=data/models/candidates/candidate-universal-ics-v4-plus"
    ) else if exist "%~dp0data\models\candidates\candidate-ics-level-control-v4-v2\artifacts.json" (
        set "CG_ACTIVE_BUNDLE=data/models/candidates/candidate-ics-level-control-v4-v2"
    ) else if exist "%~dp0data\models\candidates\candidate-unified-cps-v4\artifacts.json" (
        set "CG_ACTIVE_BUNDLE=data/models/candidates/candidate-unified-cps-v4"
    )
)
if "%CG_SNIFFER_IFACE%"=="" set "CG_SNIFFER_IFACE=auto"
if "%CG_SNIFFER_HOST%"=="" set "CG_SNIFFER_HOST=192.168.10.100"
REM Keep live background raw sniffer OFF by default to prevent flooding SQLite with host internet traffic.
REM Pass --live (or start Sniffer manually in Live Ops UI) when running factory/lab captures.
if "%CG_AUTOSTART_LIVE_WORKER%"=="" (
    if "%CG_REQUEST_LIVE%"=="1" (
        if "%CG_IS_ADMIN%"=="1" (
            set "CG_AUTOSTART_LIVE_WORKER=true"
        ) else (
            set "CG_AUTOSTART_LIVE_WORKER=false"
        )
    ) else (
        set "CG_AUTOSTART_LIVE_WORKER=false"
    )
)

if not exist "%~dp0logs" mkdir "%~dp0logs"
if not exist "%~dp0data\models" mkdir "%~dp0data\models"
if not exist "%~dp0data\mitre" mkdir "%~dp0data\mitre"

echo ============================================================
echo   CyberGuard RT-IDS - CPS Security Operations Console
echo   Active Bundle: %CG_ACTIVE_BUNDLE%
if defined CG_SNIFFER_IFACE echo   PLC Sniffer Iface: %CG_SNIFFER_IFACE% (%CG_SNIFFER_HOST%)
if "%CG_AUTOSTART_LIVE_WORKER%"=="true" (
echo   Sniffer Mode: Auto-Sniff Enabled ^(Administrator --live^)
) else (
echo   Sniffer Mode: Manual / Off ^(No automatic background capture^)
)
echo   Keep this window open; press Ctrl+C or run stop.bat to stop.
echo ============================================================

REM --- 2. Resolve exact Python executable path ---
set "PYTHON_EXE="
if exist "%~dp0.venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
) else if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
) else (
    for /f "delims=" %%p in ('where python 2^>nul') do if not defined PYTHON_EXE set "PYTHON_EXE=%%p"
    if not defined PYTHON_EXE (
        for /f "delims=" %%p in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do if not defined PYTHON_EXE set "PYTHON_EXE=%%p"
    )
)

if "%PYTHON_EXE%"=="" (
    echo [ERROR] Python 3 was not found in PATH or .venv/venv.
    pause
    exit /b 1
)
echo [*] Python: %PYTHON_EXE%

REM --- 3. Free port 8000 only if an earlier Python/CyberGuard listener holds it ---
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort %CG_PORT% -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; if ($p -and $p.ProcessName -like 'python*') { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }" >nul 2>&1

REM --- 4. Start Local LLM Engine (only if GGUF weights + llama-server exist) ---
echo [*] Checking Local LLM Engine on port 8080...
"%PYTHON_EXE%" scripts\run_local_llama.py --check-only >nul 2>&1
if %errorlevel% equ 0 (
    echo [OK] Local LLM Engine already active on http://127.0.0.1:8080
) else (
    if exist "%~dp0models\*.gguf" (
        "%PYTHON_EXE%" -c "import scripts.run_local_llama as r; raise SystemExit(0 if r.find_llama_server() else 1)" >nul 2>&1
        if !errorlevel! equ 0 (
            echo [*] Starting Local LLM Engine ^(llama.cpp^) in background window...
            start "CyberGuard LLM Engine" "%PYTHON_EXE%" scripts\run_local_llama.py --port 8080 --ngl 99 --ctx 4096
            "%PYTHON_EXE%" scripts\run_local_llama.py --wait-ready
            if !errorlevel! neq 0 (
                echo [WARN] Local LLM did not report ready; CyberGuard will run with degraded advisory mode.
            )
        ) else (
            echo [INFO] llama-server.exe not found - skipping local LLM startup.
        )
    ) else (
        echo [INFO] No .gguf model found in models\ - skipping local LLM startup.
    )
)

REM --- 5. Open browser automatically once FastAPI responds ---
echo [*] Starting CyberGuard Console on http://%CG_HOST%:%CG_PORT%/ ...
start "" /B powershell -NoProfile -WindowStyle Hidden -Command "for ($i=0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:%CG_PORT%/api/detect/health' -TimeoutSec 1; if ($r.StatusCode -eq 200) { Start-Process 'http://127.0.0.1:%CG_PORT%/'; break } } catch {} }"

"%PYTHON_EXE%" -m uvicorn backend.main:app --host %CG_HOST% --port %CG_PORT%
echo.
echo [INFO] CyberGuard server stopped ^(exit code %errorlevel%^).
pause
