@echo off
setlocal EnableDelayedExpansion
title Stop CyberGuard RT-IDS
cd /d "%~dp0"

if "%CG_PORT%"=="" set "CG_PORT=8000"

echo [*] Stopping CyberGuard RT-IDS listeners on port %CG_PORT% (and local LLM port 8080 if started)...
powershell -NoProfile -Command ^
  "$ports = @([int]'%CG_PORT%', 8080); " ^
  "$needAdmin = $false; " ^
  "foreach ($pt in $ports) { " ^
  "  Get-NetTCPConnection -LocalPort $pt -State Listen -ErrorAction SilentlyContinue | ForEach-Object { " ^
  "    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; " ^
  "    if ($proc -and ($proc.ProcessName -like 'python*' -or $proc.ProcessName -like 'llama*')) { " ^
  "      try { Stop-Process -Id $proc.Id -Force -ErrorAction Stop; Write-Host ('[OK] Stopped ' + $proc.ProcessName + ' (PID ' + $proc.Id + ') on port ' + $pt) } " ^
  "      catch { $needAdmin = $true } " ^
  "    } " ^
  "  } " ^
  "}; " ^
  "if ($needAdmin) { exit 5 }"

if %errorlevel% equ 5 (
    echo [*] Elevated process detected; requesting Administrator permission to stop it...
    set "STOP_SELF=%~f0"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:STOP_SELF -Verb RunAs -Wait"
    exit /b %errorlevel%
)

echo [DONE] CyberGuard server stopped.
pause
