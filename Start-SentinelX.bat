@echo off
title SentinelX AI Platform - Unified Launcher
cd /d "%~dp0"
cls
echo =================================================================
echo        SENTINELX AI - AUTONOMOUS OPERATING SYSTEM PLATFORM
echo =================================================================
echo.

netstat -ano | findstr ":8000 " | findstr "LISTENING" >nul 2>&1
if %ERRORLEVEL% EQU 0 goto already_running

where py >nul 2>&1
if %ERRORLEVEL% NEQ 0 goto check_python

py -3.13 -V >nul 2>&1
if %ERRORLEVEL% EQU 0 goto run_with_py313
goto run_with_py_default

:check_python
where python >nul 2>&1
if %ERRORLEVEL% EQU 0 goto run_with_python

echo [ERROR] Python 3.11+ was not found in PATH.
pause
exit /b 1

:run_with_py313
echo Starting SentinelX Platform using Python 3.13...
echo.
py -3.13 run_platform.py
if %ERRORLEVEL% EQU 0 goto done_ok
goto server_error

:run_with_py_default
echo Starting SentinelX Platform using default py launcher...
echo.
py run_platform.py
if %ERRORLEVEL% EQU 0 goto done_ok
goto server_error

:run_with_python
echo Starting SentinelX Platform using python...
echo.
python run_platform.py
if %ERRORLEVEL% EQU 0 goto done_ok
goto server_error

:already_running
echo [i] SentinelX is already running on http://127.0.0.1:8000/
echo [i] Opening dashboard in your default browser...
start "" "http://127.0.0.1:8000/"
pause
exit /b 0

:server_error
echo.
echo [ERROR] SentinelX server exited with an error. Check the log above (e.g. port 8000 already in use).
pause
exit /b 1

:done_ok
pause
exit /b 0
