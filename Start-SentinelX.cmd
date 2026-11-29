@echo off
setlocal EnableExtensions
title SentinelX AI Platform

set "PLATFORM_ROOT=%~dp003_Pentesting_Agent_Ibrahim_Mohamed"
set "DISCOVERY_ROOT=%~dp002_Discovery_Agent_Ahmed_Shaaban"
set "PYTHON_EXE=%PLATFORM_ROOT%\.platform-venv\Scripts\python.exe"

if not exist "%PLATFORM_ROOT%" (
  echo [ERROR] 03_Pentesting_Agent_Ibrahim_Mohamed folder was not found.
  pause
  exit /b 1
)

if not exist "%DISCOVERY_ROOT%" (
  echo [ERROR] 02_Discovery_Agent_Ahmed_Shaaban folder was not found.
  pause
  exit /b 1
)

cd /d "%PLATFORM_ROOT%"

if not exist "%PYTHON_EXE%" (
  echo [SETUP] Creating the local Python environment...
  py -m venv .platform-venv
  if errorlevel 1 goto :python_error
)

"%PYTHON_EXE%" -c "import fastapi, uvicorn, langgraph" >nul 2>&1
if errorlevel 1 (
  echo [SETUP] Installing dependencies for both agents. This may take a few minutes on the first run...
  "%PYTHON_EXE%" -m pip install --upgrade pip
  if errorlevel 1 goto :install_error
  "%PYTHON_EXE%" -m pip install -r requirements.txt
  if errorlevel 1 goto :install_error
  "%PYTHON_EXE%" -m pip install -r "%DISCOVERY_ROOT%\requirements.txt"
  if errorlevel 1 goto :install_error
)

echo.
echo [READY] SentinelX is starting at http://127.0.0.1:8001
echo [INFO] Keep this window open while using the platform. Press Ctrl+C to stop it.
start "SentinelX Browser" /b powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:8001'"
"%PYTHON_EXE%" -m uvicorn webui.main:app --host 127.0.0.1 --port 8001
exit /b %errorlevel%

:python_error
echo.
echo [ERROR] Python could not create the local environment. Install Python 3.11+ and make sure the py command works.
pause
exit /b 1

:install_error
echo.
echo [ERROR] Dependency installation failed. Check your Internet connection and Python installation, then run this file again.
pause
exit /b 1
