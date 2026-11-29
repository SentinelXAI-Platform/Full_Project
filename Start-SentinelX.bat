@echo off
title SentinelX AI Platform - Unified Launcher
cls
echo =================================================================
echo        SENTINELX AI - AUTONOMOUS OPERATING SYSTEM PLATFORM
echo =================================================================
echo.
echo Starting SentinelX Platform using Python 3.13...
echo.

where py >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    py -3.13 run_platform.py
    if %ERRORLEVEL% NEQ 0 (
        py run_platform.py
    )
) else (
    python run_platform.py
)

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Failed to start SentinelX. Please make sure Python 3.11+ is installed.
    pause
)
