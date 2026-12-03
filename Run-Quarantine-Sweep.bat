@echo off
title Trojan Detector - Quarantine & System Cleanup
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Unblock-File -Path '.\Full-Quarantine-Sweep.ps1' -ErrorAction SilentlyContinue; & '.\Full-Quarantine-Sweep.ps1'"
pause
