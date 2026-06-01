@echo off
chcp 65001 >nul
title Burp Suite Practice Platform

cd /d "D:\ad\src-bp"

echo.
echo ============================================
echo    Burp Suite Practice Platform - Starting...
echo ============================================
echo.

REM Check if Python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not detected. Please install Python 3.x
    echo Download: https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [INFO] Python detected
echo [INFO] Server will bind to http://127.0.0.1:8081
echo [INFO] Please configure Burp Suite proxy to start capturing packets
echo.

REM Delay 2 seconds then open browser
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8081/index.html"

REM Start Python server
python server.py

pause
