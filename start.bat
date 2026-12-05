
@echo off
title PhishGuard-AI Launcher

cd /d "%~dp0"

echo Starting PhishGuard AI Backend...

start "PhishGuard Backend" cmd /k "cd /d "%~dp0backend" && python app.py"

timeout /t 5 /nobreak >nul

echo Starting Frontend...

start "PhishGuard Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"

timeout /t 5 /nobreak >nul

start http://localhost:5173

exit
