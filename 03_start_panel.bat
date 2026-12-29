@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set "PY_EXE=%~dp0.venv\Scripts\python.exe"
"%PY_EXE%" -V >nul 2>&1
if errorlevel 1 set "PY_EXE=D:\vibecoding\最新的比赛2026_12_21\forensics_win_pack\.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"
set "PYTHONPATH=%~dp0.venv\Lib\site-packages"
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
set "URL=http://127.0.0.1:8789"
curl.exe -sf --max-time 4 "%URL%/api/status" >nul 2>&1
if not errorlevel 1 (
  start "" "%URL%"
  exit /b 0
)
echo Starting E-drive panel at %URL%
start "" "%URL%"
"%PY_EXE%" -u -X utf8 offline_agent\panel.py --port 8789
if errorlevel 1 pause

