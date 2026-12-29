@echo off
chcp 65001 >nul
cd /d "%~dp0"
set /p MAC_IP="Enter Captain Mac LAN IP (Press Enter for default 192.168.1.102): "
if "%MAC_IP%"=="" set MAC_IP=192.168.1.102

echo.
echo [1/2] Checking http://%MAC_IP%:8080/health ...
curl -sS --max-time 3 http://%MAC_IP%:8080/health
echo.
echo [2/2] Testing model fast at http://%MAC_IP%:8080/v1/chat/completions ...
curl -sS --max-time 15 http://%MAC_IP%:8080/v1/chat/completions ^
  -H "Content-Type: application/json" ^
  -d "{\"model\":\"fast\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply OK\"}],\"max_tokens\":16}"
echo.
echo.
echo If you see status ok and a reply above, LAN connection is ready!
echo WorkBuddy custom model settings:
echo   API Base URL : http://%MAC_IP%:8080/v1
echo   Model Name   : fast
echo   API Key      : local
pause
