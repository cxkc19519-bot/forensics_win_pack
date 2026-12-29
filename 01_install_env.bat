@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ==================================================
echo   Offline Forensics Windows Env Setup (Run Online Before Contest)
echo ==================================================
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found! Please install Python 3.10-3.12 and check Add Python to PATH.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating virtual environment .venv ...
    python -m venv .venv
)

echo [2/3] Upgrading pip and installing offline forensics packages ...
.venv\Scripts\python.exe -m pip install -U pip -i https://pypi.tuna.tsinghua.edu.cn/simple
.venv\Scripts\python.exe -m pip install -r requirements_win.txt -i https://pypi.tuna.tsinghua.edu.cn/simple

echo [3/3] Running offline self-check ...
.venv\Scripts\python.exe -c "import phone, msoffcrypto, pefile, scapy, Crypto, pypdf; from rapidocr_onnxruntime import RapidOCR; print('[OK] All offline packages ready! Phone test:', phone.Phone().find('13800138000'))"
echo.
echo [DONE] Environment ready! You can run 03_start_panel.bat completely offline.
pause
