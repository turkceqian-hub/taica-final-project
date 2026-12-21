@echo off
chcp 65001 >nul
setlocal

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [錯誤] 找不到虛擬環境 .venv，請先執行安裝步驟：
    echo   python -m venv .venv
    echo   .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)

echo ========================================================
echo   AI Code Security Reviewer - 啟動 Streamlit 介面中...
echo ========================================================
call ".venv\Scripts\activate.bat"
streamlit run app.py
endlocal
