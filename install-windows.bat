@echo off
REM 4T-RECON Windows CMD Installer
REM PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
REM Repository: https://github.com/DevAbdelfatah/4T-RECON.git

echo ================================================================
echo          4T-RECON -- Windows Batch Setup Script
echo            PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
echo        Repository: https://github.com/DevAbdelfatah/4T-RECON
echo ================================================================

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Python is not installed or not in your PATH.
    echo [*] Please install Python 3.10+ from python.org
    pause
    exit /b 1
)

if not exist ".venv" (
    echo [*] Creating virtual environment...
    python -m venv .venv
)

echo [*] Activating virtual environment...
call .venv\Scripts\activate.bat

echo [*] Installing dependencies...
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e .[dev]

echo ================================================================
echo [OK] 4T-RECON installed successfully!
echo [OK] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
echo ================================================================
echo.
echo Run:
echo   .venv\Scripts\activate.bat
echo   4trecon --version
echo.
pause
