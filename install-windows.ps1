# 4T-RECON Windows PowerShell Installation Script
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
# Repository: https://github.com/DevAbdelfatah/4T-RECON.git

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host "         4T-RECON — Windows PowerShell Setup Script             " -ForegroundColor Cyan
Write-Host "           PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO         " -ForegroundColor Yellow
Write-Host "       Repository: https://github.com/DevAbdelfatah/4T-RECON    " -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

# Check Python installation
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    Write-Host "[!] Python was not found in your PATH." -ForegroundColor Red
    Write-Host "[*] Please install Python 3.10+ from https://www.python.org/ or Microsoft Store." -ForegroundColor Yellow
    exit 1
}

$pyVersion = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Host "[+] Found Python version: $pyVersion" -ForegroundColor Green

# Create Virtual Environment
$venvPath = ".venv"
if (-not (Test-Path $venvPath)) {
    Write-Host "[*] Creating virtual environment in $venvPath..." -ForegroundColor Yellow
    & python -m venv $venvPath
}

Write-Host "[*] Activating virtual environment..." -ForegroundColor Green
& ".\$venvPath\Scripts\Activate.ps1"

Write-Host "[*] Upgrading pip and installing dependencies..." -ForegroundColor Yellow
& python -m pip install --upgrade pip setuptools wheel
& python -m pip install -e ".[dev]"

Write-Host "================================================================" -ForegroundColor Green
Write-Host "[OK] 4T-RECON Successfully Installed on Windows!" -ForegroundColor Green
Write-Host "[OK] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO" -ForegroundColor Green
Write-Host "================================================================" -ForegroundColor Green
Write-Host ""
Write-Host "To activate the environment:" -ForegroundColor Cyan
Write-Host "    .\.venv\Scripts\Activate.ps1" -ForegroundColor White
Write-Host ""
Write-Host "To run 4T-RECON:" -ForegroundColor Cyan
Write-Host "    4trecon --version" -ForegroundColor White
Write-Host "    4trecon doctor" -ForegroundColor White
Write-Host "    4trecon self-test" -ForegroundColor White
Write-Host ""
