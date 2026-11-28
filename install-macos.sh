#!/usr/bin/env bash
# 4T-RECON macOS Installation Script
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
# Repository: https://github.com/DevAbdelfatah/4T-RECON.git

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}================================================================${NC}"
echo -e "${CYAN}             4T-RECON — macOS Setup Script                      ${NC}"
echo -e "${YELLOW}           PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO         ${NC}"
echo -e "${CYAN}       Repository: https://github.com/DevAbdelfatah/4T-RECON    ${NC}"
echo -e "${CYAN}================================================================${NC}"

if command -v brew >/dev/null 2>&1; then
    echo -e "${YELLOW}[*] Ensuring Python 3 is installed via Homebrew...${NC}"
    brew install python || true
fi

VENV_DIR=".venv"
if [ ! -d "$VENV_DIR" ]; then
    echo -e "${YELLOW}[*] Creating virtual environment at ${VENV_DIR}...${NC}"
    python3 -m venv "$VENV_DIR"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

pip install --upgrade pip setuptools wheel
pip install -e '.[dev]'

chmod +x 4trecon

echo -e "${GREEN}================================================================${NC}"
echo -e "${GREEN}[OK] 4T-RECON successfully installed on macOS!${NC}"
echo -e "${GREEN}[OK] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO${NC}"
echo -e "${GREEN}================================================================${NC}"
echo -e "Activate anytime with: ${CYAN}source ${VENV_DIR}/bin/activate${NC}"
echo -e "Then run: ${CYAN}4trecon --version${NC}"
