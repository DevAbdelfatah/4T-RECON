#!/usr/bin/env bash
# 4T-RECON Installation Script for Kali Linux & Debian-based Systems
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${CYAN}================================================================${NC}"
echo -e "${CYAN}          4T-RECON — Attack Surface Intelligence Setup         ${NC}"
echo -e "${CYAN}      PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO             ${NC}"
echo -e "${CYAN}       Repository: https://github.com/DevAbdelfatah/4T-RECON    ${NC}"
echo -e "${CYAN}================================================================${NC}"

# Check for Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
    echo -e "${RED}[!] Python 3 is not installed. Please run: sudo apt install -y python3 python3-venv python3-pip${NC}"
    exit 1
fi

PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${GREEN}[+] Detected Python version: ${PY_VER}${NC}"

# Ensure python3-venv is installed
if ! python3 -m venv --help >/dev/null 2>&1; then
    echo -e "${YELLOW}[*] python3-venv not detected. Installing via apt...${NC}"
    export DEBIAN_FRONTEND=noninteractive
    APT_OPTS="-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
    if [ "$(id -u)" -eq 0 ]; then
        apt-get update -y && apt-get install $APT_OPTS python3-venv python3-pip git || true
    else
        sudo apt-get update -y && sudo DEBIAN_FRONTEND=noninteractive apt-get install $APT_OPTS python3-venv python3-pip git || true
    fi
fi

# Create virtual environment if requested or missing
VENV_DIR=".venv"
if [ ! -d "$VENV_DIR" ]; then
    echo -e "${YELLOW}[*] Creating virtual environment at ${VENV_DIR}...${NC}"
    python3 -m venv "$VENV_DIR"
fi

echo -e "${GREEN}[+] Activating virtual environment...${NC}"
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

echo -e "${YELLOW}[*] Upgrading pip and build tools...${NC}"
pip install --upgrade pip setuptools wheel >/dev/null 2>&1 || true

echo -e "${YELLOW}[*] Installing 4T-RECON package in editable development mode...${NC}"
pip install -e '.[dev]'

echo -e "${GREEN}================================================================${NC}"
echo -e "${GREEN}[+] 4T-RECON successfully installed!${NC}"
echo -e "${GREEN}[+] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO${NC}"
echo -e "${GREEN}================================================================${NC}"
echo ""
echo -e "To activate the environment anytime, run:"
echo -e "    ${CYAN}source ${VENV_DIR}/bin/activate${NC}"
echo ""
echo -e "To test the installation, run:"
echo -e "    ${CYAN}4trecon --version${NC}"
echo -e "    ${CYAN}4trecon doctor${NC}"
echo -e "    ${CYAN}4trecon self-test${NC}"
echo ""
