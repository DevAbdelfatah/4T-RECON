#!/usr/bin/env bash
# 4T-RECON Termux (Android) Installation Script
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
# Repository: https://github.com/DevAbdelfatah/4T-RECON.git

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}================================================================${NC}"
echo -e "${CYAN}          4T-RECON — Termux (Android) Setup Script              ${NC}"
echo -e "${YELLOW}           PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO         ${NC}"
echo -e "${CYAN}       Repository: https://github.com/DevAbdelfatah/4T-RECON    ${NC}"
echo -e "${CYAN}================================================================${NC}"

echo -e "${YELLOW}[*] Updating Termux packages...${NC}"
pkg update -y
pkg install -y python python-pip git clang libffi openssl dnsutils

echo -e "${YELLOW}[*] Upgrading pip...${NC}"
pip install --upgrade pip setuptools wheel

echo -e "${YELLOW}[*] Installing 4T-RECON dependencies...${NC}"
pip install -e '.[dev]' || pip install -r requirements.txt

chmod +x 4trecon

echo -e "${GREEN}================================================================${NC}"
echo -e "${GREEN}[OK] 4T-RECON Installed on Termux!${NC}"
echo -e "${GREEN}[OK] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO${NC}"
echo -e "${GREEN}================================================================${NC}"
echo ""
echo -e "Run directly via:"
echo -e "    ${CYAN}./4trecon --version${NC}"
echo -e "    ${CYAN}./4trecon doctor${NC}"
echo -e "    ${CYAN}./4trecon self-test${NC}"
echo ""
