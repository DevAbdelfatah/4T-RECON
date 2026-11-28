#!/usr/bin/env bash
# 4T-RECON Universal Multi-OS Installer
# Automatically detects OS and installs appropriate packages
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
# Repository: https://github.com/DevAbdelfatah/4T-RECON.git

set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m' # No Color

echo -e "${CYAN}================================================================${NC}"
echo -e "${CYAN}    4T-RECON — Universal Cross-Platform Automatic Installer    ${NC}"
echo -e "${YELLOW}           PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO         ${NC}"
echo -e "${CYAN}       Repository: https://github.com/DevAbdelfatah/4T-RECON    ${NC}"
echo -e "${CYAN}================================================================${NC}"

# Detect Environment
OS_TYPE="unknown"
PACKAGE_MGR="none"

if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux" ]; then
    OS_TYPE="termux"
    PACKAGE_MGR="pkg"
elif [ "$(uname -s)" = "Darwin" ]; then
    OS_TYPE="macos"
    if command -v brew >/dev/null 2>&1; then
        PACKAGE_MGR="brew"
    fi
elif [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-linux}"
    case "$OS_ID" in
        kali|debian|ubuntu|parrot|linuxmint|pop)
            OS_TYPE="debian-based"
            PACKAGE_MGR="apt"
            ;;
        arch|manjaro|endeavouros|blackarch)
            OS_TYPE="arch-based"
            PACKAGE_MGR="pacman"
            ;;
        fedora|rhel|centos|rocky|almalinux)
            OS_TYPE="redhat-based"
            PACKAGE_MGR="dnf"
            ;;
        *)
            OS_TYPE="generic-linux"
            ;;
    esac
fi

echo -e "${GREEN}[+] Detected OS environment: ${BOLD}${OS_TYPE}${NC} (Manager: ${PACKAGE_MGR})"

# Install prerequisites based on OS
case "$OS_TYPE" in
    termux)
        echo -e "${YELLOW}[*] Installing Termux packages (python, clang, libffi, git)...${NC}"
        pkg update -y
        pkg install -y python python-pip git clang libffi
        ;;
    debian-based)
        if command -v apt-get >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Updating APT package index and installing dependencies...${NC}"
            export DEBIAN_FRONTEND=noninteractive
            APT_OPTS="-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
            if [ "$(id -u)" -eq 0 ]; then
                apt-get update -y
                apt-get install $APT_OPTS python3 python3-venv python3-pip git dnsutils curl
            else
                echo -e "${YELLOW}[*] Note: If prompted, enter sudo password to install packages:${NC}"
                sudo apt-get update -y || true
                sudo DEBIAN_FRONTEND=noninteractive apt-get install $APT_OPTS python3 python3-venv python3-pip git dnsutils curl || true
            fi
        fi
        ;;
    arch-based)
        if command -v pacman >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Installing dependencies with pacman...${NC}"
            sudo pacman -Sy --noconfirm python python-pip python-virtualenv git bind || true
        fi
        ;;
    redhat-based)
        if command -v dnf >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Installing dependencies with dnf...${NC}"
            sudo dnf install -y python3 python3-pip python3-virtualenv git bind-utils || true
        fi
        ;;
    macos)
        if command -v brew >/dev/null 2>&1; then
            echo -e "${YELLOW}[*] Checking Homebrew Python installation...${NC}"
            brew install python || true
        fi
        ;;
esac

# Check for Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
    echo -e "${RED}[!] Python 3 not found. Please install Python 3.10+ manually.${NC}"
    exit 1
fi

PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${GREEN}[+] Python version confirmed: ${PY_VER}${NC}"

# Setup Virtual Environment
VENV_DIR=".venv"
if [ ! -d "$VENV_DIR" ]; then
    echo -e "${YELLOW}[*] Initializing isolated Python virtual environment at ${VENV_DIR}...${NC}"
    python3 -m venv "$VENV_DIR" || python3 -m venv --without-pip "$VENV_DIR"
fi

echo -e "${GREEN}[+] Activating virtual environment...${NC}"
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

echo -e "${YELLOW}[*] Installing/Upgrading pip and package dependencies...${NC}"
pip install --upgrade pip setuptools wheel >/dev/null 2>&1 || true
pip install -e '.[dev]' || pip install -r requirements.txt

chmod +x 4trecon

echo -e "${GREEN}================================================================${NC}"
echo -e "${GREEN}[OK] 4T-RECON Installation Complete on ${OS_TYPE}!${NC}"
echo -e "${GREEN}[OK] PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO${NC}"
echo -e "${CYAN}    Repository: https://github.com/DevAbdelfatah/4T-RECON.git${NC}"
echo -e "${GREEN}================================================================${NC}"
echo ""
echo -e "To activate the environment in your shell:"
echo -e "    ${CYAN}source ${VENV_DIR}/bin/activate${NC}"
echo ""
echo -e "To run diagnostic and verification:"
echo -e "    ${CYAN}4trecon --version${NC}"
echo -e "    ${CYAN}4trecon doctor${NC}"
echo -e "    ${CYAN}4trecon self-test${NC}"
echo ""
echo -e "To assess an authorized domain:"
echo -e "    ${CYAN}4trecon audit example.com --i-have-authorization --output report.html${NC}"
echo ""
