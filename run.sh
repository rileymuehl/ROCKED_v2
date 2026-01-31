#!/bin/bash

# ROCKED v2.0 - Run Script for Kali Linux
# =========================================

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║                                                           ║"
echo "║   🚀 ROCKED v2.0 - Penetration Testing Suite             ║"
echo "║                                                           ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Check if we're in the right directory
if [ ! -f "app.py" ]; then
    echo -e "${RED}[!] Error: app.py not found. Run this script from the ROCKED_v2 directory.${NC}"
    exit 1
fi

# Check for virtual environment
if [ ! -d "venv" ]; then
    echo -e "${YELLOW}[*] Creating virtual environment...${NC}"
    python3 -m venv venv

    if [ $? -ne 0 ]; then
        echo -e "${RED}[!] Failed to create virtual environment${NC}"
        echo -e "${YELLOW}[*] Try: sudo apt install python3-venv${NC}"
        exit 1
    fi

    echo -e "${GREEN}[+] Virtual environment created${NC}"
fi

# Activate virtual environment
echo -e "${YELLOW}[*] Activating virtual environment...${NC}"
source venv/bin/activate

# Check if dependencies are installed
if ! python -c "import flask" 2>/dev/null; then
    echo -e "${YELLOW}[*] Installing dependencies...${NC}"
    pip install --upgrade pip
    pip install -r requirements.txt

    if [ $? -ne 0 ]; then
        echo -e "${RED}[!] Failed to install dependencies${NC}"
        exit 1
    fi

    echo -e "${GREEN}[+] Dependencies installed${NC}"
fi

echo ""
echo -e "${GREEN}[+] Starting ROCKED v2.0...${NC}"
echo -e "${CYAN}[*] Open your browser to: http://127.0.0.1:5000${NC}"
echo -e "${YELLOW}[*] Press Ctrl+C to stop${NC}"
echo ""

# Run the application
python app.py
