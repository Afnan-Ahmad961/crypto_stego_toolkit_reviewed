#!/usr/bin/env bash
# Visual Cryptography & Steganography Toolkit — Launcher
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "╔══════════════════════════════════════════════════════╗"
echo "║   Visual Cryptography & Steganography Toolkit        ║"
echo "║   Python · Pillow · NumPy · Streamlit                ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "❌  python3 not found. Install Python 3.9+ and re-run."
    exit 1
fi

# Virtual env
if [ ! -d ".venv" ]; then
    echo "📦  Creating virtual environment..."
    python3 -m venv .venv
fi

source .venv/bin/activate

# Install deps
echo "📥  Installing dependencies..."
pip install -q -r requirements.txt

# Run
echo ""
echo "🚀  Launching dashboard at http://localhost:8501"
echo "    Press Ctrl+C to stop."
echo ""
streamlit run app.py --server.port 8501 --server.headless false
