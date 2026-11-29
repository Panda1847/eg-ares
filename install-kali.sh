#!/usr/bin/env bash
# EG-OS Ares — Kali Edition one-shot installer
# Optimized for Kali Linux: apt deps, system Tor, Ollama, hotter defaults.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

MODEL="${ARES_MODEL:-qwen2.5:1.5b}"
WITH_JS=1
SKIP_OLLAMA=0

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'USAGE'
Usage: ./install-kali.sh [--no-js] [--skip-ollama] [--model NAME]
  --no-js          Skip Playwright and browser installation
  --skip-ollama    Do not install or pull Ollama models
  --model NAME     Ollama model (default: qwen2.5:1.5b)
USAGE
  exit 0
fi

for arg in "$@"; do
  case "$arg" in
    --no-js) WITH_JS=0 ;;
    --skip-ollama) SKIP_OLLAMA=1 ;;
    --model) : ;; # handled below
  esac
done
args=("$@")
for i in "${!args[@]}"; do
  if [[ "${args[$i]}" == "--model" && $((i+1)) -lt ${#args[@]} ]]; then
    MODEL="${args[$((i+1))]}"
  fi
done

echo "============================================"
echo " EG-OS Ares Kali Edition ${MODEL}"
echo "============================================"

# --- apt packages (Kali/Debian) ---
if command -v apt-get >/dev/null 2>&1; then
  echo "[+] Installing system packages (may prompt for sudo)..."
  SUDO=""
  [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"
  $SUDO apt-get update -qq || true
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -qq \
    python3 python3-venv python3-pip python3-lxml \
    tor torsocks \
    curl ca-certificates \
    build-essential libxml2-dev libxslt1-dev \
    2>/dev/null || echo "[*] apt install partial — continue with what we have"
else
  echo "[*] apt-get not found — assuming deps already present"
fi

# Tor: enable if systemd present
if command -v systemctl >/dev/null 2>&1; then
  sudo systemctl enable --now tor 2>/dev/null || \
    sudo service tor start 2>/dev/null || true
fi

# --- Python package via generic installer ---
export ARES_MODEL="$MODEL"
EXTRA=()
[[ "$WITH_JS" -eq 1 ]] && EXTRA+=(--js)
[[ "$SKIP_OLLAMA" -eq 1 ]] && EXTRA+=(--skip-ollama)
EXTRA+=(--model "$MODEL")

chmod +x install.sh
./install.sh "${EXTRA[@]}"

# Kali-flavored env overrides (hotter AI defaults already in ares.env from install.sh)
if [[ -f ares.env ]]; then
  grep -q ARES_KALI ares.env 2>/dev/null || cat >> ares.env << 'ENV'

# Kali Edition
export ARES_KALI=1
ENV
fi

echo
echo "============================================"
echo " Kali Edition ready"
echo "============================================"
echo "  ./ares --self-test"
echo "  ./ares -q \"topic\" -a 25 -m 80 --ai --js -o run1 --sqlite"
echo "  Tor: system service or SOCKS 9050"
echo
