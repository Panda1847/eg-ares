#!/usr/bin/env bash
# EG-OS Ares — One-click installer
# Installs Python package, configures Tor-friendly defaults,
# installs Ollama when possible, pulls a 6GB-RAM-friendly model.
#
# Usage:
#   ./install.sh
#   ./install.sh --js
#   ./install.sh --skip-ollama
#   ./install.sh --model qwen2.5:3b

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

VENV="${ROOT}/.venv"
PY="${VENV}/bin/python"
WITH_JS=0
SKIP_OLLAMA=0
# Default model: fits ~6GB devices with headroom for OS + Tor + Python
# (Q4 quant via Ollama; upgrade with --model qwen2.5:3b if you have free RAM)
ARES_MODEL="${ARES_MODEL:-qwen2.5:1.5b}"
ARES_ENDPOINT="${ARES_ENDPOINT:-http://127.0.0.1:11434/v1}"

for arg in "$@"; do
  case "$arg" in
    --js|--with-js) WITH_JS=1 ;;
    --skip-ollama) SKIP_OLLAMA=1 ;;
    --model)
      shift_model=1
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--js] [--skip-ollama] [--model NAME]"
      echo "  --js            Install Playwright (desktop only; skip on Termux)"
      echo "  --skip-ollama   Do not install or pull Ollama models"
      echo "  --model NAME    Ollama model (default: qwen2.5:1.5b for ~6GB RAM)"
      exit 0
      ;;
  esac
done

# Parse --model NAME
args=("$@")
for i in "${!args[@]}"; do
  if [[ "${args[$i]}" == "--model" && $((i+1)) -lt ${#args[@]} ]]; then
    ARES_MODEL="${args[$((i+1))]}"
  fi
done

is_termux() {
  [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d /data/data/com.termux ]] || [[ "$(uname -o 2>/dev/null || true)" == "Android" ]]
}

echo "============================================"
echo " EG-OS Ares — One-click install"
echo "============================================"
echo "Root:  $ROOT"
echo "Model: $ARES_MODEL (6GB-friendly default unless overridden)"
echo

# ---------- Python ----------
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 not found (need 3.9+)."
  exit 1
fi
echo "[+] Python: $(python3 --version)"

if [[ ! -x "${VENV}/bin/python" ]]; then
  echo "[+] Creating virtualenv..."
  VENV_ERR="$(mktemp)"
  if ! python3 -m venv "$VENV" 2>"$VENV_ERR"; then
    echo "[!] Failed to create venv."
    echo "    Debian/Ubuntu: sudo apt install python3-venv"
    echo "    Termux:        pkg install python-venv"
    cat "$VENV_ERR" 2>/dev/null || true
    rm -f "$VENV_ERR"
    exit 1
  fi
  rm -f "$VENV_ERR"
else
  echo "[+] Reusing existing virtualenv"
fi

echo "[+] Bootstrapping pip..."
"$PY" -m ensurepip --upgrade >/dev/null 2>&1 || true
"$PY" -m pip install -q --upgrade pip setuptools wheel 2>/dev/null || true

echo "[+] Installing eg-ares..."
install_ok=0
if [[ "$WITH_JS" -eq 1 ]] && ! is_termux; then
  if "$PY" -m pip install -e ".[js]"; then install_ok=1; fi
else
  if "$PY" -m pip install -e .; then install_ok=1; fi
  if [[ "$WITH_JS" -eq 1 ]] && is_termux; then
    echo "[!] --js skipped on Termux/Android (Playwright not practical here)"
  fi
fi

if [[ "$install_ok" -eq 0 ]]; then
  echo "[!] Editable install failed — trying fallback..."
  "$PY" -m pip install -r requirements.txt
  PIP_NO_BUILD_ISOLATION=1 "$PY" -m pip install --no-build-isolation -e . 2>/dev/null || \
    "$PY" -m pip install --no-deps -e .
fi

if ! "$PY" -c "import ares_pkg" 2>/dev/null; then
  echo "[!] Package import failed after install."
  exit 1
fi

if [[ "$WITH_JS" -eq 1 ]] && ! is_termux; then
  echo "[+] Playwright Firefox..."
  "$PY" -m playwright install firefox || echo "[!] Playwright browser install failed"
fi

# Launcher
cat > "${ROOT}/ares" << EOF
#!/usr/bin/env bash
ROOT="${ROOT}"
# shellcheck disable=SC1091
[[ -f "\${ROOT}/ares.env" ]] && set -a && source "\${ROOT}/ares.env" && set +a
exec "\${ROOT}/.venv/bin/python" -m ares_pkg "\$@"
EOF
chmod +x "${ROOT}/ares"

# ---------- Ollama ----------
setup_ollama() {
  if [[ "$SKIP_OLLAMA" -eq 1 ]]; then
    echo "[*] Ollama setup skipped (--skip-ollama)"
    return 0
  fi

  if is_termux; then
    echo "[!] Termux/Android detected."
    echo "    Official Ollama does not support Android. Options:"
    echo "      1) Run Ollama on a PC/VPS and point ARES_AI_ENDPOINT at it"
    echo "      2) Use Ares without --ai (crawl still works fully)"
    echo "    Writing ares.env with defaults; set ARES_AI_ENDPOINT when you have a server."
    return 0
  fi

  if ! command -v ollama >/dev/null 2>&1; then
    echo "[+] Ollama not found — installing (official Linux/macOS script)..."
    if [[ "$(uname -s)" == "Darwin" ]]; then
      echo "    macOS: install from https://ollama.com/download or: brew install ollama"
      echo "    Then re-run: ./install.sh"
      return 0
    fi
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL https://ollama.com/install.sh | sh || {
        echo "[!] Ollama install script failed. Install manually: https://ollama.com"
        return 0
      }
    else
      echo "[!] curl missing — cannot auto-install Ollama"
      return 0
    fi
  else
    echo "[+] Ollama found: $(command -v ollama)"
  fi

  # Start server if not responding
  if ! curl -sf --max-time 2 "${ARES_ENDPOINT%/v1}/api/tags" >/dev/null 2>&1; then
    echo "[+] Starting ollama serve in background..."
    nohup ollama serve >/tmp/ares-ollama-serve.log 2>&1 &
    sleep 3
  fi

  if curl -sf --max-time 3 "${ARES_ENDPOINT%/v1}/api/tags" >/dev/null 2>&1; then
    echo "[+] Ollama API reachable at ${ARES_ENDPOINT}"
    echo "[+] Pulling model: ${ARES_MODEL} (suited for ~6GB RAM class)..."
    if ollama pull "${ARES_MODEL}"; then
      echo "[+] Model ready: ${ARES_MODEL}"
    else
      echo "[!] Pull failed for ${ARES_MODEL} — trying llama3.2:1b fallback..."
      ARES_MODEL="llama3.2:1b"
      ollama pull "${ARES_MODEL}" || echo "[!] Fallback pull failed — run: ollama pull qwen2.5:1.5b"
    fi
  else
    echo "[!] Ollama API not reachable yet. Start with: ollama serve"
    echo "    Then: ollama pull ${ARES_MODEL}"
  fi
}

setup_ollama

# ---------- Config file ----------
cat > "${ROOT}/ares.env" << EOF
# EG-OS Ares local config (sourced by ./ares launcher)
# Model chosen for ~6GB RAM devices (Q4 quant). Upgrade if you have more free RAM:
#   qwen2.5:3b   or   llama3.2:3b
export ARES_AI_ENDPOINT="${ARES_ENDPOINT}"
export ARES_AI_MODEL="${ARES_MODEL}"
export ARES_AI_KEY="ollama"
EOF
echo "[+] Wrote ${ROOT}/ares.env"

# ---------- Tor hint ----------
if command -v tor >/dev/null 2>&1; then
  echo "[+] tor binary present"
else
  echo "[*] tor not in PATH — install for live crawls:"
  if is_termux; then
    echo "      pkg install tor   OR use Orbot SOCKS on 9050"
  else
    echo "      Debian/Ubuntu: sudo apt install tor"
    echo "      Fedora:        sudo dnf install tor"
    echo "      macOS:         brew install tor"
  fi
fi

echo
echo "============================================"
echo " Install complete"
echo "============================================"
echo
echo "  ./ares --self-test"
echo "  ./ares -q \"privacy tools\" -a 10 -m 20 -o run1"
echo "  ./ares -q \"research\" -m 25 --ai --goal \"map sources\" -o run2"
echo
echo "AI endpoint: ${ARES_ENDPOINT}"
echo "AI model:    ${ARES_MODEL}"
echo "Config:      ${ROOT}/ares.env"
echo
echo "Tor SOCKS 9050 required for live crawls."
echo

echo "[+] Offline self-test..."
if "${ROOT}/ares" --self-test; then
  echo
  echo "[OK] Ares is ready."
  exit 0
else
  echo
  echo "[!] Self-test failed."
  exit 1
fi
