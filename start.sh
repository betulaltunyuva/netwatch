#!/usr/bin/env bash
#
# NetWatch'u tek komutla kurar ve başlatır (Linux, macOS).
# Windows'taki start.ps1 ile aynı adımları izler.
#
#   ./start.sh                 kur, başlat, tarayıcıyı aç
#   ./start.sh --sudo          paket yakalama için root yetkisiyle başlat
#   ./start.sh --port 5050     başka port
#   ./start.sh --no-browser    tarayıcıyı açma
#   ./start.sh --check         yalnızca kur ve kontrol et

set -u

usage() {
    cat <<'EOF'
Usage: ./start.sh [--port N] [--no-browser] [--sudo] [--check]

Sets up and starts NetWatch: creates the virtual environment on the first
run, installs the packages again only when requirements.txt changes,
starts NetWatch and opens the dashboard.

  --port N       Port for the dashboard (same as NETWATCH_PORT)
  --no-browser   Do not open the browser
  --sudo         Start NetWatch with root rights, which live capture needs
  --check        Only set up and check; do not start NetWatch
EOF
}

# Renkler yalnızca terminalde kullanılır; dosyaya yazılan çıktı sade kalır.
if [ -t 1 ]; then
    CYAN=$(printf '\033[36m'); YELLOW=$(printf '\033[33m'); RED=$(printf '\033[31m'); RESET=$(printf '\033[0m')
else
    CYAN=""; YELLOW=""; RED=""; RESET=""
fi

step() { printf '%s==> %s%s\n' "$CYAN" "$1" "$RESET"; }
note() { printf '%s    %s%s\n' "$YELLOW" "$1" "$RESET"; }
fail() { printf '%sNetWatch could not start: %s%s\n' "$RED" "$1" "$RESET" >&2; exit 1; }

PORT_OPTION=""
OPEN_BROWSER=1
USE_SUDO=0
CHECK_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --port)
            [ $# -ge 2 ] || fail "--port needs a number."
            PORT_OPTION="$2"
            shift 2
            ;;
        --no-browser) OPEN_BROWSER=0; shift ;;
        --sudo) USE_SUDO=1; shift ;;
        --check) CHECK_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "unknown option $1" ;;
    esac
done

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac

    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

if [ -n "$PORT_OPTION" ]; then
    valid_port "$PORT_OPTION" || fail "--port must be a number between 1 and 65535."
    export NETWATCH_PORT="$PORT_OPTION"
fi

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR" || exit 1

VENV_DIR="venv"
STAMP="$VENV_DIR/.netwatch-requirements"

# Windows'ta (Git Bash) sanal ortamın düzeni farklıdır.
venv_python() {
    if [ -x "$VENV_DIR/bin/python" ]; then
        echo "$VENV_DIR/bin/python"
    elif [ -x "$VENV_DIR/Scripts/python.exe" ]; then
        echo "$VENV_DIR/Scripts/python.exe"
    fi
}

# Python 3.10 veya üstü aranır; Windows'taki Microsoft Store
# yer tutucusu sürüm yazmadığı için atlanır.
find_python() {
    for candidate in python3 python; do
        command -v "$candidate" >/dev/null 2>&1 || continue

        if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
            echo "$candidate"
            return 0
        fi
    done

    return 1
}

file_hash() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

PYTHON="$(venv_python)"

if [ -z "$PYTHON" ]; then
    if [ -e "$VENV_DIR" ]; then
        fail "The venv folder exists but has no Python in it. Delete or rename the venv folder and run this script again."
    fi

    SYSTEM_PYTHON="$(find_python)" ||
        fail "Python 3.10 or newer was not found. Install it with your package manager or from https://www.python.org/downloads/"

    step "Creating the virtual environment with $("$SYSTEM_PYTHON" --version 2>&1)"

    "$SYSTEM_PYTHON" -m venv "$VENV_DIR" ||
        fail "The virtual environment could not be created. On Debian or Ubuntu, install python3-venv first: sudo apt install python3-venv"

    PYTHON="$(venv_python)"
    [ -n "$PYTHON" ] || fail "The virtual environment could not be created."
fi

# Paketler yalnızca requirements.txt değiştiğinde yeniden kurulur.
HASH="$(file_hash requirements.txt)"
SAVED=""
# start.ps1 aynı dosyaya büyük harfle yazar.
[ -f "$STAMP" ] && SAVED="$(tr -d '[:space:]' < "$STAMP" | tr 'A-F' 'a-f')"

if [ "$HASH" != "$SAVED" ]; then
    step "Installing the packages in requirements.txt (this can take a minute)"

    "$PYTHON" -m pip install --quiet --disable-pip-version-check -r requirements.txt ||
        fail "The packages could not be installed. Check the internet connection and try again."

    echo "$HASH" > "$STAMP"
else
    step "Packages are up to date"
fi

if [ "$(id -u 2>/dev/null || echo 1)" != "0" ] && [ "$USE_SUDO" = "0" ]; then
    note "Running without root rights. If the dashboard shows Sample Data, run: ./start.sh --sudo"
fi

DASHBOARD_PORT=5000

if valid_port "${NETWATCH_PORT:-}"; then
    DASHBOARD_PORT="$NETWATCH_PORT"
fi

URL="http://127.0.0.1:$DASHBOARD_PORT"

if [ "$CHECK_ONLY" = "1" ]; then
    step "Setup is complete. Start NetWatch with: ./start.sh"
    exit 0
fi

port_in_use() {
    "$PYTHON" - "$1" <<'EOF'
import socket
import sys

with socket.socket() as client:
    client.settimeout(0.5)
    sys.exit(0 if client.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
EOF
}

if port_in_use "$DASHBOARD_PORT"; then
    fail "Port $DASHBOARD_PORT is already in use. If NetWatch is already running, open $URL; otherwise choose another port, for example: ./start.sh --port 5050"
fi

# Tarayıcı, panel cevap vermeye başlayınca açılır.
BROWSER_PID=""

open_browser() {
    for _ in $(seq 1 120); do
        if port_in_use "$DASHBOARD_PORT"; then
            if command -v xdg-open >/dev/null 2>&1; then
                xdg-open "$URL" >/dev/null 2>&1
            elif command -v open >/dev/null 2>&1; then
                open "$URL" >/dev/null 2>&1
            fi

            return
        fi

        sleep 0.5
    done
}

if [ "$OPEN_BROWSER" = "1" ]; then
    open_browser &
    BROWSER_PID=$!
fi

cleanup() {
    [ -n "$BROWSER_PID" ] && kill "$BROWSER_PID" >/dev/null 2>&1
}

trap cleanup EXIT

step "Starting NetWatch at $URL (press Ctrl+C to stop)"

if [ "$USE_SUDO" = "1" ] && [ "$(id -u)" != "0" ]; then
    # -E: NETWATCH_* değişkenleri root olarak çalışan uygulamaya da geçer.
    sudo -E "$PYTHON" app.py
else
    "$PYTHON" app.py
fi
