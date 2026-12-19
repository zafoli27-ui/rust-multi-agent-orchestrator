#!/usr/bin/env bash
# Launch persistent Xvfb (:99) + optional WM + localhost x11vnc + noVNC/websockify (:6080)
# together with the non-blocking Playwright ATS Worker API (:8890).
set -euo pipefail

# Never leak the host GNOME Wayland session into x11vnc or Xvfb-hosted Chromium.
unset WAYLAND_DISPLAY XDG_SESSION_TYPE

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RX_NODE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

# Load local .env safely without printing any secret values.
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

ATS_DISPLAY="${ATS_DISPLAY:-:99}"
ATS_WORKER_HOST="${ATS_WORKER_HOST:-0.0.0.0}"
ATS_WORKER_PORT="${ATS_WORKER_PORT:-8890}"
NOVNC_PORT="${NOVNC_PORT:-6080}"
ATS_PROFILE_DIR="${ATS_PROFILE_DIR:-$SCRIPT_DIR/chromium-profile}"
ATS_STORAGE_DIR="${ATS_STORAGE_DIR:-$SCRIPT_DIR/artifacts}"
NOVNC_WEB_DIR="${NOVNC_WEB_DIR:-/usr/share/novnc}"

# Resolve relative paths against ats_worker/
if [[ "$ATS_PROFILE_DIR" != /* ]]; then
  ATS_PROFILE_DIR="$SCRIPT_DIR/${ATS_PROFILE_DIR#./}"
fi
if [[ "$ATS_STORAGE_DIR" != /* ]]; then
  ATS_STORAGE_DIR="$SCRIPT_DIR/${ATS_STORAGE_DIR#./}"
fi

mkdir -p "$ATS_PROFILE_DIR" "$ATS_STORAGE_DIR/uploads" "$ATS_STORAGE_DIR/screenshots"
chmod 700 "$ATS_PROFILE_DIR" "$ATS_STORAGE_DIR" "$ATS_STORAGE_DIR/uploads" "$ATS_STORAGE_DIR/screenshots"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if [[ "${ATS_SKIP_DISPLAY:-0}" != "1" ]]; then
  MISSING=()
  for bin in Xvfb x11vnc websockify; do
    command -v "$bin" >/dev/null 2>&1 || MISSING+=("$bin")
  done
  [[ -d "$NOVNC_WEB_DIR" ]] || MISSING+=("novnc ($NOVNC_WEB_DIR)")

  if [[ "${#MISSING[@]}" -gt 0 ]]; then
    echo "Error: missing display/noVNC components: ${MISSING[*]}" >&2
    echo "Install them once with:" >&2
    echo "  sudo apt-get update && sudo apt-get install -y xvfb x11vnc novnc websockify openbox" >&2
    exit 1
  fi

  DISPLAY_NUM="${ATS_DISPLAY#:}"
  DISPLAY_NUM="${DISPLAY_NUM%%.*}"
  if [[ ! "$DISPLAY_NUM" =~ ^[0-9]+$ ]]; then
    echo "Error: invalid ATS_DISPLAY '$ATS_DISPLAY' (expected e.g. :99)" >&2
    exit 1
  fi
  X11_SOCKET="/tmp/.X11-unix/X${DISPLAY_NUM}"

  echo "[info] Starting Xvfb on $ATS_DISPLAY (1440x900x24)..."
  Xvfb "$ATS_DISPLAY" -screen 0 1440x900x24 -nolisten tcp -ac &
  XVFB_PID="$!"
  PIDS+=("$XVFB_PID")

  # Wait dynamically for Xvfb's Unix socket (up to 10s).
  READY=0
  for _ in $(seq 1 50); do
    if ! kill -0 "$XVFB_PID" 2>/dev/null; then
      echo "Error: Xvfb exited unexpectedly before creating $X11_SOCKET" >&2
      exit 1
    fi
    if [[ -S "$X11_SOCKET" ]]; then
      READY=1
      break
    fi
    sleep 0.2
  done
  if [[ "$READY" -ne 1 ]]; then
    echo "Error: timed out waiting for Xvfb socket $X11_SOCKET" >&2
    exit 1
  fi

  export DISPLAY="$ATS_DISPLAY"

  if command -v openbox >/dev/null 2>&1; then
    openbox &
    PIDS+=("$!")
  elif command -v fluxbox >/dev/null 2>&1; then
    fluxbox &
    PIDS+=("$!")
  fi

  echo "[info] Starting localhost-only x11vnc on 127.0.0.1:5900 (display $ATS_DISPLAY)..."
  x11vnc -display "$ATS_DISPLAY" -localhost -listen 127.0.0.1 -listen6 ::1 -rfbport 5900 -forever -shared -nopw -noxdamage -noxrecord &
  X11VNC_PID="$!"
  PIDS+=("$X11VNC_PID")

  # Confirm x11vnc stays alive and 127.0.0.1:5900 actually accepts TCP connections (up to 8s).
  VNC_READY=0
  for _ in $(seq 1 40); do
    if ! kill -0 "$X11VNC_PID" 2>/dev/null; then
      echo "Error: x11vnc exited unexpectedly before opening 127.0.0.1:5900" >&2
      exit 1
    fi
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 5900), timeout=0.5); s.close()" 2>/dev/null; then
      VNC_READY=1
      break
    fi
    sleep 0.2
  done
  if [[ "$VNC_READY" -ne 1 ]]; then
    echo "Error: timed out waiting for x11vnc TCP listener on 127.0.0.1:5900" >&2
    exit 1
  fi

  echo "[info] Starting websockify/noVNC on 0.0.0.0:${NOVNC_PORT} -> 127.0.0.1:5900..."
  websockify --web "$NOVNC_WEB_DIR" "0.0.0.0:${NOVNC_PORT}" 127.0.0.1:5900 &
  PIDS+=("$!")
  sleep 0.5
else
  echo "[warn] ATS_SKIP_DISPLAY=1 — skipping Xvfb/x11vnc/noVNC startup."
fi

export DISPLAY="${ATS_DISPLAY}"
export ATS_PROFILE_DIR
export ATS_STORAGE_DIR
export PYTHONPATH="$RX_NODE_DIR:$RX_NODE_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

echo "[info] Starting ATS Worker API on ${ATS_WORKER_HOST}:${ATS_WORKER_PORT}..."
"$RX_NODE_DIR/.venv/bin/uvicorn" ats_worker.worker:app \
  --host "$ATS_WORKER_HOST" \
  --port "$ATS_WORKER_PORT"
