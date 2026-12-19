#!/usr/bin/env bash
# Generate local .env (with random RX_WORKER_TOKEN, chmod 600), isolated profile dirs,
# and user systemd unit rx-ats-worker.service. Never commits secrets to Git.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/.env.example"
ENV_FILE="$SCRIPT_DIR/.env"
PROFILE_DIR="$SCRIPT_DIR/chromium-profile"
STORAGE_DIR="$SCRIPT_DIR/artifacts"
SYSTEMD_DIR="$HOME/.config/systemd/user"
SERVICE_FILE="$SYSTEMD_DIR/rx-ats-worker.service"

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
  esac
done

chmod +x "$SCRIPT_DIR/start_stack.sh" "$SCRIPT_DIR/enable_ufw_novnc.sh"

mkdir -p "$PROFILE_DIR" "$STORAGE_DIR/uploads" "$STORAGE_DIR/screenshots"
chmod 700 "$PROFILE_DIR" "$STORAGE_DIR" "$STORAGE_DIR/uploads" "$STORAGE_DIR/screenshots"

if [[ ! -f "$ENV_FILE" || "$FORCE" -eq 1 ]]; then
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  sed "s/REPLACE_WITH_LOCAL_RANDOM_TOKEN/$TOKEN/" "$TEMPLATE" > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "[ok] Generated $ENV_FILE (mode 600) with random 256-bit RX_WORKER_TOKEN."
else
  echo "[skip] $ENV_FILE already exists (use --force to regenerate)."
fi

mkdir -p "$SYSTEMD_DIR"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=RX-Node Non-Blocking ATS Worker (Xvfb + noVNC :6080 + API :8890)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$SCRIPT_DIR
ExecStart=$SCRIPT_DIR/start_stack.sh
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
echo "[ok] Installed systemd user unit: $SERVICE_FILE"

MISSING=()
for bin in Xvfb x11vnc websockify; do
  command -v "$bin" >/dev/null 2>&1 || MISSING+=("$bin")
done
[[ -d /usr/share/novnc ]] || MISSING+=("novnc")

if [[ "${#MISSING[@]}" -eq 0 ]]; then
  echo "[info] All Xvfb/noVNC dependencies detected. Enabling rx-ats-worker.service..."
  systemctl --user enable --now rx-ats-worker.service
  systemctl --user is-active rx-ats-worker.service
else
  echo "[warn] Missing system packages for persistent display/noVNC: ${MISSING[*]}"
  echo "       Run once with sudo:"
  echo "         sudo apt-get update && sudo apt-get install -y xvfb x11vnc novnc websockify openbox"
  echo "       Then start the service:"
  echo "         systemctl --user enable --now rx-ats-worker.service"
fi
