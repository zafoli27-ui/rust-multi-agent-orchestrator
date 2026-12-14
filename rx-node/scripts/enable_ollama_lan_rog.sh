#!/usr/bin/env bash
set -euo pipefail

# Expose local Ollama API on LAN port 11434 restricted via UFW strictly to a single trusted client IP.
# Preserves all existing ROCm, Flash Attention, KV cache, VRAM margin, and OLLAMA_NO_CLOUD=1 settings.
#
# Usage:
#   sudo ./scripts/enable_ollama_lan_rog.sh --client-ip <ROG_LAN_IP>
#   # or:
#   sudo ROG_CLIENT_IP=<ROG_LAN_IP> ./scripts/enable_ollama_lan_rog.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OVERRIDE_FILE="/etc/systemd/system/ollama.service.d/override.conf"
DESKTOP_FILE="/etc/systemd/system/ollama.service.d/desktop.conf"
BACKUP_DIR="$REPO_DIR/backups/ollama-config"
CLIENT_IP="${ROG_CLIENT_IP:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --client-ip)
      CLIENT_IP="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: sudo $0 --client-ip <TRUSTED_CLIENT_IPV4>"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run with sudo: sudo $0 --client-ip <TRUSTED_CLIENT_IPV4>" >&2
  exit 1
fi

if [[ -z "$CLIENT_IP" ]] || ! [[ "$CLIENT_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "Error: provide a valid IPv4 address via --client-ip <IP> or ROG_CLIENT_IP=<IP>." >&2
  exit 1
fi

echo "=== 1. Backing up existing Ollama drop-ins to $BACKUP_DIR ==="
install -d -m 755 "$BACKUP_DIR"
if [[ -f "$OVERRIDE_FILE" && ! -f "$BACKUP_DIR/override.conf.pre-lan" ]]; then
  cp -p "$OVERRIDE_FILE" "$BACKUP_DIR/override.conf.pre-lan"
fi
if [[ -f "$DESKTOP_FILE" && ! -f "$BACKUP_DIR/desktop.conf.pre-lan" ]]; then
  cp -p "$DESKTOP_FILE" "$BACKUP_DIR/desktop.conf.pre-lan"
fi

echo "=== 2. Updating $OVERRIDE_FILE (OLLAMA_HOST=0.0.0.0:11434) ==="
cat <<'EOF' > "$OVERRIDE_FILE"
[Service]
Environment="OLLAMA_FLASH_ATTENTION=1"
Environment="OLLAMA_KV_CACHE_TYPE=q8_0"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_CONTEXT_LENGTH=32768"
Environment="OLLAMA_KEEP_ALIVE=30m"
Environment="OLLAMA_IGPU_ENABLE=0"
Environment="OLLAMA_VULKAN=false"
Environment="OLLAMA_NO_CLOUD=1"
Environment="OLLAMA_HOST=0.0.0.0:11434"
EOF
chmod 644 "$OVERRIDE_FILE"

echo "--- Current desktop.conf (preserved) ---"
cat "$DESKTOP_FILE"

echo "=== 3. Reloading systemd and restarting ollama.service ==="
systemctl daemon-reload
systemctl enable ollama >/dev/null 2>&1 || true
systemctl restart ollama

echo "ollama enabled: $(systemctl is-enabled ollama)"
echo "ollama active : $(systemctl is-active ollama)"
ss -tlnp | grep ':11434' || { echo "ERROR: Ollama is not listening on :11434" >&2; exit 1; }

echo "=== 4. Configuring UFW strictly for $CLIENT_IP -> TCP 11434 ==="
if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null || ss -tln | grep -q ':22 '; then
  echo "SSH detected — preserving TCP/22 rule."
  ufw allow 22/tcp comment 'Preserve SSH access'
fi

ufw default deny incoming
ufw default allow outgoing
ufw allow from "$CLIENT_IP" to any port 11434 proto tcp comment 'Ollama API for trusted LAN workstation'
ufw --force enable
ufw status verbose

echo "=== 5. Local endpoint verification ==="
curl -fsS http://127.0.0.1:11434/api/version && echo ""
echo "DONE: Ollama LAN access configured strictly for $CLIENT_IP on TCP 11434."
