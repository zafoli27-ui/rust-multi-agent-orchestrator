#!/usr/bin/env bash
# Restrict ATS Worker noVNC (6080/tcp) and API (8890/tcp) to a private RFC1918 LAN subnet or host via UFW.
# Usage:
#   sudo ./enable_ufw_novnc.sh --subnet <PRIVATE_LAN_CIDR>
#   sudo ./enable_ufw_novnc.sh --client-ip 192.168.1.50
set -euo pipefail

TARGET_CIDR=""
NOVNC_PORT="6080"
API_PORT="8890"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --subnet|--client-ip)
      TARGET_CIDR="${2:-}"
      shift 2
      ;;
    --novnc-port)
      NOVNC_PORT="${2:-6080}"
      shift 2
      ;;
    --api-port)
      API_PORT="${2:-8890}"
      shift 2
      ;;
    *)
      echo "Usage: sudo $0 (--subnet <PRIVATE_LAN_CIDR> | --client-ip 192.168.1.50) [--novnc-port 6080] [--api-port 8890]" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$TARGET_CIDR" ]]; then
  echo "Error: specify --subnet <PRIVATE_LAN_CIDR> or --client-ip 192.168.1.50." >&2
  exit 1
fi

# Enforce RFC1918 private LAN ranges only (never expose noVNC or worker API publicly).
if [[ ! "$TARGET_CIDR" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
  echo "Error: '$TARGET_CIDR' is not an RFC1918 private LAN range. Refusing public exposure." >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run with sudo." >&2
  exit 1
fi

ufw allow from "$TARGET_CIDR" to any port "$NOVNC_PORT" proto tcp comment "ATS Worker noVNC LAN"
ufw allow from "$TARGET_CIDR" to any port "$API_PORT" proto tcp comment "ATS Worker API LAN"
ufw status verbose
