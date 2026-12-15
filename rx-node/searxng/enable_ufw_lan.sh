#!/usr/bin/env bash
# Restrict SearXNG port 8888/tcp to a private LAN subnet or single trusted client IP via UFW.
# Usage:
#   sudo ./enable_ufw_lan.sh --subnet <PRIVATE_LAN_CIDR>
#   sudo ./enable_ufw_lan.sh --client-ip 192.168.1.50
set -euo pipefail

TARGET_CIDR=""
PORT="8888"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --subnet|--client-ip)
      TARGET_CIDR="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-8888}"
      shift 2
      ;;
    *)
      echo "Usage: sudo $0 (--subnet <PRIVATE_LAN_CIDR> | --client-ip 192.168.1.50) [--port 8888]" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$TARGET_CIDR" ]]; then
  echo "Error: specify --subnet <PRIVATE_LAN_CIDR> or --client-ip 192.168.1.50." >&2
  exit 1
fi

# Enforce RFC1918 private LAN ranges only (never expose SearXNG publicly).
if [[ ! "$TARGET_CIDR" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
  echo "Error: '$TARGET_CIDR' is not an RFC1918 private LAN range. Refusing public exposure." >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run with sudo." >&2
  exit 1
fi

ufw allow from "$TARGET_CIDR" to any port "$PORT" proto tcp comment "SearXNG LAN JSON API"
ufw status verbose
