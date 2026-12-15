#!/usr/bin/env bash
# Generate local SearXNG settings.yml + .env with a random secret_key (never tracked in Git).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/settings.yml.example"
TARGET="$SCRIPT_DIR/settings.yml"
ENV_FILE="$SCRIPT_DIR/.env"

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
  esac
done

SECRET_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

if [[ ! -f "$TARGET" || "$FORCE" -eq 1 ]]; then
  sed "s/REPLACE_WITH_LOCAL_RANDOM_HEX_SECRET/$SECRET_HEX/" "$TEMPLATE" > "$TARGET"
  chmod 600 "$TARGET"
  echo "[ok] Generated $TARGET (mode 600) with random 256-bit secret_key."
else
  echo "[skip] $TARGET already exists (use --force to regenerate)."
fi

if [[ ! -f "$ENV_FILE" || "$FORCE" -eq 1 ]]; then
  printf 'SEARXNG_SECRET=%s\n' "$SECRET_HEX" > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "[ok] Generated $ENV_FILE (mode 600)."
else
  echo "[skip] $ENV_FILE already exists (use --force to regenerate)."
fi

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  echo "[info] Docker Compose detected. Starting SearXNG on 0.0.0.0:8888..."
  (cd "$SCRIPT_DIR" && docker compose up -d)
else
  echo "[warn] Docker Compose not found on host."
  echo "       Option A (Docker): sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 && sudo usermod -aG docker \$USER"
  echo "       Option B (User-space Python fallback): run SearXNG from $SCRIPT_DIR/.venv using SEARXNG_SETTINGS_PATH=$TARGET"
fi
