#!/usr/bin/env bash
set -euo pipefail

# Builds the image on server's buildkitd, pushes it to server's local
# registry and restarts the service there.

# Defined in hosts/server/features/obsidian-mcp.nix in the config repo.
SERVICE="podman-obsidian-mcp.service"

HOST="server"
BUILDER="server-builder"
IMAGE="localhost:5000/obsidian-mcp:latest"

cd "$(dirname "$0")"

START_TIME=$SECONDS
log() {
  local color="\033[36m" # cyan
  [[ "$*" == *ERROR* ]] && color="\033[31m"
  printf "${color}[%3d]\033[0m %s\n" $((SECONDS - START_TIME)) "$*"
}

if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  log "ERROR: buildx builder $BUILDER not found. Create it with:"
  echo "  docker buildx create --name $BUILDER --driver remote ssh://user@server"
  exit 1
fi

log "Building image on $BUILDER..."
docker buildx build --builder "$BUILDER" --platform linux/amd64 \
  -t "$IMAGE" -f Dockerfile --push .
log "Pushed to $IMAGE"

log "Pulling new image on $HOST..."
ssh "$HOST" "sudo podman pull $IMAGE"

log "Restarting $SERVICE..."
if ! ssh "$HOST" "sudo systemctl restart $SERVICE"; then
  log "ERROR: restart failed"
  echo "  Logs: ssh $HOST \"sudo journalctl -u $SERVICE -n 100 --no-pager\""
  exit 1
fi
log "Deployed"
