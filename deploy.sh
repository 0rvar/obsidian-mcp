#!/usr/bin/env bash
set -euo pipefail

# Builds the image on server's buildkitd, pushes it to server's local
# registry, pulls it there and restarts the service.

# The pod and its container are both named obsidian-mcp; defined in
# hosts/server/features/obsidian-mcp.nix in the config repo (the config repo).
SERVICE="podman-obsidian-mcp-obsidian-mcp.service"
# The host port the unit publishes, for the health check after the restart.
PORT=8790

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

log "Pulling and restarting $SERVICE on $HOST..."
if ! ssh "$HOST" "sudo podman pull $IMAGE && sudo systemctl restart $SERVICE"; then
  log "ERROR: pull or restart failed"
  echo "  Logs: ssh $HOST \"sudo journalctl -u $SERVICE -n 100 --no-pager\""
  exit 1
fi

for _ in $(seq 1 30); do
  if out=$(ssh "$HOST" "curl -sf --max-time 5 http://127.0.0.1:$PORT/healthz"); then
    log "Deployed: $out"
    exit 0
  fi
  sleep 1
done
log "ERROR: no answer from /healthz after 30 s"
echo "  Logs: ssh $HOST \"sudo journalctl -u $SERVICE -n 100 --no-pager\""
exit 1
