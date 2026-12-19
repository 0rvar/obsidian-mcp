#!/usr/bin/env bash
set -euo pipefail

# Builds the image on the server's buildkitd, pushes it to the server's local
# registry, pulls it there and restarts the service.
#
# Where to deploy comes from deploy.env next to this script (not in git):
#   DEPLOY_HOST     ssh name of the server
#   DEPLOY_BUILDER  buildx builder that runs on it
#   DEPLOY_IMAGE    image name as the server's registry knows it

# The pod and its container are both named obsidian-mcp; defined in
# the config repo.
SERVICE="podman-obsidian-mcp-obsidian-mcp.service"
# The host port the unit publishes, for the health check after the restart.
PORT=8790

cd "$(dirname "$0")"

if [[ -f deploy.env ]]; then
  # shellcheck disable=SC1091
  source deploy.env
fi
HOST="${DEPLOY_HOST:?set DEPLOY_HOST in deploy.env}"
BUILDER="${DEPLOY_BUILDER:?set DEPLOY_BUILDER in deploy.env}"
IMAGE="${DEPLOY_IMAGE:?set DEPLOY_IMAGE in deploy.env}"

START_TIME=$SECONDS
log() {
  local color="\033[36m" # cyan
  [[ "$*" == *ERROR* ]] && color="\033[31m"
  printf "${color}[%3d]\033[0m %s\n" $((SECONDS - START_TIME)) "$*"
}

if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  log "ERROR: buildx builder $BUILDER not found. Create it with:"
  echo "  docker buildx create --name $BUILDER --driver remote ssh://<user>@$HOST"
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
