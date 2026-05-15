#!/usr/bin/env bash
# deploy.sh — Comment Wall automated deployment with Docker + rollback
# Usage: ./deploy.sh [image_tag]
set -euo pipefail
trap 'echo "[!] Failed at line $LINENO"; rollback' ERR

IMAGE="comment-wall"
CONTAINER="comment-wall-app"
PORT="5050"
TAG="${1:-latest}"
NEW_IMAGE="${IMAGE}:${TAG}"
PREV_IMAGE="${IMAGE}:previous"
HEALTH_URL="http://127.0.0.1:${PORT}/"
HEALTH_TIMEOUT=20
LOG_FILE="deploy.log"

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"; }

rollback() {
    log "ROLLBACK: restoring previous container"
    docker stop "${CONTAINER}" 2>/dev/null || true
    docker rm "${CONTAINER}"   2>/dev/null || true
    if docker image inspect "${PREV_IMAGE}" &>/dev/null; then
        docker run -d \
            --name "${CONTAINER}" \
            -p "${PORT}:${PORT}" \
            "${PREV_IMAGE}"
        log "ROLLBACK complete — previous version is back up"
    else
        log "ROLLBACK: no previous image found — app is down"
    fi
    exit 1
}

# 1. Pre-flight
log "Pre-flight checks"
command -v docker >/dev/null || { log "Docker not found"; exit 1; }

# 2. Tag current image as previous
if docker image inspect "${NEW_IMAGE}" &>/dev/null; then
    log "Tagging current image as previous..."
    docker tag "${NEW_IMAGE}" "${PREV_IMAGE}"
fi

# 3. Stop and remove existing container
if docker ps -a --format '{{.Names}}' | grep -q "^${CONTAINER}$"; then
    log "Stopping existing container..."
    docker stop "${CONTAINER}"
    docker rm "${CONTAINER}"
fi

# 4. Build new image
log "Building Docker image ${NEW_IMAGE}..."
docker build -t "${NEW_IMAGE}" .

# 5. Run new container
log "Starting container..."
docker run -d \
    --name "${CONTAINER}" \
    -p "${PORT}:${PORT}" \
    "${NEW_IMAGE}"

# 6. Health check
log "Health-checking ${HEALTH_URL} (timeout ${HEALTH_TIMEOUT}s)"
HEALTHY=false
for i in $(seq 1 "$HEALTH_TIMEOUT"); do
    sleep 1
    if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
        log "HEALTHY after ${i}s — deployment SUCCESS tag=${TAG}"
        HEALTHY=true
        break
    fi
done

if [[ "$HEALTHY" == "false" ]]; then
    log "Health-check FAILED"
    rollback
fi

exit 0