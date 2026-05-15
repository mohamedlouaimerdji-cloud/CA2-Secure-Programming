#!/usr/bin/env bash
# deploy.sh  --  Comment Wall lab automated deployment with rollback.
#
# Usage:
#   ./deploy.sh <git_ref>           # e.g. ./deploy.sh main
#
# Strategy:
#   1. Snapshot the currently-running lab (.venv + vuln.db -> ./previous/)
#   2. Pull the requested git ref into ./current/
#   3. Build a fresh venv and pip install
#   4. Start the app in the background, capture the PID
#   5. Health-check http://127.0.0.1:5050/ for up to HEALTH_TIMEOUT seconds
#   6. On failure: kill the new instance, restore previous, restart it.
set -euo pipefail
trap 'echo "[!] Failed at line $LINENO"; rollback' ERR

REF="${1:-main}"
APP_DIR="$(pwd)"
RUN_DIR="${APP_DIR}/current"
BAK_DIR="${APP_DIR}/previous"
PID_FILE="${APP_DIR}/app.pid"
LOG_FILE="${APP_DIR}/deploy.log"
HEALTH_URL="http://127.0.0.1:5050/"
HEALTH_TIMEOUT=20

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"; }

stop_running() {
    [[ -f "$PID_FILE" ]] || return 0
    local pid; pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
        log "Stopping running app (pid=$pid)"
        kill "$pid" 2>/dev/null || true
        sleep 1
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
}

rollback() {
    log "ROLLBACK: restoring previous deployment"
    stop_running
    if [[ -d "$BAK_DIR" ]]; then
        rm -rf "$RUN_DIR"
        mv "$BAK_DIR" "$RUN_DIR"
        ( cd "$RUN_DIR/vuln-demo/vuln-demo" && \
  nohup .venv/bin/python app.py > ../app.out 2>&1 & echo $! > "$PID_FILE" )
        log "ROLLBACK complete — previous version is back up"
    else
        log "ROLLBACK: no previous deployment to restore"
    fi
    exit 1
}

# 1. Pre-flight
log "Pre-flight checks  (target ref=$REF)"
command -v git    >/dev/null || { log "git not found"; exit 1; }
command -v python3 >/dev/null || { log "python3 not found"; exit 1; }

# 2. Snapshot current
if [[ -d "$RUN_DIR" ]]; then
    log "Snapshotting current -> previous"
    rm -rf "$BAK_DIR"
    cp -a "$RUN_DIR" "$BAK_DIR"
fi

# 3. Stop running, fetch new code
stop_running
log "Fetching ref=$REF"
if [[ -d "$RUN_DIR/.git" ]]; then
    ( cd "$RUN_DIR" && git fetch --all && git checkout "$REF" && git pull )
else
    rm -rf "$RUN_DIR"
    git clone --branch "$REF" --depth 1 \
        https://github.com/mohamedlouaimerdji-cloud/CA2-Secure-Programming.git "$RUN_DIR"
fi

# 4. Build venv & install
log "Creating venv & installing requirements"
python3 -m venv "$RUN_DIR/.venv"
"$RUN_DIR/.venv/Scripts/pip" install -r "$RUN_DIR/vuln-demo/vuln-demo/requirements.txt" -q

# 5. Start in background
log "Starting app"
( cd "$RUN_DIR/vuln-demo/vuln-demo" && \
  nohup .venv/Scripts/python app.py > ../app.out 2>&1 & echo $! > "$PID_FILE" ) 

# 6. Health-check
log "Health-checking ${HEALTH_URL} (timeout ${HEALTH_TIMEOUT}s)"
for i in $(seq 1 "$HEALTH_TIMEOUT"); do
    if curl -fsS "$HEALTH_URL" >/dev/null 2>&1; then
        log "HEALTHY after ${i}s — deployment SUCCESS  ref=${REF}"
        # Successful deploy — keep BAK_DIR so the next deploy can roll back to it.
        exit 0
    fi
    sleep 1
done

log "Health-check FAILED"
rollback
"""