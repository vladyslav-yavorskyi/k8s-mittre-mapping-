#!/usr/bin/env bash
# Tworzy ns bench, generator execve i nginx.
cd "$(dirname "$0")/.." || exit 1
source config.env
source lib.sh

export NS_BENCH EXECVE_RATE WORKER_LABEL_KEY
VARS='$NS_BENCH $EXECVE_RATE $WORKER_LABEL_KEY'

log "Tworzę namespace ${NS_BENCH}"
kc apply -f load/ns-bench.yaml >/dev/null

log "Aplikuję generator execve (tempo ${EXECVE_RATE}/s na węzeł)"
envsubst "${VARS}" < load/execve-ds.yaml | kc apply -f - >/dev/null

log "Aplikuję nginx (cel HTTP)"
envsubst "${VARS}" < load/nginx-ds.yaml | kc apply -f - >/dev/null

wait_ds_ready "${NS_BENCH}" bench-nginx 120
wait_ds_ready "${NS_BENCH}" bench-execve 120
log "Baza obciążenia gotowa (execve + nginx na węzłach roboczych)."

