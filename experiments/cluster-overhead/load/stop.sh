#!/usr/bin/env bash
# Usuwa obciążenie z ns bench (namespace zostaje).
cd "$(dirname "$0")/.." || exit 1
source config.env
source lib.sh

log "Zatrzymuję obciążenie w ns ${NS_BENCH}"
kc -n "${NS_BENCH}" delete ds bench-execve bench-nginx --ignore-not-found >/dev/null 2>&1 || true
kc -n "${NS_BENCH}" delete job -l bench.local/component=k6 --ignore-not-found >/dev/null 2>&1 || true
kc -n "${NS_BENCH}" delete cm -l bench.local/component=cm-churn --ignore-not-found >/dev/null 2>&1 || true
log "Obciążenie zatrzymane (ns ${NS_BENCH} zachowany)."

