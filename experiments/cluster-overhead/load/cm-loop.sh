#!/usr/bin/env bash
# Tworzy i usuwa ConfigMapy w stałym tempie (zdarzenia audytu). Uruchamiany z hosta.
cd "$(dirname "$0")/.." || exit 1
source config.env
source lib.sh

RATE="${1:-${CM_RATE}}"
interval=$(awk "BEGIN{print 1/${RATE}}")
log "cm-loop: tempo ${RATE} op/s (create+delete) w ns ${NS_BENCH}"

cleanup() {
  log "cm-loop: sprzątanie ConfigMap bench-cm-*"
  kc -n "${NS_BENCH}" delete cm -l bench.local/component=cm-churn \
    --ignore-not-found >/dev/null 2>&1 || true
  exit 0
}
trap cleanup TERM INT

i=0
while true; do
  name="bench-cm-$(( i % 20 ))"
  kc -n "${NS_BENCH}" create cm "${name}" \
    --from-literal=k=v --dry-run=client -o yaml 2>/dev/null \
    | sed 's/^  name: .*/&\n  labels:\n    bench.local\/component: cm-churn/' \
    | kc apply -f - >/dev/null 2>&1 || true
  kc -n "${NS_BENCH}" delete cm "${name}" --ignore-not-found >/dev/null 2>&1 || true
  i=$(( i + 1 ))
  sleep "${interval}"
done

