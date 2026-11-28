#!/usr/bin/env bash
# ./02-calibrate.sh [sekundy] — dobór temp obciążenia (cel: CPU workerów w V0 ok. 30-50%).
cd "$(dirname "$0")" || exit 1
source config.env; source lib.sh; mkdirs
CAL_SEC="${1:-90}"

log "Ustawiam V0 (baseline bez systemu)"
./variants.sh v0 >/dev/null 2>&1 || ./variants.sh v0

bash load/start.sh
bash load/cm-loop.sh "${CM_RATE}" & CM=$!
bash load/k6.sh launch "${CAL_SEC}" k6-cal
T0=$(epoch)
log "Obciążenie ${CAL_SEC}s (execve=${EXECVE_RATE}/s  http=${HTTP_ARRIVAL_RATE}/s/węzeł  cm=${CM_RATE}/s)..."
sleep "${CAL_SEC}"; T1=$(epoch)
kill -TERM "${CM}" 2>/dev/null; wait "${CM}" 2>/dev/null

echo "=== CPU workerów w oknie ${CAL_SEC}s ==="
for i in "${NODE_WORKER1_INSTANCE}" "${NODE_WORKER2_INSTANCE}"; do
  v=$(curl -s -G "${PROM_URL}/api/v1/query" \
    --data-urlencode "query=sum(increase(node_cpu_seconds_total{mode!=\"idle\",instance=\"${i}\"}[${CAL_SEC}s]))/${CAL_SEC}/${WORKER_VCPU}*100" \
    --data-urlencode "time=${T1}" | jq -r '.data.result[0].value[1] // "nan"')
  awk -v i="${i}" -v v="${v}" 'BEGIN{ if(v=="nan") printf "  %s  CPU=nan\n",i; else printf "  %s  CPU=%.1f%%\n",i,v }'
done

sleep 20; bash load/k6.sh collect k6-cal
echo "=== k6 ==="; cat "${OUT_DIR}/k6_k6-cal.log" 2>/dev/null || true
bash load/stop.sh
log "Poza 30-50%? Zmień tempa w config.env i uruchom ponownie. W zakresie -> ./03-measure.sh full"

