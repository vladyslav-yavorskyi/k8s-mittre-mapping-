#!/usr/bin/env bash
# ./k6.sh launch <sekundy> <job> | collect <job>
cd "$(dirname "$0")/.." || exit 1
source config.env
source lib.sh

MODE="${1:?launch|collect}"

if [[ "${MODE}" == "launch" ]]; then
  DURATION="${2:?podaj czas trwania w s}"
  K6_JOB_NAME="${3:?podaj nazwę joba}"
  export NS_BENCH WORKER_LABEL_KEY HTTP_ARRIVAL_RATE HTTP_PREALLOC_VUS HTTP_MAX_VUS
  export K6_JOB_NAME K6_DURATION="${DURATION}"
  export K6_DEADLINE="$(( DURATION + 180 ))"
  VARS='$NS_BENCH $WORKER_LABEL_KEY $HTTP_ARRIVAL_RATE $HTTP_PREALLOC_VUS $HTTP_MAX_VUS $K6_JOB_NAME $K6_DURATION $K6_DEADLINE'

  kc -n "${NS_BENCH}" create cm bench-k6-script \
    --from-file=k6-script.js=load/k6-script.js \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  kc -n "${NS_BENCH}" delete job "${K6_JOB_NAME}" --ignore-not-found >/dev/null 2>&1
  envsubst "${VARS}" < load/k6-job.yaml | kc apply -f - >/dev/null
  log "k6 start: ${K6_JOB_NAME} (tempo ${HTTP_ARRIVAL_RATE}/s/węzeł, ${DURATION}s) — bez blokowania"
  exit 0
fi

if [[ "${MODE}" == "collect" ]]; then
  K6_JOB_NAME="${2:?podaj nazwę joba}"
  LOGF="${OUT_DIR}/k6_${K6_JOB_NAME}.log"
  : > "${LOGF}"
  PODS=$(kc -n "${NS_BENCH}" get pods \
    -l "batch.kubernetes.io/job-name=${K6_JOB_NAME}" -o name 2>/dev/null)
  [[ -z "${PODS}" ]] && PODS=$(kc -n "${NS_BENCH}" get pods \
    -l "job-name=${K6_JOB_NAME}" -o name 2>/dev/null)
  for p in ${PODS}; do
    kc -n "${NS_BENCH}" logs "${p}" 2>/dev/null | grep 'K6SUMMARY' >> "${LOGF}" || true
  done
  if [[ -s "${LOGF}" ]]; then
    cat "${LOGF}" >&2
  else
    log "OSTRZEŻENIE: brak podsumowań k6 w logach (${K6_JOB_NAME}) — sprawdź pody:"
    log "  kubectl -n ${NS_BENCH} get pods -l bench.local/component=k6"
    log "  kubectl -n ${NS_BENCH} logs -l bench.local/component=k6 --tail=20"
  fi
  log "k6 podsumowania -> ${LOGF}"
  exit 0
fi

die "Nieznany tryb: ${MODE} (launch|collect)"

