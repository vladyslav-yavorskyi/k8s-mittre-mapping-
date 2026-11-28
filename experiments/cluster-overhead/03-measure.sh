#!/usr/bin/env bash
# ./03-measure.sh dryrun|full — pomiar V0/V1/V2 z przeplotem, na końcu przywraca V2.
cd "$(dirname "$0")" || exit 1
source config.env
source lib.sh
mkdirs
command -v envsubst >/dev/null || die "envsubst wymagany (pakiet gettext-base)"

MODE="${1:?użycie: $0 dryrun|full}"
case "${MODE}" in
  dryrun) WIN="${DRYRUN_WINDOW_SEC}"; WARM="${DRYRUN_WARMUP_SEC}"; REPS_N=1;;
  full)   WIN="${WINDOW_SEC}";        WARM="${WARMUP_SEC}";        REPS_N="${REPEATS}";;
  *) die "nieznany tryb: ${MODE}";;
esac

STAMP=$(date +%Y%m%d-%H%M%S)
TS_CSV="${OUT_DIR}/okna_${MODE}_${STAMP}.csv"
RUNLOG="${OUT_DIR}/przebieg_${MODE}_${STAMP}.log"
echo "variant,rep,window_start_epoch,window_end_epoch,window_sec,start_iso,end_iso,k6_job" > "${TS_CSV}"
exec > >(tee -a "${RUNLOG}") 2>&1

log "TRYB=${MODE} okno=${WIN}s rozgrzewka=${WARM}s powtórzenia=${REPS_N}"
log "PRZYPOMNIENIE: na czas pomiaru ustaw scrape_interval=5s w Prometheusie."
log "Znaczniki okien -> ${TS_CSV}"

if [[ ! -f "${BACKUP_DIR}/tracingpolicies.yaml" ]]; then
  log "Brak backupu — wykonuję ./variants.sh backup"
  ./variants.sh backup
fi

run_one() {
  local variant="$1" rep="$2"
  local k6job="k6-${variant}-r${rep}-${STAMP}"
  log "########## ${variant^^} powtórzenie ${rep} ##########"

  ./variants.sh "${variant}" || die "przełączenie na ${variant} nie powiodło się"

  bash load/start.sh

  log "Rozgrzewka ${WARM}s (Tetragon wiąże metadane podów obciążenia)..."
  sleep "${WARM}"

  local t0 t1
  # długość okna odmierza sleep, nie zakończenie Joba k6
  bash load/cm-loop.sh "${CM_RATE}" & local CMPID=$!
  bash load/k6.sh launch "${WIN}" "${k6job}"
  t0=$(epoch)
  log "OKNO START ${variant} r${rep} @ ${t0} (okno ${WIN}s)"
  sleep "${WIN}"
  t1=$(epoch)
  log "OKNO KONIEC ${variant} r${rep} @ ${t1} (trwało $(( t1 - t0 ))s)"
  kill -TERM "${CMPID}" 2>/dev/null || true
  wait "${CMPID}" 2>/dev/null || true
  sleep 25
  bash load/k6.sh collect "${k6job}"
  log "OKNO KONIEC ${variant} r${rep} @ ${t1} (trwało $(( t1 - t0 ))s)"

  printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "${variant}" "${rep}" "${t0}" "${t1}" "${WIN}" \
    "$(date -d @${t0} +%Y-%m-%dT%H:%M:%S%z 2>/dev/null || date -r ${t0} 2>/dev/null)" \
    "$(date -d @${t1} +%Y-%m-%dT%H:%M:%S%z 2>/dev/null || date -r ${t1} 2>/dev/null)" \
    "${k6job}" >> "${TS_CSV}"

  bash load/stop.sh

  # obciążenie nie może wyzwalać mitygacji
  check_enforcement "${variant}" "${rep}" "${t0}"
}

check_enforcement() {
  local variant="$1" rep="$2" since_epoch="$3"
  local since_s=$(( $(epoch) - since_epoch + 30 ))
  log "Kontrola enforcementu wobec ns ${NS_BENCH} (${variant} r${rep})..."
  local hit=0
  if kc -n "${NS_TETRAGON}" logs ds/"${DS_TETRAGON}" --since="${since_s}s" --all-containers 2>/dev/null \
      | grep -Ei "${NS_BENCH}" | grep -Ei 'sigkill|override|enforce' | head -3; then
    log "UWAGA: Tetragon zalogował akcję dotyczącą ${NS_BENCH} — sprawdź wyżej!"; hit=1
  fi
  if kc -n "${NS_TALON}" logs deploy/"${DEPLOY_TALON}" --since="${since_s}s" 2>/dev/null \
      | grep -Ei "${NS_BENCH}" | grep -Ei 'terminate|delete|action' | head -3; then
    log "UWAGA: Talon zalogował akcję dotyczącą ${NS_BENCH} — sprawdź wyżej!"; hit=1
  fi
  [[ "${hit}" == "0" ]] && log "OK: brak akcji enforcementu wobec ${NS_BENCH}." \
    || log "BŁĄD TRAFNOŚCI: obciążenie wyzwoliło polityki — popraw zabezpieczenia i powtórz ten przebieg."
}

# przeplot
for rep in $(seq 1 "${REPS_N}"); do
  for variant in v0 v1 v2; do
    run_one "${variant}" "${rep}"
  done
done

log "===== Pomiar zakończony. Przywracam V2. ====="
./variants.sh restore

echo
log "GOTOWE. Dane okien: ${TS_CSV}"
if [[ "${MODE}" == "dryrun" ]]; then
  log "Przebieg próbny. Jeśli CPU w V0 jest w zakresie 30-50%, uruchom: ./03-measure.sh full"
fi

