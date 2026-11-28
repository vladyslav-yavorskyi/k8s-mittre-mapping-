# Funkcje pomocnicze; wymaga wcześniej source config.env.

set -uo pipefail

kc() {
  if [[ -n "${KUBECTL_CONTEXT}" ]]; then
    ${KUBECTL} --context "${KUBECTL_CONTEXT}" "$@"
  else
    ${KUBECTL} "$@"
  fi
}

ts()   { date +%Y-%m-%dT%H:%M:%S%z; }
epoch(){ date +%s; }
log()  { printf '[%s] %s\n' "$(ts)" "$*" >&2; }
die()  { log "BŁĄD: $*"; exit 1; }

exists() { kc -n "$1" get "$2" "$3" >/dev/null 2>&1; }

wait_ds_ready() {
  local ns="$1" ds="$2" timeout="${3:-180}"
  log "Czekam na DaemonSet ${ns}/${ds} (do ${timeout}s)..."
  kc -n "${ns}" rollout status ds/"${ds}" --timeout="${timeout}s" 2>/dev/null \
    || log "OSTRZEŻENIE: rollout ${ns}/${ds} nie potwierdził gotowości w ${timeout}s"
}

ds_ready_count() {
  kc -n "$1" get ds "$2" -o jsonpath='{.status.numberReady}' 2>/dev/null || echo "0"
}

deploy_ready_count() {
  kc -n "$1" get deploy "$2" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo "0"
}

assert_no_node_has_disable_label() {
  local n
  n=$(kc get nodes -l "${DISABLE_LABEL_KEY}=${DISABLE_LABEL_VAL}" \
        -o name 2>/dev/null | wc -l | tr -d ' ')
  [[ "${n}" == "0" ]] || die "Jakiś węzeł ma etykietę ${DISABLE_LABEL_KEY} — V0 by nie zadziałał poprawnie."
}

mkdirs() { mkdir -p "${OUT_DIR}" "${BACKUP_DIR}"; }

