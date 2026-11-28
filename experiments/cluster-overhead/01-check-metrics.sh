#!/usr/bin/env bash
# Sprawdza, czy Prometheus (PROM_URL) ma potrzebne metryki. Tylko odczyt.
cd "$(dirname "$0")" || exit 1
source config.env
source lib.sh

command -v curl >/dev/null || die "curl wymagany"
command -v jq   >/dev/null || die "jq wymagany (sudo apt install jq)"

q() {
  curl -sS -G "${PROM_URL}/api/v1/query" --data-urlencode "query=$1" \
    | jq -r '.data.result | length' 2>/dev/null || echo "ERR"
}

check() {
  local opis="$1" expr="$2" krytyczna="${3:-nie}"
  local n; n=$(q "${expr}")
  if [[ "${n}" == "ERR" ]]; then
    printf '  [BŁĄD ]  %-46s  (zapytanie nie powiodło się)\n' "${opis}"
  elif [[ "${n}" -gt 0 ]]; then
    printf '  [ OK  ]  %-46s  serii: %s\n' "${opis}" "${n}"
  else
    printf '  [BRAK ]  %-46s  <- %s\n' "${opis}" \
      "$([[ ${krytyczna} == tak ]] && echo 'KRYTYCZNA' || echo 'opcjonalna')"
  fi
}

echo "===================================================================="
echo " DOSTĘPNOŚĆ METRYK w ${PROM_URL} — $(ts)"
echo "===================================================================="

echo -e "\n## CPU/RAM węzła (node-exporter)"
check "node_cpu_seconds_total"            'node_cpu_seconds_total{mode!="idle"}' tak
check "node_memory_MemTotal_bytes"        'node_memory_MemTotal_bytes'           tak
check "node_memory_MemAvailable_bytes"    'node_memory_MemAvailable_bytes'       tak

echo -e "\n## CPU/RAM kontenerów (cAdvisor przez kubelet)"
check "container_cpu_usage_seconds_total" 'container_cpu_usage_seconds_total'        tak
check "container_memory_working_set_bytes" 'container_memory_working_set_bytes'      tak
check "  -> widoczny ns bench"            'container_cpu_usage_seconds_total{namespace="'"${NS_BENCH}"'"}'
check "  -> CPU roota węzła (id=/)"       'container_cpu_usage_seconds_total{id="/"}'

echo -e "\n## Płaszczyzna sterowania (API server k3s)"
check "apiserver_request_duration_seconds" 'apiserver_request_duration_seconds_bucket'

echo -e "\n## Liczniki utraconych zdarzeń"
check "Falco drops"      'falco_n_drops_total'
check "Falco drops (alt)" 'falcosecurity_falco_n_drops_total'
check "Tetragon missed"  'tetragon_missed_notify_events_total'
check "Tetragon drops (ring)" 'tetragon_ringbuf_perf_event_errors_total'
check "Tetragon events"  'tetragon_events_total'

echo -e "\n## Instancje node-exportera (skopiuj do NODE_*_INSTANCE w config.env)"
curl -sS -G "${PROM_URL}/api/v1/query" \
  --data-urlencode 'query=up{job=~".*node.*"}' \
  | jq -r '.data.result[].metric.instance' 2>/dev/null | sort -u \
  | sed 's/^/    /' || echo "    (nie udało się pobrać)"

echo -e "\n## scrape_interval (sprawdź, czy ustawiony na 5s na czas pomiaru)"
curl -sS -G "${PROM_URL}/api/v1/query" \
  --data-urlencode 'query=scrape_duration_seconds' \
  | jq -r '.data.result | length as $n | "    serii scrape_duration: \($n)"' 2>/dev/null \
  || echo "    (brak)"

echo -e "\nBez metryk KRYTYCZNYCH (node-exporter, cAdvisor) pomiar nie ma sensu."

