#!/usr/bin/env bash
# Wpływ liczby reguł na Falco / Tetragona.
#   ./run.sh <falco|tetra-a|tetra-b> "<lista N>" [powtórzenia]
#   ./run.sh falco "0 10 50 100 250 500" 5
# Wyniki: e3_results.csv, e3_load.csv, e3_tetra_lost.csv
set -euo pipefail

TOOL=$1
N_LIST=$2
REPS=${3:-5}
PAR=${PAR:-1}
ITER=10000
PER=$((ITER / PAR))
EXPECTED=$((PER * PAR))
OUT=e3_results.csv
CLK=$(getconf CLK_TCK)
DIR=$(cd "$(dirname "$0")" && pwd)

[ -f "$OUT" ] || echo "tool,n,par,rep,wall_s,agent_cpu_s,expected,seen,loss_pct" > "$OUT"

case $TOOL in
  falco)   PROC=falco;    LOGSRC=(-n falco ds/falco -c falco) ;;
  tetra-*) PROC=tetragon; LOGSRC=(-n kube-system ds/tetragon -c export-stdout) ;;
  *) echo "nieznane narzędzie: $TOOL"; exit 1 ;;
esac

agent_cpu() {
  local pid
  pid=$(pgrep -x "$PROC" | head -1)
  awk -v c="$CLK" '{print ($14+$15)/c}' "/proc/$pid/stat"
}

[ -f e3_load.csv ] || echo "tool,n,enabled,load_s,kmem_mb" > e3_load.csv

tp_count() {
  local out
  out=$(kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list 2>/dev/null) || { echo -1; return; }
  echo "$out" | grep -ci enabled || true
}

[ -f e3_tetra_lost.csv ] || echo "tool,n,rep,notify_overflow,ringbuf_lost,ringbuf_queue_lost" > e3_tetra_lost.csv

tg_lost() {
  curl -s --max-time 5 localhost:2112/metrics | awk '/^tetragon_(notify_overflowed_events_total|observer_ringbuf_events_lost_total|observer_ringbuf_queue_events_lost_total) /{printf "%s ", $2}'
}

apply_cfg() {
  local n=$1
  case $TOOL in
    falco)
      python3 "$DIR/gen_rules.py" falco "$n" > /tmp/e3-falco-rules.yaml
      helm upgrade falco falcosecurity/falco -n falco --version 9.2.0 \
        -f "$DIR/falco-values.yaml" -f /tmp/e3-falco-rules.yaml >/dev/null
      kubectl -n falco rollout restart ds/falco >/dev/null
      kubectl -n falco rollout status ds/falco --timeout=300s >/dev/null
      sleep 30 ;;
    tetra-a|tetra-b)
      local want=$n got t0 t1 mem
      # tetra-a dokłada polityki przyrostowo, więc lista N musi być rosnąca
      if [ "$TOOL" = tetra-b ] || [ "$n" -eq 0 ]; then
        kubectl delete tracingpolicies.cilium.io --all --wait=true >/dev/null 2>&1 || true
        kubectl -n kube-system rollout restart ds/tetragon >/dev/null
        kubectl -n kube-system rollout status ds/tetragon --timeout=300s >/dev/null
        until [ "$(tp_count)" -eq 0 ] 2>/dev/null; do sleep 5; done
        until curl -s --max-time 2 localhost:2112/metrics >/dev/null; do sleep 2; done
      fi
      [ "$TOOL" = tetra-b ] && [ "$n" -gt 0 ] && want=1
      t0=$(date +%s)
      if [ "$n" -gt 0 ]; then
        python3 "$DIR/gen_rules.py" "$TOOL" "$n" | kubectl apply -f - >/dev/null
        until [ "$(tp_count)" -ge "$want" ]; do sleep 5; done
      fi
      t1=$(date +%s); got=$(tp_count)

      mem=$(kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra tracingpolicy list 2>/dev/null \
            | awk 'NR>1{v=$7; if($8=="MB")v*=1024; s+=v} END{printf "%.1f", s/1024}') || mem="NA"

      echo "$TOOL,$n,$got,$((t1-t0)),$mem" >> e3_load.csv
      echo "    enabled: $got/$want, ładowanie: $((t1-t0)) s, pamięć jądra: ${mem} MB"
      sleep 10 ;;
  esac
}

for n in $N_LIST; do
  echo ">>> $TOOL N=$n PAR=$PAR: konfiguracja..."
  apply_cfg "$n"
  for rep in $(seq "$REPS"); do
    tag="lsb_$(date +%H%M%S)"
    log="/tmp/e3_${TOOL}_${n}_${PAR}_${rep}.log"

    kubectl logs "${LOGSRC[@]}" -f --since=1s > "$log" 2>/dev/null &
    lp=$!
    sleep 3

    [[ $TOOL == tetra-* ]] && m0=$(tg_lost)
    c0=$(agent_cpu)
    wall=$(kubectl -n bench exec bench -- bash -c "
      cp /usr/bin/ls /tmp/$tag
      s=\$(date +%s.%N)
      for p in \$(seq $PAR); do
        ( for i in \$(seq $PER); do /tmp/$tag >/dev/null; done ) &
      done
      wait
      e=\$(date +%s.%N)
      awk -v s=\$s -v e=\$e 'BEGIN{printf \"%.3f\", e-s}'")
    sleep 15
    c1=$(agent_cpu)
    [[ $TOOL == tetra-* ]] && { m1=$(tg_lost); echo "${LABEL:-$TOOL},$n,$rep,$(awk -v a="$m0" -v b="$m1" 'BEGIN{split(a,x," ");split(b,y," ");printf "%d,%d,%d",y[1]-x[1],y[2]-x[2],y[3]-x[3]}')" >> e3_tetra_lost.csv; }
    kill "$lp" 2>/dev/null || true

    if [ "$TOOL" = falco ]; then
      seen=$(grep -c "E3HIT $tag" "$log" || true)
    else
      seen=$(grep '^{"process_exec"' "$log" | grep -c "\"binary\":\"/tmp/$tag\"" || true)
    fi
    cpu=$(awk -v a="$c0" -v b="$c1" 'BEGIN{printf "%.2f", b-a}')
    loss=$(awk -v s="$seen" -v e="$EXPECTED" 'BEGIN{printf "%.2f", 100*(1-s/e)}')

    echo "$TOOL,$n,$PAR,$rep,$wall,$cpu,$EXPECTED,$seen,$loss" | tee -a "$OUT"
  done
done

