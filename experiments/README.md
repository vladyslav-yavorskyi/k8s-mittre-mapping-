# Eksperymenty

Każdy eksperyment zakłada działający system z głównego README.

## Opóźnienie detekcji (`latency/`)

Mierzy czas od zdarzenia w jądrze lub w API do pojawienia się alertu. Kolektor musi działać na tym samym węźle co pod ataku (wspólny zegar).

```bash
cd latency
python3 collector.py --out alerts.jsonl \
  --source falco:"kubectl -n falco logs ds/falco -f --since=1s" \
  --source tetragon:"kubectl -n kube-system logs ds/tetragon -c export-stdout -f --since=1s" \
  --source k8saudit:"kubectl -n falco logs deploy/falco-k8saudit -f --since=1s"
# w drugim terminalu: kilka razy stratus detonate ... / cleanup
python3 dump_all.py alerts.jsonl --warmup 2      # mediana, p95, samples_long.csv
python3 analyze.py alerts.jsonl --pair-delete    # czas reakcji Talona
```

## Liczba reguł (`ruleset-size/`)

Generuje N syntetycznych reguł Falco albo polityk Tetragona i mierzy CPU agenta oraz utracone zdarzenia przy 10 000 wywołań `execve`. Uruchamiany na węźle, na którym działa pod `bench`.

```bash
cd ruleset-size
kubectl apply -f bench-pod.yaml
./run.sh falco   "0 10 50 100 250 500" 5
./run.sh tetra-a "0 10 50 100 250 500" 5
```

Wyniki: `e3_results.csv`, `e3_load.csv`, `e3_tetra_lost.csv`.

## Narzut na klaster (`cluster-overhead/`)

Porównuje trzy warianty przy tym samym stałym obciążeniu (execve, HTTP z k6, zmiany ConfigMap):

- **V0**: bez systemu,
- **V1**: agenty bez reguł i polityk,
- **V2**: konfiguracja docelowa.

```bash
cd cluster-overhead
kubectl label node worker-1 worker-2 node-role.kubernetes.io/worker=
kubectl -n monitoring port-forward svc/kube-prometheus-stack-prometheus 9090:9090 &

./00-collect-state.sh       # sprawdź nazwy i popraw config.env
./01-check-metrics.sh       # czy Prometheus ma potrzebne metryki
./variants.sh backup        # kopia reguł i polityk
./02-calibrate.sh           # dobór temp w config.env (CPU w V0 ok. 30-50%)
./03-measure.sh dryrun
./03-measure.sh full        # 3 × (V0, V1, V2), okna po 10 min
```

Znaczniki okien trafiają do `results/okna_*.csv`. Po pomiarze skrypt przywraca V2. Ręcznie: `./variants.sh restore`.
