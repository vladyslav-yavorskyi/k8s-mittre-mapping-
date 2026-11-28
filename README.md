# Detekcja i mitygacja technik MITRE ATT&CK w Kubernetes

Kod i konfiguracja do pracy inżynierskiej *„Strategie detekcji i mitygacji zagrożeń w środowisku Kubernetes: podejście oparte na mapowaniu modelu MITRE ATT&CK na mechanizmy Cloud-Native Observability”*.

System działa w dwóch płaszczyznach:

- **jądro**: Falco (syscall) i Tetragon (eBPF) wykrywają, a Tetragon blokuje inline (Sigkill/Override),
- **płaszczyzna sterowania**: Falco k8s_audit wykrywa, a Falco Talon usuwa obiekt (pod, CronJob, ClusterRoleBinding).

Alerty trafiają przez Falcosidekick do Loki, metryki do Prometheusa, a podgląd jest w Grafanie.

| Technika | Detekcja | Mitygacja |
|---|---|---|
| T1552.001 token SA | Falco, Tetragon | Tetragon Override |
| T1053.007 CronJob | Falco k8s_audit | Talon `deleteresource` |
| T1496 koparka | Falco, Tetragon | Tetragon Sigkill |
| T1610 pod privileged | Falco k8s_audit | Talon `terminate` |
| T1611 ucieczka na hosta | Falco, Tetragon | Tetragon Override + Sigkill |
| T1098 cluster-admin | Falco k8s_audit | Talon `deleteresource` |

## Struktura

```
falco/          values Falco + Falcosidekick, reguły k8s_audit
tetragon/       TracingPolicy: detect.yaml i enforce.yaml dla każdej techniki
falco-talon/    values Talona i własny actionner kubernetes:deleteresource
monitoring/     values kube-prometheus-stack, ServiceMonitory
stratus/        dwa scenariusze ataku (Stratus Red Team) + obrazy kontenerów
experiments/    skrypty eksperymentów (opóźnienie, liczba reguł, narzut)
docs/           zrzuty ekranu z Grafany
```

## Wymagania

- k3s: węzły `master`, `worker-1`, `worker-2` (pody scenariuszy i Talon są przypięte do `master`)
- `kubectl`, `helm`, `docker`, Go 1.23+, [`ko`](https://ko.build)

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo add cilium https://helm.cilium.io
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update
```

## Instalacja

### 1. Audyt API k3s

Falco k8s_audit potrzebuje strumienia audytu z API servera. Skopiuj pliki z `k3s/` na węzeł `master` i zrestartuj k3s:

```bash
sudo cp k3s/audit-policy.yaml k3s/audit-webhook.yaml /etc/rancher/k3s/
sudo cp k3s/config.yaml /etc/rancher/k3s/config.yaml
sudo systemctl restart k3s
```

### 2. Monitoring

```bash
helm install kube-prometheus-stack prometheus-community/kube-prometheus-stack \
  -n monitoring --create-namespace -f monitoring/kube-prometheus-stack-values.yaml
helm install loki grafana/loki-stack -n monitoring
```

### 3. Tetragon

```bash
helm install tetragon cilium/tetragon -n kube-system --version 1.8.0
kubectl apply -f tetragon/t1552-sa-token/enforce.yaml \
              -f tetragon/t1496-cryptojacking/enforce.yaml \
              -f tetragon/t1611-escape/enforce.yaml
```

`detect.yaml` i `enforce.yaml` mają tę samą nazwę polityki, więc dla danej techniki wgrywa się jedną z nich.

### 4. Falco

```bash
helm install falco falcosecurity/falco -n falco --create-namespace \
  --version 9.2.0 -f falco/values.yaml
helm install falco-k8saudit falcosecurity/falco -n falco \
  --version 9.2.0 -f falco/k8saudit-values.yaml
```

Reguły kernelowe są w `falco/values.yaml` (`customRules`), reguły k8s_audit w `falco/k8saudit-rules.yaml`.

### 5. Falco Talon z actionnerem `deleteresource`

Wbudowane actionnery Talona działają tylko na podach. `deleteresource` usuwa CronJoby i ClusterRoleBindingi wskazane w zdarzeniu k8s_audit.

```bash
REPO=$(pwd)
git clone --branch v0.3.0 https://github.com/falcosecurity/falco-talon.git /tmp/falco-talon
cd /tmp/falco-talon
mkdir -p actionners/kubernetes/deleteresource
cp $REPO/falco-talon/deleteresource/*.go actionners/kubernetes/deleteresource/
git apply $REPO/falco-talon/register-deleteresource.patch
go build ./... && go test ./actionners/kubernetes/deleteresource/

KO_DOCKER_REPO=ko.local ko build ./ --platform=linux/amd64 --tags custom-dr2 \
  --push=false --tarball=/tmp/talon.tar
sudo k3s ctr images import /tmp/talon.tar
REF=$(sudo k3s ctr images ls -q | grep ':custom-dr2$' | head -1)
sudo k3s ctr images tag "$REF" docker.io/library/falco-talon:custom-dr2
cd $REPO

helm install falco-talon falcosecurity/falco-talon -n falco \
  --version 0.5.0 -f falco-talon/values.yaml
```

Obraz trzeba zaimportować na `master` (`pullPolicy: Never`).

### 6. ServiceMonitory

```bash
kubectl apply -f monitoring/servicemonitor-falcosidekick.yaml \
              -f monitoring/servicemonitor-tetragon.yaml
```

### 7. Scenariusze ataku (Stratus Red Team)

Obrazy kontenerów, budowane i importowane na `master`:

```bash
docker build -t stratus-breakout:local stratus/breakout-takeover
docker build -t stratus-cj:local stratus/cryptojacking-persistent
docker save stratus-breakout:local stratus-cj:local | sudo k3s ctr images import -
```

Techniki dodaje się do kodu Stratusa i buduje go od nowa:

```bash
git clone --branch v2.38.2 https://github.com/DataDog/stratus-red-team.git /tmp/stratus
T=/tmp/stratus/v2/internal/attacktechniques
for s in breakout-takeover cryptojacking-persistent; do
  mkdir -p $T/k8s/custom/$s
  cp stratus/$s/main.go stratus/$s/main.tf $T/k8s/custom/$s/
done
sed -i '/k8s\/credential-access\/dump-secrets"/a\	_ "github.com/datadog/stratus-red-team/v2/internal/attacktechniques/k8s/custom/breakout-takeover"\n\t_ "github.com/datadog/stratus-red-team/v2/internal/attacktechniques/k8s/custom/cryptojacking-persistent"' $T/main.go
(cd /tmp/stratus && make build)
```

## Uruchomienie

```bash
export STRATUS_CHAIN_STEP=all
/tmp/stratus/bin/stratus detonate cryptojacking-persistent
/tmp/stratus/bin/stratus detonate breakout-takeover
/tmp/stratus/bin/stratus cleanup --all
```

Pojedynczy krok łańcucha wybiera `STRATUS_CHAIN_STEP`:

| Scenariusz | Kroki |
|---|---|
| `cryptojacking-persistent` | `token` (T1552.001), `cronjob` (T1053.007), `mine` (T1496), `all` |
| `breakout-takeover` | `deploy` (T1610), `escape` (T1611), `bind` (T1098), `exploit` (T1098 + pomiar okna), `all` |

Wyniki widać w Grafanie, w logach Falco i Tetragona:

```bash
kubectl -n falco logs ds/falco -f | grep -i stratus
kubectl -n kube-system logs ds/tetragon -c export-stdout -f | grep stratus
kubectl -n falco logs deploy/falco-talon -f
```

## Eksperymenty

Opis w [experiments/README.md](experiments/README.md).

## Zrzuty ekranu

| Detekcja | Mitygacja |
|---|---|
| ![](docs/screenshots/cryptojacking-detection.png) | ![](docs/screenshots/cryptojacking-mitigation.png) |
| ![](docs/screenshots/breakout-detection.png) | ![](docs/screenshots/breakout-mitigation.png) |
