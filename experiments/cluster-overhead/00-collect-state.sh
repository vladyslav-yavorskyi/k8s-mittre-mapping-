#!/usr/bin/env bash
# Odczyt stanu klastra (bez zmian). Na jego podstawie uzupełnij config.env.
cd "$(dirname "$0")" || exit 1
source config.env
source lib.sh
mkdirs

REPORT="${OUT_DIR}/stan_$(date +%Y%m%d_%H%M%S).txt"
exec > >(tee "${REPORT}") 2>&1

echo "===================================================================="
echo " STAN KLASTRA — $(ts)"
echo "===================================================================="

echo -e "\n## Węzły i etykiety"
kc get nodes -o wide
echo
kc get nodes --show-labels | sed 's/,/\n                    /g'

echo -e "\n## DaemonSety (wszystkie ns) — szukamy Falco i Tetragona"
kc get ds -A

echo -e "\n## Deploymenty (wszystkie ns) — szukamy Falcosidekick i Talona"
kc get deploy -A | grep -Ei 'falco|talon|sidekick|tetragon' || echo "  (brak dopasowań — sprawdź nazwy ręcznie powyżej)"

echo -e "\n## TracingPolicies (Tetragon)"
kc get tracingpolicies.cilium.io -A 2>/dev/null \
  || kc get tracingpolicy -A 2>/dev/null \
  || echo "  (CRD TracingPolicy niedostępny?)"

echo -e "\n## ConfigMaps z regułami Falco (heurystyka po nazwie)"
kc get cm -A | grep -Ei 'falco|rule' || echo "  (brak dopasowań)"

echo -e "\n## Źródło reguł Falco — podgląd zamontowanych rules_files"
if exists "${NS_FALCO}" ds "${DS_FALCO}"; then
  echo "  falco.yaml -> rules_file(s):"
  kc -n "${NS_FALCO}" get cm -o name | grep -i falco || true
  echo "  (sprawdź w ConfigMap falco.yaml pole 'rules_file' / 'rules_files')"
else
  echo "  DS ${NS_FALCO}/${DS_FALCO} nie istnieje — popraw NS_FALCO/DS_FALCO w config.env"
fi

echo -e "\n## Wydania Helm (jeśli helm dostępny)"
if command -v helm >/dev/null 2>&1; then
  helm list -A
else
  echo "  helm niedostępny w PATH — pomiń, jeśli nie używasz FALCO_RULES_MODE=helm"
fi

echo -e "\n## Repliki Falcosidekick i Talona"
for d in "${DEPLOY_FALCOSIDEKICK}" "${DEPLOY_TALON}"; do
  r=$(kc -n "${NS_TALON}" get deploy "${d}" -o jsonpath='{.spec.replicas}' 2>/dev/null || echo "?")
  echo "  ${NS_TALON}/${d}: spec.replicas=${r}"
done

echo -e "\nRaport: ${REPORT}"
echo "Popraw config.env, jeśli nazwy różnią się od wypisanych."
