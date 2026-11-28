#!/usr/bin/env bash
# ./variants.sh backup | v0 | v1 | v2 | verify <v> | restore
#   V0 bez systemu, V1 agenty bez reguł, V2 konfiguracja docelowa.
cd "$(dirname "$0")" || exit 1
source config.env
source lib.sh
mkdirs

# backup
do_backup() {
  log "Backup TracingPolicies -> ${BACKUP_DIR}/tracingpolicies.yaml"
  if kc get tracingpolicies.cilium.io -A >/dev/null 2>&1; then
    kc get tracingpolicies.cilium.io -A -o yaml > "${BACKUP_DIR}/tracingpolicies.yaml"
  else
    kc get tracingpolicy -A -o yaml > "${BACKUP_DIR}/tracingpolicies.yaml" 2>/dev/null \
      || log "OSTRZEŻENIE: nie udało się zrzucić TracingPolicies"
  fi
  grep -E '^\s+name:' "${BACKUP_DIR}/tracingpolicies.yaml" 2>/dev/null | head -50 \
    > "${BACKUP_DIR}/tracingpolicies.names.txt" || true

  if [[ "${FALCO_RULES_MODE}" == "configmap" ]]; then
    log "Backup reguł Falco (ConfigMap ${NS_FALCO}/${CM_FALCO_RULES}) -> ${BACKUP_DIR}/"
    kc -n "${NS_FALCO}" get cm "${CM_FALCO_RULES}" -o yaml \
      > "${BACKUP_DIR}/falco_rules_cm.yaml" \
      || die "Nie znaleziono ConfigMap ${NS_FALCO}/${CM_FALCO_RULES}. Popraw config.env lub użyj FALCO_RULES_MODE=helm."
    if [[ -n "${CM_FALCO_K8SAUDIT_RULES:-}" ]]; then
      log "Backup reguł Falco k8s_audit (ConfigMap ${CM_FALCO_K8SAUDIT_RULES})"
      kc -n "${NS_FALCO}" get cm "${CM_FALCO_K8SAUDIT_RULES}" -o yaml \
        > "${BACKUP_DIR}/falco_k8saudit_rules_cm.yaml" \
        || log "OSTRZEŻENIE: brak ConfigMap ${CM_FALCO_K8SAUDIT_RULES} — pomijam k8s_audit."
    fi
  else
    log "Backup wartości Helm Falco (${HELM_RELEASE_FALCO}) -> ${BACKUP_DIR}/falco_helm_values.yaml"
    helm -n "${NS_FALCO}" get values "${HELM_RELEASE_FALCO}" -o yaml \
      > "${BACKUP_DIR}/falco_helm_values.yaml" \
      || die "helm get values nie powiodło się — sprawdź HELM_RELEASE_FALCO/NS_FALCO."
  fi

  log "Zapisuję oryginalne liczby replik (${BACKUP_DIR}/replicas_*.txt)"
  for d in "${DEPLOY_FALCOSIDEKICK}" "${DEPLOY_TALON}" "${DEPLOY_FALCO_K8SAUDIT:-}"; do
    [[ -z "${d}" ]] && continue
    r=$(kc -n "${NS_TALON}" get deploy "${d}" -o jsonpath='{.spec.replicas}' 2>/dev/null)
    [[ -z "${r}" ]] && r=1
    echo "${r}" > "${BACKUP_DIR}/replicas_${d}.txt"
    log "  ${d}: ${r} replik"
  done
  log "Backup zakończony. Trzymaj ${BACKUP_DIR}/ do końca pomiaru."
}

require_backup() {
  [[ -f "${BACKUP_DIR}/tracingpolicies.yaml" ]] \
    || die "Brak backupu. Uruchom najpierw: ./variants.sh backup"
  if [[ "${FALCO_RULES_MODE}" == "configmap" ]]; then
    [[ -f "${BACKUP_DIR}/falco_rules_cm.yaml" ]] || die "Brak backupu reguł Falco."
  else
    [[ -f "${BACKUP_DIR}/falco_helm_values.yaml" ]] || die "Brak backupu wartości Helm Falco."
  fi
}

# DaemonSety, Deploymenty
ds_disable() {
  exists "$1" ds "$2" || { log "DS $1/$2 nie istnieje — pomijam"; return 0; }
  kc -n "$1" patch ds "$2" --type merge \
    -p "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"${DISABLE_LABEL_KEY}\":\"${DISABLE_LABEL_VAL}\"}}}}}" \
    >/dev/null
}
ds_enable() {
  exists "$1" ds "$2" || { log "DS $1/$2 nie istnieje — pomijam"; return 0; }
  # zakłada, że agenty nie mają innego nodeSelectora
  kc -n "$1" patch ds "$2" --type merge \
    -p "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":null}}}}" >/dev/null
}

scale_deploy() {
  exists "$1" deploy "$2" || { log "Deploy $1/$2 nie istnieje — pomijam"; return 0; }
  kc -n "$1" scale deploy "$2" --replicas="$3" >/dev/null
}

target_replicas() {
  local f="${BACKUP_DIR}/replicas_$1.txt"
  if [[ -f "${f}" ]]; then cat "${f}"; else echo 1; fi
}

# reguły Falco
NEVER_MATCH_RULE='- rule: bench_never_match
  desc: V1, reguła bez dopasowań
  condition: (evt.num=0 and evt.num=1)
  output: "never"
  priority: INFORMATIONAL
  enabled: true
'
NEVER_MATCH_RULE_AUDIT='- rule: bench_never_match_audit
  desc: V1 k8s_audit, reguła bez dopasowań
  condition: (ka.verb="__never__" and ka.verb="__also_never__")
  output: "never"
  priority: INFORMATIONAL
  source: k8s_audit
  enabled: true
'
cm_set_never_match() {  # cm, klucz, treść
  local tmp; tmp=$(mktemp)
  printf '%s' "$3" > "${tmp}"
  kc -n "${NS_FALCO}" create cm "$1" --from-file="$2=${tmp}" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
  rm -f "${tmp}"
}
falco_rules_off() {
  if [[ "${FALCO_RULES_MODE}" == "configmap" ]]; then
    log "Falco: własne reguły -> jedna niepasująca (ConfigMap ${CM_FALCO_RULES})"
    cm_set_never_match "${CM_FALCO_RULES}" "${CM_FALCO_RULES_KEY}" "${NEVER_MATCH_RULE}"
    if [[ -n "${CM_FALCO_K8SAUDIT_RULES:-}" ]] && exists "${NS_FALCO}" cm "${CM_FALCO_K8SAUDIT_RULES}"; then
      log "Falco k8s_audit: własne reguły -> jedna niepasująca"
      cm_set_never_match "${CM_FALCO_K8SAUDIT_RULES}" "${CM_FALCO_K8SAUDIT_RULES_KEY}" "${NEVER_MATCH_RULE_AUDIT}"
    fi
  else
    log "Falco (helm): wgrywam wartości z jedną niepasującą customRule"
    helm -n "${NS_FALCO}" upgrade "${HELM_RELEASE_FALCO}" falcosecurity/falco \
      --reuse-values \
      --set-string "customRules.bench_v1\.yaml=${NEVER_MATCH_RULE}" >/dev/null \
      || log "OSTRZEŻENIE: helm upgrade (off) — sprawdź chart/repo Falco"
  fi
  kc -n "${NS_FALCO}" rollout restart ds "${DS_FALCO}" >/dev/null 2>&1 || true
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && \
    kc -n "${NS_FALCO}" rollout restart deploy "${DEPLOY_FALCO_K8SAUDIT}" >/dev/null 2>&1 || true
}
# bez resourceVersion/uid, inaczej apply kończy się konfliktem
apply_restore() {
  sed -E '/^[[:space:]]*(resourceVersion|uid|creationTimestamp):/d' "$1" \
    | kc apply -f - >/dev/null \
    || die "Nie udało się przywrócić reguł z $1 — reguły mogą być wciąż w stanie V1!"
}
falco_rules_on() {
  if [[ "${FALCO_RULES_MODE}" == "configmap" ]]; then
    log "Falco: przywracam reguły z backupu"
    apply_restore "${BACKUP_DIR}/falco_rules_cm.yaml"
    [[ -f "${BACKUP_DIR}/falco_k8saudit_rules_cm.yaml" ]] && \
      apply_restore "${BACKUP_DIR}/falco_k8saudit_rules_cm.yaml"
  else
    log "Falco (helm): przywracam wartości z backupu"
    helm -n "${NS_FALCO}" upgrade "${HELM_RELEASE_FALCO}" falcosecurity/falco \
      -f "${BACKUP_DIR}/falco_helm_values.yaml" >/dev/null \
      || log "OSTRZEŻENIE: helm upgrade (on) — sprawdź chart/repo Falco"
  fi
  kc -n "${NS_FALCO}" rollout restart ds "${DS_FALCO}" >/dev/null 2>&1 || true
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && \
    kc -n "${NS_FALCO}" rollout restart deploy "${DEPLOY_FALCO_K8SAUDIT}" >/dev/null 2>&1 || true
}

# TracingPolicies
tetragon_policies_off() {
  log "Tetragon: usuwam wszystkie TracingPolicies (backup w ${BACKUP_DIR})"
  if kc get tracingpolicies.cilium.io -A >/dev/null 2>&1; then
    kc delete tracingpolicies.cilium.io --all -A >/dev/null 2>&1 || true
  else
    kc delete tracingpolicy --all -A >/dev/null 2>&1 || true
  fi
}

tetragon_policies_on() {
  log "Tetragon: re-aplikuję TracingPolicies z backupu"
  sed -E '/^[[:space:]]*(resourceVersion|uid|creationTimestamp):/d' \
    "${BACKUP_DIR}/tracingpolicies.yaml" | kc apply -f - >/dev/null 2>&1 \
    || log "OSTRZEŻENIE: apply TracingPolicies — sprawdź ${BACKUP_DIR}/tracingpolicies.yaml"
}
set_v0() {
  log "=== Ustawiam V0 (bez systemu) ==="
  ds_disable "${NS_FALCO}"    "${DS_FALCO}"
  [[ -n "${DS_FALCO_K8SAUDIT}" ]] && ds_disable "${NS_FALCO}" "${DS_FALCO_K8SAUDIT}"
  ds_disable "${NS_TETRAGON}" "${DS_TETRAGON}"
  scale_deploy "${NS_TALON}" "${DEPLOY_FALCOSIDEKICK}" 0
  scale_deploy "${NS_TALON}" "${DEPLOY_TALON}"         0
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && scale_deploy "${NS_FALCO}" "${DEPLOY_FALCO_K8SAUDIT}" 0
}
set_v1() {
  require_backup
  log "=== Ustawiam V1 (agenty bez reguł) ==="
  ds_enable "${NS_FALCO}"    "${DS_FALCO}"
  [[ -n "${DS_FALCO_K8SAUDIT}" ]] && ds_enable "${NS_FALCO}" "${DS_FALCO_K8SAUDIT}"
  ds_enable "${NS_TETRAGON}" "${DS_TETRAGON}"
  falco_rules_off
  tetragon_policies_off
  scale_deploy "${NS_TALON}" "${DEPLOY_FALCOSIDEKICK}" "$(target_replicas "${DEPLOY_FALCOSIDEKICK}")"
  scale_deploy "${NS_TALON}" "${DEPLOY_TALON}"         "$(target_replicas "${DEPLOY_TALON}")"
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && \
    scale_deploy "${NS_FALCO}" "${DEPLOY_FALCO_K8SAUDIT}" "$(target_replicas "${DEPLOY_FALCO_K8SAUDIT}")"
}
set_v2() {
  require_backup
  log "=== Ustawiam V2 (konfiguracja docelowa) ==="
  ds_enable "${NS_FALCO}"    "${DS_FALCO}"
  [[ -n "${DS_FALCO_K8SAUDIT}" ]] && ds_enable "${NS_FALCO}" "${DS_FALCO_K8SAUDIT}"
  ds_enable "${NS_TETRAGON}" "${DS_TETRAGON}"
  falco_rules_on
  tetragon_policies_on
  scale_deploy "${NS_TALON}" "${DEPLOY_FALCOSIDEKICK}" "$(target_replicas "${DEPLOY_FALCOSIDEKICK}")"
  scale_deploy "${NS_TALON}" "${DEPLOY_TALON}"         "$(target_replicas "${DEPLOY_TALON}")"
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && \
    scale_deploy "${NS_FALCO}" "${DEPLOY_FALCO_K8SAUDIT}" "$(target_replicas "${DEPLOY_FALCO_K8SAUDIT}")"
}
verify() {
  local want="$1" ok=1
  log "--- Weryfikacja stanu dla ${want} ---"
  local falco_ready tetra_ready sidekick talon tp_count
  falco_ready=$(ds_ready_count "${NS_FALCO}" "${DS_FALCO}")
  tetra_ready=$(ds_ready_count "${NS_TETRAGON}" "${DS_TETRAGON}")
  sidekick=$(deploy_ready_count "${NS_TALON}" "${DEPLOY_FALCOSIDEKICK}")
  talon=$(deploy_ready_count "${NS_TALON}" "${DEPLOY_TALON}")
  local k8saudit="n/d"
  [[ -n "${DEPLOY_FALCO_K8SAUDIT:-}" ]] && k8saudit=$(deploy_ready_count "${NS_FALCO}" "${DEPLOY_FALCO_K8SAUDIT}")
  if kc get tracingpolicies.cilium.io -A >/dev/null 2>&1; then
    tp_count=$(kc get tracingpolicies.cilium.io -A --no-headers 2>/dev/null | wc -l | tr -d ' ')
  else
    tp_count=$(kc get tracingpolicy -A --no-headers 2>/dev/null | wc -l | tr -d ' ')
  fi
  echo "    Falco ready=${falco_ready}  Tetragon ready=${tetra_ready}  Falcosidekick=${sidekick:-0}  Talon=${talon:-0}  k8saudit=${k8saudit}  TracingPolicies=${tp_count}"

  case "${want}" in
    v0)
      [[ "${falco_ready}" == "0" ]] || { log "FAIL: Falco powinien mieć 0 podów"; ok=0; }
      [[ "${tetra_ready}" == "0" ]] || { log "FAIL: Tetragon powinien mieć 0 podów"; ok=0; }
      [[ "${sidekick:-0}" == "0" ]] || { log "FAIL: Falcosidekick powinien mieć 0 replik"; ok=0; }
      [[ "${talon:-0}" == "0" ]]    || { log "FAIL: Talon powinien mieć 0 replik"; ok=0; }
      [[ "${k8saudit}" == "n/d" || "${k8saudit:-0}" == "0" ]] || { log "FAIL: falco-k8saudit powinien mieć 0 replik"; ok=0; }
      ;;
    v1)
      [[ "${falco_ready}" -gt 0 ]] || { log "FAIL: Falco powinien działać"; ok=0; }
      [[ "${tetra_ready}" -gt 0 ]] || { log "FAIL: Tetragon powinien działać"; ok=0; }
      [[ "${tp_count}" == "0" ]]   || { log "FAIL: w V1 nie powinno być TracingPolicy (jest ${tp_count})"; ok=0; }
      ;;
    v2)
      [[ "${falco_ready}" -gt 0 ]] || { log "FAIL: Falco powinien działać"; ok=0; }
      [[ "${tetra_ready}" -gt 0 ]] || { log "FAIL: Tetragon powinien działać"; ok=0; }
      [[ "${tp_count}" -gt 0 ]]    || { log "FAIL: w V2 powinny być TracingPolicy (jest 0)"; ok=0; }
      [[ "${sidekick:-0}" -gt 0 ]] || { log "FAIL: Falcosidekick powinien działać"; ok=0; }
      [[ "${talon:-0}" -gt 0 ]]    || { log "FAIL: Talon powinien działać"; ok=0; }
      if [[ "${FALCO_RULES_MODE}" == "configmap" ]]; then
        if kc -n "${NS_FALCO}" get cm "${CM_FALCO_RULES}" -o yaml 2>/dev/null \
             | grep -q "${CM_FALCO_RULES_KEY}"; then
          log "FAIL: reguły Falco wciąż w stanie V1 (klucz ${CM_FALCO_RULES_KEY} obecny) — przywrócenie nie zadziałało"; ok=0
        fi
      fi
      ;;
    *) die "Nieznany wariant do weryfikacji: ${want}";;
  esac
  [[ "${ok}" == "1" ]] && { log "OK: stan zgodny z ${want}"; return 0; } \
                       || { log "NIEZGODNOŚĆ ze stanem ${want}"; return 1; }
}

settle() {
  local want="$1"
  if [[ "${want}" != "v0" ]]; then
    wait_ds_ready "${NS_FALCO}" "${DS_FALCO}" 180
    wait_ds_ready "${NS_TETRAGON}" "${DS_TETRAGON}" 180
  fi
  sleep 10
}

restore_and_confirm() {
  assert_no_node_has_disable_label
  set_v2
  settle v2
  verify v2 || die "Przywrócenie V2 nie powiodło się — sprawdź logi wyżej."
  log "V2 przywrócony."
}
case "${1:-}" in
  backup)  do_backup;;
  v0)      assert_no_node_has_disable_label; set_v0; settle v0; verify v0;;
  v1)      assert_no_node_has_disable_label; set_v1; settle v1; verify v1;;
  v2)      assert_no_node_has_disable_label; set_v2; settle v2; verify v2;;
  verify)  verify "${2:?podaj wariant: v0|v1|v2}";;
  restore) restore_and_confirm;;
  *) cat <<EOF
Użycie:
  $0 backup           # najpierw: backup reguł Falco + TracingPolicies
  $0 v0 | v1 | v2     # przełącz wariant (idempotentnie, z weryfikacją)
  $0 verify v0|v1|v2  # tylko weryfikacja stanu
  $0 restore          # przywróć V2 i potwierdź
EOF
    exit 1;;
esac

