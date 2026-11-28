#!/usr/bin/env bash
# Template-level checks that `helm lint` cannot do: hook dependencies are hooks, per-mode digests, scoped DNS egress.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
c=deploy/helm/leasegate v=$c/ci/demo-values.yaml
d1=sha256:$(printf 'a%.0s' {1..64}) d2=sha256:$(printf 'b%.0s' {1..64})
fail=0; bad() { echo "FAIL: $*" >&2; fail=1; }
for mode in embedded standalone; do
  out="$(helm template rel $c -f $v --set frontend.mode=$mode --set image.embedded.digest=$d1 --set image.headless.digest=$d2)"
  sa="$(yq -r 'select(.kind=="Job").spec.template.spec.serviceAccountName' <<<"$out" | grep -v '^$' | head -1)"
  hook="$(yq -r "select(.kind==\"ServiceAccount\" and .metadata.name==\"$sa\").metadata.annotations.\"helm.sh/hook\"" <<<"$out" | grep -v '^$' | head -1)"
  [[ "$hook" == *pre-install* ]] || bad "$mode: migrate SA '$sa' is not a pre-install hook"
  jw="$(yq -r 'select(.kind=="Job").metadata.annotations."helm.sh/hook-weight"' <<<"$out" | grep -v '^$')"
  sw="$(yq -r "select(.kind==\"ServiceAccount\" and .metadata.name==\"$sa\").metadata.annotations.\"helm.sh/hook-weight\"" <<<"$out" | grep -v '^$')"
  (( sw < jw )) || bad "$mode: hook SA weight $sw must be lower than Job weight $jw"
  want=$d1; [ $mode = standalone ] && want=$d2
  for img in $(yq -r 'select(.kind=="Job" or .kind=="Deployment").spec | (.template.spec.containers[].image)' <<<"$out" | grep leasegate@); do
    [[ "$img" == *"@$want" ]] || bad "$mode: image $img does not use the $mode digest"
  done
  yq -r 'select(.kind=="NetworkPolicy").spec.egress[]?.to[]? | select(.podSelector.matchLabels."k8s-app"=="kube-dns") | .namespaceSelector.matchLabels."kubernetes.io/metadata.name"' <<<"$out" | grep -qx kube-system || bad "$mode: DNS egress not scoped to kube-system"
  # Config-contract env (internal/config): same set on api, worker and migrate, production only, secrets by reference.
  full="$(helm template rel $c -f $v --set frontend.mode=$mode --set image.embedded.digest=$d1 --set image.headless.digest=$d2 \
    --set directory.adminSubject=admin@example.com --set directory.serviceAccount.existingSecret=lg-sa \
    --set 'auth.adminGroups={admins@example.com,ops@example.com}' --set tuning.LEASEGATE_JOBS_GRACE=10m)"
  envof() { yq -r "select(.kind==\"$1\" and .metadata.name==\"$2\").spec.template.spec.containers[0].env[] | .name + \"=\" + (.value // (\"secret:\" + .valueFrom.secretKeyRef.name))" <<<"$full"; }
  for w in "Deployment rel-api" "Deployment rel-worker" "Job rel-migrate"; do
    e="$(envof $w)"
    for want in LEASEGATE_ENV=production LEASEGATE_PUBLIC_URL=https://lg.example.com LEASEGATE_OIDC_ISSUER=https://dex.example.com \
      LEASEGATE_OIDC_CLIENT_SECRET=secret:lg-dex LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY=secret:lg-audit LEASEGATE_DATABASE_URL=secret:lg-db LEASEGATE_METRICS_ADDR=:9090 \
      LEASEGATE_AUTH_ADMIN_GROUPS=admins@example.com,ops@example.com LEASEGATE_AUTH_ALLOWED_CONNECTORS=google \
      LEASEGATE_DIRECTORY_MODE=google LEASEGATE_DIRECTORY_ADMIN_SUBJECT=admin@example.com \
      LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE=/var/run/leasegate/directory/service-account.json LEASEGATE_JOBS_GRACE=10m; do
      grep -qxF "$want" <<<"$e" || bad "$mode: $w lacks env $want"
    done
    grep -q 'LEASEGATE_DEX_\|PROVIDERS_MODE\|INSECURE_DEV\|DIRECTORY_STATIC' <<<"$e" && bad "$mode: $w sets a stale or dev-only env"
  done
  [ "$(yq -r 'select(.kind=="Deployment" or .kind=="Job").spec.template.spec.volumes[]?.secret.secretName' <<<"$full" | grep -cx lg-sa)" = 3 ] \
    || bad "$mode: service-account Secret not mounted on api, worker and migrate"
  for dep in rel-api rel-worker; do # per Deployment: a missing port on one must not hide behind the other
    yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.spec.containers[0].ports[]? | select(.name==\"metrics\") | .containerPort" <<<"$full" | grep -x 9090 >/dev/null || bad "$mode: $dep metrics port missing"
  done
  yq -r 'select(.kind=="Service") | .spec.ports[] | select(.port == 9090 or .name == "metrics")' <<<"$full" 2>/dev/null | grep . >/dev/null && bad "$mode: a Service exposes metrics"
  if helm template rel $c -f $v --set tuning.LEASEGATE_ENV=dev >/dev/null 2>&1; then bad "$mode: tuning may override LEASEGATE_ENV"; fi
  if helm template rel $c -f $v --set tuning.LEASEGATE_PROVIDERS_MODE=mock >/dev/null 2>&1; then bad "$mode: tuning may set PROVIDERS_MODE"; fi
  for n in LEASEGATE_AUTH_ADMIN_GROUPS LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER LEASEGATE_HTTP_ADDR LEASEGATE_PROVIDERS_MOCK_STATE_PATH \
    LEASEGATE_DATABASE_URL_FILE LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY LEASEGATE_OIDC_CLIENT_SECRET_FILE LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE; do
    if helm template rel $c -f $v --set tuning.$n=x >/dev/null 2>&1; then bad "$mode: tuning may override $n"; fi
  done
  if helm template rel $c -f $v --set publicUrl= >/dev/null 2>&1; then bad "$mode: publicUrl is not required"; fi
  # Hardening: every pod/container is non-root, read-only, drops ALL, seccomp RuntimeDefault, has resources; api has probes.
  for kind in Deployment Job; do
    yq -e "select(.kind==\"$kind\").spec.template.spec | select(.securityContext.runAsNonRoot != true or .securityContext.seccompProfile.type != \"RuntimeDefault\")" <<<"$out" >/dev/null 2>&1 && bad "$mode: $kind pod security context"
    yq -e "select(.kind==\"$kind\").spec.template.spec | (.initContainers // []) + .containers | .[] | select(.securityContext.readOnlyRootFilesystem != true or .securityContext.capabilities.drop[0] != \"ALL\" or .resources.limits.memory == null)" <<<"$out" >/dev/null 2>&1 && bad "$mode: $kind container hardening/resources"
  done
  [ "$(yq -r 'select(.kind=="Deployment" and .metadata.name=="rel-api").spec.template.spec | .initContainers[0].args[0] + " " + .containers[0].readinessProbe.httpGet.path' <<<"$out")" = "doctor /health/ready" ] || bad "$mode: api lacks doctor init container or readiness probe"
  yq -r 'select(.kind=="PodDisruptionBudget").metadata.name' <<<"$out" | grep -qx rel-api || bad "$mode: api PDB missing"
  if helm template rel $c -f $v --set directory.mode=static --set directory.static.existingConfigMap=x >/dev/null 2>&1; then bad "$mode: production allows the static directory"; fi
  helm template rel $c -f $v --set env=staging --set directory.mode=static --set directory.static.existingConfigMap=x | grep -q 'value: "/var/run/leasegate/static/groups.json"' || bad "$mode: staging static directory not wired"
done
# Graceful termination: preStop sleep + drain timeout fit inside the grace period on api and worker; env matches.
for dep in rel-api rel-worker; do
  got="$(helm template rel $c -f $v --set shutdown.preStopSleepSeconds=7 --set shutdown.timeoutSeconds=12 | yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.spec | (.terminationGracePeriodSeconds|tostring) + \" \" + (.containers[0].lifecycle.preStop.sleep.seconds|tostring) + \" \" + (.containers[0].env[] | select(.name==\"LEASEGATE_SHUTDOWN_TIMEOUT\").value)")"
  [ "$got" = "24 7 12s" ] || bad "$dep shutdown wiring: '$got' (want grace 24, preStop 7, timeout 12s)"
done
if helm template rel $c -f $v --set tuning.LEASEGATE_SHUTDOWN_TIMEOUT=1s >/dev/null 2>&1; then bad "tuning may override LEASEGATE_SHUTDOWN_TIMEOUT"; fi
# Monitoring through the default-deny NetworkPolicy: the scraper needs an explicit allowance on the metrics port only.
if helm template rel $c -f $v --set metrics.podMonitor.enabled=true >/dev/null 2>&1; then bad "podMonitor without networkPolicy.metricsFrom must fail"; fi
mon="$(helm template rel $c -f $v --set metrics.podMonitor.enabled=true --set-json 'networkPolicy.metricsFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]')"
[ "$(yq -r 'select(.kind=="NetworkPolicy").spec.ingress[]? | select(.from[].namespaceSelector.matchLabels."kubernetes.io/metadata.name"=="monitoring") | .ports[].port' <<<"$mon")" = 9090 ] \
  || bad "metricsFrom does not open exactly port 9090 to the scraper"
command -v promtool >/dev/null && { promtool check rules $c/files/prometheus-rules.yaml >/dev/null || bad "prometheus rules invalid"; }
exit $fail
