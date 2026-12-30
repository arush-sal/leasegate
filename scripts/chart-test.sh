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
    grep -q 'LEASEGATE_DEX_\|INSECURE_DEV\|DIRECTORY_STATIC' <<<"$e" && bad "$mode: $w sets a stale or dev-only env"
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

# --- Phase A: providers, per-component SAs, DB roles, scopes, OIDC mode, metrics annotations, migrate modes ---
T() { helm template rel $c -f $v "$@"; }
# env of container 0 (or init container with INIT=1) as NAME=value / NAME=secret:<name>:<key> lines
E() { local sel='.containers[0]'; [ "${INIT:-}" = 1 ] && sel='.initContainers[0]'; yq -r "select(.kind==\"$2\" and (.metadata.name|test(\"$3\"))).spec.template.spec | $sel.env[] | .name + \"=\" + (.value // (\"secret:\" + .valueFrom.secretKeyRef.name + \":\" + .valueFrom.secretKeyRef.key))" <<<"$1"; }
has() { grep -qxF -- "$2" <<<"$1"; }
prov="$(T --set providers.mode=none --set providers.aws.enabled=true --set-string providers.aws.accountId=111122223333 --set providers.aws.region=us-east-1 \
  --set providers.eks.enabled=true --set-string providers.eks.accountId=111122223333 --set 'providers.eks.regions={us-west-2,eu-west-1}' \
  --set providers.github.enabled=true --set providers.github.appId=12345 --set providers.github.privateKey.existingSecret=lg-gh \
  --set githubLink.clientId=Iv1.abc --set githubLink.clientSecret.existingSecret=lg-ghlink)"
w="$(E "$prov" Deployment '^rel-worker$')" a="$(E "$prov" Deployment '^rel-api$')" m="$(E "$prov" Job 'migrate')" di="$(INIT=1 E "$prov" Deployment '^rel-api$')"
for want in LEASEGATE_PROVIDERS_AWS_ENABLED=true LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID=111122223333 LEASEGATE_PROVIDERS_AWS_REGION=us-east-1 \
  LEASEGATE_PROVIDERS_EKS_ENABLED=true LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID=111122223333 LEASEGATE_PROVIDERS_EKS_REGIONS=us-west-2,eu-west-1 \
  LEASEGATE_PROVIDERS_GITHUB_ENABLED=true LEASEGATE_PROVIDERS_GITHUB_APP_ID=12345 LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE=/var/run/leasegate/github/private-key.pem; do
  has "$w" "$want" || bad "worker lacks $want"
done
grep -q 'PROVIDERS_\(AWS\|EKS\|GITHUB\)' <<<"$m" && bad "provider env leaked to migrate"
for ae in "$a" "$di"; do # api and its doctor init: non-secret flags only (so /me lists the providers), never key/credentials
  for want in LEASEGATE_PROVIDERS_AWS_ENABLED=true LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID=111122223333 LEASEGATE_PROVIDERS_AWS_REGION=us-east-1 \
    LEASEGATE_PROVIDERS_EKS_ENABLED=true LEASEGATE_PROVIDERS_EKS_REGIONS=us-west-2,eu-west-1 LEASEGATE_PROVIDERS_GITHUB_ENABLED=true LEASEGATE_PROVIDERS_MODE=none; do
    has "$ae" "$want" || bad "api/doctor lacks $want"
  done
  grep -q 'PRIVATE_KEY\|ENDPOINT' <<<"$ae" && bad "github key or endpoint env on api/doctor"
done
# providers.mode: always explicit; mock/fake refused with a real provider unless allowMockWithReal.
has "$(E "$(T)" Deployment '^rel-api$')" LEASEGATE_PROVIDERS_MODE=none || bad "default providers.mode not rendered as none"
has "$(E "$(T --set env=staging --set providers.mode=mock)" Deployment '^rel-worker$')" LEASEGATE_PROVIDERS_MODE=mock || bad "mock mode not rendered"
if T --set env=staging --set providers.mode=mock --set providers.aws.enabled=true --set-string providers.aws.accountId=111122223333 --set providers.aws.region=us-east-1 >/dev/null 2>&1; then bad "mock with a real provider must fail"; fi
T --set env=staging --set providers.mode=mock --set providers.allowMockWithReal=true --set providers.aws.enabled=true --set-string providers.aws.accountId=111122223333 --set providers.aws.region=us-east-1 >/dev/null 2>&1 || bad "allowMockWithReal should permit mock with a real provider"
grep -q 'GITHUB_LINK' <<<"$m" && bad "githubLink env leaked to migrate"
grep -q 'GITHUB_LINK' <<<"$w" && bad "githubLink env on the worker"
has "$a" LEASEGATE_GITHUB_LINK_CLIENT_ID=Iv1.abc && has "$a" LEASEGATE_GITHUB_LINK_CLIENT_SECRET=secret:lg-ghlink:client-secret || bad "api lacks githubLink env"
has "$di" LEASEGATE_GITHUB_LINK_CLIENT_ID=Iv1.abc || bad "doctor init (api pod) lacks githubLink env"
[ "$(yq -r 'select(.kind=="Deployment" and .metadata.name=="rel-worker").spec.template.spec.volumes[]?.secret.secretName' <<<"$prov")" = lg-gh ] || bad "github key Secret not mounted on worker"
[ "$(yq -r 'select(.kind=="Deployment" or .kind=="Job").spec.template.spec.volumes[]?.secret.secretName' <<<"$prov" | grep -cx lg-gh)" = 1 ] || bad "github key Secret mounted beyond the worker"
for n in LEASEGATE_PROVIDERS_EKS_REGIONS LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE LEASEGATE_OIDC_MODE LEASEGATE_DATABASE_APP_ROLE LEASEGATE_DATABASE_ALLOW_OWNER_ROLE LEASEGATE_SCOPES_FILE; do
  if T --set tuning.$n=x >/dev/null 2>&1; then bad "tuning may override $n"; fi
done
if T --set providers.github.enabled=true >/dev/null 2>&1; then bad "github enabled without key Secret must fail"; fi
# Service accounts: one per component, own annotations; IRSA role only on the worker; token automount stays off.
sas="$(T --set 'serviceAccount.worker.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/lg-worker' --set serviceAccount.api.annotations.team=x --set frontend.mode=standalone)"
[ "$(yq -r 'select(.kind=="ServiceAccount").metadata.name' <<<"$sas" | grep -v '^---$' | sort | tr '\n' ' ')" = "rel-api rel-migrate rel-web rel-worker " ] || bad "expected SAs rel-api rel-migrate rel-web rel-worker"
[ "$(yq -r 'select(.kind=="ServiceAccount" and .metadata.name=="rel-worker").metadata.annotations."eks.amazonaws.com/role-arn"' <<<"$sas")" = arn:aws:iam::111122223333:role/lg-worker ] || bad "worker SA lacks IRSA annotation"
[ "$(yq -r 'select(.kind=="ServiceAccount" and .metadata.name=="rel-api").metadata.annotations.team' <<<"$sas")" = x ] || bad "api SA annotations not rendered"
[ "$(yq -r 'select(.kind=="ServiceAccount" and .metadata.name=="rel-worker").automountServiceAccountToken' <<<"$sas")" = false ] || bad "worker SA automount must stay false"
for dep in api worker web; do
  [ "$(yq -r "select(.kind==\"Deployment\" and .metadata.name==\"rel-$dep\").spec.template.spec | .serviceAccountName + \" \" + (.automountServiceAccountToken|tostring)" <<<"$sas")" = "rel-$dep false" ] || bad "rel-$dep serviceAccountName/automount"
done
[ "$(yq -r 'select(.kind=="Job").spec.template.spec.serviceAccountName' <<<"$sas")" = rel-migrate ] || bad "migrate Job SA"
for comp in api migrate web; do
  if T --set frontend.mode=standalone --set "serviceAccount.$comp.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111122223333:role/x" >/dev/null 2>&1; then bad "IRSA role-arn allowed on $comp SA"; fi
done
# Database roles (C1).
db="$(T --set database.migrate.existingSecret=lg-db-owner --set database.migrate.urlKey=owner-url --set database.appRole=leasegate_app --set database.allowOwnerRole=true)"
m="$(E "$db" Job migrate)" a="$(E "$db" Deployment '^rel-api$')" w="$(E "$db" Deployment '^rel-worker$')" di="$(INIT=1 E "$db" Deployment '^rel-api$')"
has "$m" LEASEGATE_DATABASE_URL=secret:lg-db-owner:owner-url && has "$m" LEASEGATE_DATABASE_APP_ROLE=leasegate_app || bad "migrate Job lacks owner URL / app role"
grep -q ALLOW_OWNER_ROLE <<<"$m" && bad "migrate Job must not get ALLOW_OWNER_ROLE"
for x in "$a" "$w" "$di"; do
  has "$x" LEASEGATE_DATABASE_URL=secret:lg-db:url || bad "serving pod does not use the app DB secret"
  has "$x" LEASEGATE_DATABASE_ALLOW_OWNER_ROLE=true || bad "serving pod lacks ALLOW_OWNER_ROLE"
  grep -q APP_ROLE <<<"$x" && bad "serving pod got APP_ROLE"
done
d0="$(E "$(T)" Job migrate)"; has "$d0" LEASEGATE_DATABASE_URL=secret:lg-db:url || bad "migrate default must reuse the app secret"
grep -q 'APP_ROLE\|ALLOW_OWNER\|SCOPES' <<<"$d0$(E "$(T)" Deployment '^rel-api$')" && bad "role/scopes env present by default"
# Scopes (C2): verbatim ConfigMap + mount on the migrate Job only, env only when non-empty.
sc="$(T --set-json 'scopes=[{"provider":"eks","scope_key":"aws/111122223333/eks/us-east-1/dev-cluster","protect_tag_key":"leasegate-protect"}]')"
[ "$(yq -r 'select(.kind=="ConfigMap" and .metadata.name=="rel-scopes").data."scopes.yaml"' <<<"$sc" | yq -r '.[0].scope_key')" = aws/111122223333/eks/us-east-1/dev-cluster ] || bad "scopes ConfigMap missing/not verbatim"
has "$(E "$sc" Job migrate)" LEASEGATE_SCOPES_FILE=/etc/leasegate/scopes.yaml || bad "migrate lacks LEASEGATE_SCOPES_FILE"
[ "$(yq -r 'select(.kind=="Job").spec.template.spec.volumes[]?.configMap.name' <<<"$sc")" = rel-scopes ] || bad "scopes ConfigMap not mounted on migrate"
[ "$(yq -r 'select(.kind=="Job").spec.template.spec.containers[0].volumeMounts[]? | select(.name=="scopes") | .mountPath + (.readOnly|tostring)' <<<"$sc")" = "/etc/leasegate/scopes.yamltrue" ] || bad "scopes mount"
grep -q SCOPES <<<"$(E "$sc" Deployment '^rel-worker$')$(E "$sc" Deployment '^rel-api$')" && bad "scopes env leaked to serving pods"
[ -z "$(yq -r 'select(.kind=="ConfigMap").metadata.name' <<<"$(T)")" ] || bad "scopes ConfigMap rendered with empty scopes"
# Policy data (rc.3 R1): ConfigMap mounted read-only on api (and its doctor init) and worker only; env only when non-empty.
cs="$(T --set-json 'scopes=[{"provider":"eks","eks":{"cluster_scope_policy_arns":["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"]}}]')"
[ "$(yq -r 'select(.kind=="ConfigMap" and .metadata.name=="rel-scopes").data."scopes.yaml"' <<<"$cs" | yq -r '.[0].eks.cluster_scope_policy_arns[0]')" = arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy ] || bad "cluster_scope_policy_arns not rendered"

pd="$(T --set-json 'policy.data={"approver_groups":["group:approvers@example.com"],"approver_groups_by_provider":{"eks":["group:k8s@example.com"]}}')"
[ "$(yq -r 'select(.kind=="ConfigMap" and .metadata.name=="rel-policy-data").data."policy-data.yaml"' <<<"$pd" | yq -r '.approver_groups[0]')" = group:approvers@example.com ] || bad "policy-data ConfigMap missing/not verbatim"
for x in "$(E "$pd" Deployment '^rel-api$')" "$(E "$pd" Deployment '^rel-worker$')" "$(INIT=1 E "$pd" Deployment '^rel-api$')"; do
  has "$x" LEASEGATE_POLICY_DATA_FILE=/etc/leasegate/policy-data/policy-data.yaml || bad "api/worker/doctor lacks LEASEGATE_POLICY_DATA_FILE"
done
grep -q POLICY_DATA <<<"$(E "$pd" Job migrate)" && bad "policy data env leaked to migrate"
for dep in rel-api rel-worker; do
  [ "$(yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.spec.containers[0].volumeMounts[]? | select(.name==\"policy-data\") | .mountPath + (.readOnly|tostring)" <<<"$pd")" = "/etc/leasegate/policy-datatrue" ] || bad "$dep policy-data mount"
  [ -n "$(yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.metadata.annotations.\"checksum/policy-data\" // \"\"" <<<"$pd")" ] || bad "$dep lacks checksum/policy-data"
done
grep -q POLICY_DATA <<<"$(E "$(T)" Deployment '^rel-api$')$(E "$(T)" Deployment '^rel-worker$')" && bad "policy data env rendered by default"
if T --set tuning.LEASEGATE_POLICY_DATA_FILE=x >/dev/null 2>&1; then bad "tuning may override LEASEGATE_POLICY_DATA_FILE"; fi
for bad_data in '{"approver_group":"group:a@example.com"}' '{"approver_groups":["a@example.com"]}' '{"approver_groups_by_scope":{"111122223333":[]}}' '{"approver_groups_by_provider":{"gcp":["group:a@example.com"]}}'; do
  if T --set-json "policy.data=$bad_data" >/dev/null 2>&1; then bad "invalid policy.data accepted: $bad_data"; fi
done
# OIDC mode (C3).
has "$(E "$(T)" Deployment '^rel-api$')" LEASEGATE_OIDC_MODE=dex || bad "default oidc mode is not dex"
for dep in '^rel-api$' '^rel-worker$'; do has "$(E "$(T --set oidc.mode=google)" Deployment "$dep")" LEASEGATE_OIDC_MODE=google || bad "$dep lacks oidc google mode"; done
if T --set oidc.mode=saml >/dev/null 2>&1; then bad "invalid oidc.mode accepted"; fi
# requireHostedDomain: only rendered when set (null = mode default).
grep -q REQUIRE_HOSTED_DOMAIN <<<"$(E "$(T)" Deployment '^rel-api$')" && bad "REQUIRE_HOSTED_DOMAIN rendered by default"
has "$(E "$(T --set oidc.requireHostedDomain=false --set oidc.mode=google)" Deployment '^rel-worker$')" LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN=false || bad "requireHostedDomain=false not rendered"
has "$(E "$(T --set oidc.requireHostedDomain=true)" Deployment '^rel-api$')" LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN=true || bad "requireHostedDomain=true not rendered"
if T --set tuning.LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN=true >/dev/null 2>&1; then bad "tuning may override LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN"; fi
# google mode: the (default dex-era) allowedConnectors must not be rendered; dex mode keeps it.
grep -q ALLOWED_CONNECTORS <<<"$(E "$(T --set oidc.mode=google)" Deployment '^rel-api$')" && bad "google mode renders ALLOWED_CONNECTORS"
has "$(E "$(T)" Deployment '^rel-api$')" LEASEGATE_AUTH_ALLOWED_CONNECTORS=google || bad "dex mode lost ALLOWED_CONNECTORS"
# Metrics annotations: off by default, on request; port follows metrics.addr.
[ -z "$(yq -r 'select(.kind=="Deployment").spec.template.metadata.annotations."prometheus.io/scrape"' <<<"$(T)" | grep -v '^---$\|^$\|null')" ] || bad "prometheus annotations on by default"
pa="$(T --set metrics.prometheusAnnotations.enabled=true --set metrics.addr=:9191 --set podAnnotations.x=y)"
for dep in rel-api rel-worker; do
  [ "$(yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.metadata.annotations | .\"prometheus.io/scrape\" + .\"prometheus.io/port\" + .\"prometheus.io/path\" + .x" <<<"$pa")" = "true9191/metricsy" ] || bad "$dep prometheus annotations"
  yq -r "select(.kind==\"Deployment\" and .metadata.name==\"$dep\").spec.template.spec.containers[0].ports[] | select(.name==\"metrics\") | .containerPort" <<<"$pa" | grep -qx 9191 || bad "$dep metrics containerPort does not follow metrics.addr"
done
[ "$(yq -r 'select(.kind=="NetworkPolicy").spec.ingress[]? | .ports[].port' <<<"$(T --set metrics.addr=:9191 --set-json 'networkPolicy.metricsFrom=[{"podSelector":{}}]')")" = 9191 ] || bad "NetworkPolicy metrics port does not follow metrics.addr"
# migrate.mode (C4).
aw="$(T --set migrate.mode=argocdWave --set frontend.mode=standalone)"
[ "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$aw")" != rel-migrate ] && [[ "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$aw")" =~ ^rel-migrate-[0-9a-f]{8}$ ]] || bad "argocdWave Job name is not hash-suffixed"
[ "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$aw")" = "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$(T --set migrate.mode=argocdWave --set frontend.mode=standalone)")" ] || bad "argocdWave Job name unstable"
[ "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$aw")" != "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$(T --set migrate.mode=argocdWave --set frontend.mode=standalone --set image.tag=9.9.9)")" ] || bad "argocdWave Job name ignores image"
grep -q 'helm.sh/hook' <<<"$aw" && bad "argocdWave renders helm hooks"
[ "$(yq -r 'select(.kind=="Job").spec.ttlSecondsAfterFinished' <<<"$aw")" = null ] || bad "argocdWave Job has a TTL"
[ "$(yq -r 'select(.kind=="Job").metadata.annotations."argocd.argoproj.io/sync-wave"' <<<"$aw")" = 1 ] || bad "Job wave"
[ "$(yq -r 'select(.kind=="ServiceAccount" and .metadata.name=="rel-migrate").metadata.annotations."argocd.argoproj.io/sync-wave"' <<<"$aw")" = 0 ] || bad "migrate SA wave"
for dep in api worker web; do [ "$(yq -r "select(.kind==\"Deployment\" and .metadata.name==\"rel-$dep\").metadata.annotations.\"argocd.argoproj.io/sync-wave\"" <<<"$aw")" = 2 ] || bad "$dep Deployment wave"; done
[ "$(yq -r 'select(.kind=="ConfigMap").metadata.annotations."argocd.argoproj.io/sync-wave"' <<<"$(T --set migrate.mode=argocdWave --set-json 'scopes=[{"a":1}]')")" = 0 ] || bad "scopes ConfigMap wave"
yq -r 'select(.kind=="ConfigMap").metadata.annotations."helm.sh/hook"' <<<"$sc" | grep -q pre-install || bad "helmHook scopes ConfigMap must be a pre-install hook"
[ "$(yq -r 'select(.kind=="Job").metadata.name' <<<"$(T)")" = rel-migrate ] || bad "helmHook Job name changed"
grep -q 'argocd.argoproj.io' <<<"$(T)" && bad "argocd annotations rendered by default in helmHook mode"
ah="$(T --set migrate.argocdHookAnnotations=true)"
[ "$(yq -r 'select(.kind=="Job").metadata.annotations."argocd.argoproj.io/hook"' <<<"$ah")" = PreSync ] || bad "argocdHookAnnotations: hook PreSync"
yq -r 'select(.kind=="Job").metadata.annotations."argocd.argoproj.io/hook-delete-policy"' <<<"$ah" | grep -q BeforeHookCreation || bad "argocdHookAnnotations: delete policy"
if T --set migrate.mode=bogus >/dev/null 2>&1; then bad "invalid migrate.mode accepted"; fi
# The shipped EKS/ArgoCD example must render (and carry IRSA only on the worker).
ex="$(helm template leasegate $c -f deploy/examples/eks-argocd/values.yaml)" || bad "eks-argocd example does not render"
[ "$(yq -r 'select(.kind=="ServiceAccount" and .metadata.annotations."eks.amazonaws.com/role-arn" != null).metadata.name' <<<"$ex" | grep -v '^---$')" = leasegate-worker ] || bad "eks-argocd example: IRSA not on worker only"
# Fix pass: Job name hash covers the whole pod template; SA names must not collide; migrate deadline.
jn() { yq -r 'select(.kind=="Job").metadata.name' <<<"$(T --set migrate.mode=argocdWave --set frontend.mode=standalone "$@")" | grep -v '^---$'; }
[ "$(jn)" = "$(jn)" ] || bad "Job name unstable"
for a in "--set logLevel=debug" "--set tuning.LEASEGATE_FOO=bar" "--set migrate.resources.limits.memory=512Mi" "--set nodeSelector.a=b" "--set metrics.addr=:9191" "--set auth.allowedUsers[0]=x@example.com"; do
  [ "$(jn)" != "$(jn $a)" ] || bad "Job name ignores: $a"
done
if T --set serviceAccount.api.name=same --set serviceAccount.worker.name=same >/dev/null 2>&1; then bad "colliding ServiceAccount names accepted"; fi
[ "$(yq -r 'select(.kind=="Job").spec.activeDeadlineSeconds' <<<"$(T)")" = 900 ] || bad "helmHook Job default activeDeadlineSeconds"
[ "$(yq -r 'select(.kind=="Job").spec.activeDeadlineSeconds' <<<"$(T --set migrate.mode=argocdWave --set migrate.activeDeadlineSeconds=120)")" = 120 ] || bad "argocdWave Job activeDeadlineSeconds"
if T --set migrate.activeDeadlineSeconds=0 >/dev/null 2>&1; then bad "activeDeadlineSeconds=0 accepted"; fi
# rc.5: directory mode none, requester domains, user:<email> approvers.
dn="$(T --set directory.mode=none --set-json 'auth.requesterDomains=["example.com"]' --set-json 'policy.data={"approver_groups":["user:lead@example.com"]}')" || bad "directory none / requesterDomains / user principal did not render"
has "$(E "$dn" Deployment '^rel-api$')" LEASEGATE_DIRECTORY_MODE=none || bad "directory mode none not rendered"
has "$(E "$dn" Deployment '^rel-api$')" LEASEGATE_AUTH_REQUESTER_DOMAINS=example.com || bad "requesterDomains not rendered"
grep -q REQUESTER_DOMAINS <<<"$(E "$(T)" Deployment '^rel-api$')" && bad "requesterDomains rendered by default"
if T --set tuning.LEASEGATE_AUTH_REQUESTER_DOMAINS=x >/dev/null 2>&1; then bad "tuning may override LEASEGATE_AUTH_REQUESTER_DOMAINS"; fi
# Usable as a Helm dependency: Helm injects `global` into every subchart's values.
T --set global.imageRegistry=registry.example.com >/dev/null 2>&1 || bad "global values rejected (chart unusable as a subchart dependency)"
exit $fail
