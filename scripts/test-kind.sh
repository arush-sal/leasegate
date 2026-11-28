#!/usr/bin/env bash
# `make test-kind`: install the Helm chart prod-like on a throwaway kind cluster and run the browser E2E through https.
#   kind (pinned node image) + Traefik ingress + cert-manager self-signed CA + in-cluster PostgreSQL and Dex (TEST ONLY,
#   tests/kind/*.yaml); the embedded image is built locally and `kind load`ed; helm install (migrate pre-install hook),
#   seed, helm upgrade (pre-upgrade hook, rolling restart), then Playwright against https://leasegate.test.
# One hostname per service everywhere: Chromium maps leasegate.test:443 / dex.leasegate.test:443 to the kind port mapping
# (--host-resolver-rules) and trusts the CA through an NSS db; pods resolve both names to the Traefik Service (CoreDNS
# rewrite) and trust the CA through the chart's trustedCA. The cluster (unique name) and state dir are deleted on exit.
# Never touches make dev (no compose, no fixed ports). KEEP_CLUSTER=1 keeps the cluster for debugging.
# TEST_KIND_CNI=calico replaces kindnet with pinned Calico and proves the chart's NetworkPolicy is enforced: a pod outside
# networkPolicy.ingressFrom cannot reach the api port, while the ingress (Traefik namespace) can.
# Requires docker, kind, helm, kubectl, certutil (libnss3-tools), openssl, node (.nvmrc), go.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Pinned dependencies (bump together; digests verified at pull time).
KIND_NODE=kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5
TRAEFIK_CHART=oci://ghcr.io/traefik/helm/traefik TRAEFIK_VERSION=42.4.0
TRAEFIK_IMAGE_TAG=v3.7.18@sha256:9c437ac4f09ce6f4980a8544902d3475fdf70a1a7c578729581d2535dfa7d635
CM_CHART=oci://quay.io/jetstack/charts/cert-manager CM_VERSION=v1.21.3
CM_DIGESTS=(--set image.digest=sha256:9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc
  --set webhook.image.digest=sha256:055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458
  --set cainjector.image.digest=sha256:083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f
  --set startupapicheck.image.digest=sha256:1c519d4afca1413d1e4ccd78bdc756184418ab55a34569a3b3de39d32f9974e1)

# TEST_KIND_CNI=calico only: manifest pinned by sha256, its images rewritten to digests.
CALICO_VERSION=v3.33.1
CALICO_MANIFEST_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
CALICO_DIGESTS=(calico=sha256:fc7c26a079896ada2bea3b0bd7732430e0b095a9af726ed2150fe0894d748d4b
  node=sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337
  third-party-cni-plugins=sha256:3e1f07559df83c36cc3ff6db7d288e8893893ea9517434d5d9cf1e326737b6f3)
PROBE_IMAGE=docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
cni="${TEST_KIND_CNI:-kindnet}"
case "$cni" in kindnet|calico) ;; *) echo "test-kind: TEST_KIND_CNI must be kindnet or calico, got '$cni'" >&2; exit 2;; esac

for t in docker kind helm kubectl certutil openssl node go; do command -v "$t" >/dev/null || { echo "test-kind: $t not found" >&2; exit 1; }; done
id="$$-$RANDOM"
cluster="leasegate-e2e-$id"
state="$(mktemp -d "${TMPDIR:-/tmp}/leasegate-kind.XXXXXX")"
export KUBECONFIG="$state/kubeconfig"
ns=leasegate
image_repo=localhost/leasegate image_tag="kind-$id"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
log() { echo "test-kind: $*"; }

teardown() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$rc" -ne 0 ]; then
    log "FAILED (exit $rc); cluster state:"
    kubectl get pods -A -o wide 2>/dev/null | tail -30 || true
    kubectl -n "$ns" logs deploy/leasegate-api --all-containers --tail=40 2>/dev/null || true
    kubectl -n "$ns" logs deploy/leasegate-worker --tail=40 2>/dev/null || true
  fi
  if [ "${KEEP_CLUSTER:-}" = 1 ]; then log "kept cluster $cluster (KUBECONFIG=$KUBECONFIG; kind delete cluster --name $cluster)"
  else kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$state"; fi
  docker image rm "$image_repo:$image_tag-embedded" >/dev/null 2>&1 || true
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

log "building the embedded image"
make --no-print-directory build-embedded >"$state/build.log" 2>&1 || { tail -30 "$state/build.log"; exit 1; }
mkdir -p "$state/ctx/linux/amd64" && cp dist/leasegate "$state/ctx/linux/amd64/leasegate"
docker buildx build --quiet --load --platform linux/amd64 -f deploy/docker/Dockerfile.embedded \
  -t "$image_repo:$image_tag-embedded" "$state/ctx" >/dev/null

log "creating kind cluster $cluster (https on 127.0.0.1:$port, cni $cni)"
cat >"$state/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    image: $KIND_NODE
    extraPortMappings: [{containerPort: 30443, hostPort: $port, listenAddress: 127.0.0.1, protocol: TCP}]
EOF
wait=(--wait 120s)
if [ "$cni" = calico ]; then
  # Nodes stay NotReady until a CNI runs, so do not --wait here; Calico's default IP pool is 192.168.0.0/16.
  printf 'networking: {disableDefaultCNI: true, podSubnet: 192.168.0.0/16}\n' >>"$state/kind.yaml"; wait=()
fi
kind create cluster --name "$cluster" --config "$state/kind.yaml" "${wait[@]}" >"$state/kind.log" 2>&1 || { cat "$state/kind.log"; exit 1; }
if [ "$cni" = calico ]; then
  log "installing Calico $CALICO_VERSION"
  curl -fsSL -o "$state/calico.yaml" "https://raw.githubusercontent.com/projectcalico/calico/$CALICO_VERSION/manifests/calico.yaml"
  echo "$CALICO_MANIFEST_SHA256  $state/calico.yaml" | sha256sum -c --quiet - || { echo "test-kind: calico.yaml checksum mismatch" >&2; exit 1; }
  for d in "${CALICO_DIGESTS[@]}"; do sed -i "s|quay.io/calico/${d%%=*}:$CALICO_VERSION\$|&@${d#*=}|" "$state/calico.yaml"; done
  [ "$(grep -c "image: quay.io/calico/.*:$CALICO_VERSION@sha256:" "$state/calico.yaml")" = "$(grep -c 'image: quay.io/calico/' "$state/calico.yaml")" ] \
    || { echo "test-kind: unpinned Calico image in manifest" >&2; exit 1; }
  kubectl apply -f "$state/calico.yaml" >/dev/null
  kubectl -n kube-system rollout status ds/calico-node --timeout=300s >/dev/null
  kubectl -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s >/dev/null
  kubectl wait --for=condition=Ready nodes --all --timeout=120s >/dev/null
fi
kind load docker-image --name "$cluster" "$image_repo:$image_tag-embedded" >/dev/null

log "installing Traefik $TRAEFIK_VERSION and cert-manager $CM_VERSION"
helm install traefik "$TRAEFIK_CHART" --version "$TRAEFIK_VERSION" -n traefik --create-namespace --wait --timeout 5m \
  --set image.tag="$TRAEFIK_IMAGE_TAG" --set service.spec.type=NodePort --set ports.websecure.nodePort=30443 >/dev/null
helm install cert-manager "$CM_CHART" --version "$CM_VERSION" -n cert-manager --create-namespace --wait --timeout 5m \
  --set crds.enabled=true "${CM_DIGESTS[@]}" >/dev/null

# Pods resolve the public names to the ingress, so the issuer URL is identical inside and outside the cluster.
kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}' >"$state/Corefile"
sed -i 's|^\(\s*\)ready$|&\n\1rewrite name exact leasegate.test traefik.traefik.svc.cluster.local\n\1rewrite name exact dex.leasegate.test traefik.traefik.svc.cluster.local|' "$state/Corefile"
grep -q 'rewrite name exact dex.leasegate.test' "$state/Corefile" || { echo "test-kind: CoreDNS rewrite not applied" >&2; exit 1; }
kubectl -n kube-system create configmap coredns --from-file=Corefile="$state/Corefile" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n kube-system rollout restart deploy/coredns >/dev/null && kubectl -n kube-system rollout status deploy/coredns --timeout=120s >/dev/null

kubectl create namespace "$ns" >/dev/null
for _ in $(seq 30); do kubectl apply -f tests/kind/pki.yaml >/dev/null 2>&1 && break; sleep 2; done # webhook warm-up
kubectl apply -f tests/kind/pki.yaml >/dev/null
kubectl -n "$ns" wait certificate/leasegate-tls --for=condition=Ready --timeout=120s >/dev/null
kubectl -n "$ns" get secret leasegate-tls -o jsonpath='{.data.ca\.crt}' | base64 -d >"$state/ca.crt"

log "starting PostgreSQL and Dex"
kubectl apply -f tests/kind/postgres.yaml -f tests/kind/dex.yaml >/dev/null
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s >/dev/null
kubectl -n "$ns" rollout status deploy/dex --timeout=180s >/dev/null
# Prove the host path (browser) to Dex through Traefik with the CA, before the app depends on it.
for _ in $(seq 60); do
  curl -fsS --cacert "$state/ca.crt" --connect-to "dex.leasegate.test:443:127.0.0.1:$port" \
    https://dex.leasegate.test/dex/.well-known/openid-configuration -o /dev/null 2>/dev/null && break; sleep 1
done
curl -fsS --cacert "$state/ca.crt" --connect-to "dex.leasegate.test:443:127.0.0.1:$port" https://dex.leasegate.test/dex/.well-known/openid-configuration -o /dev/null

# Secrets by reference only (existingSecret). Test-only values; the pseudonym key is random per run.
kubectl -n "$ns" create secret generic leasegate-db \
  --from-literal=url="postgres://leasegate:kind-only-not-a-secret@postgres.$ns.svc:5432/leasegate?sslmode=disable" >/dev/null
kubectl -n "$ns" create secret generic leasegate-dex --from-literal=client-secret=kind-only-not-a-secret >/dev/null
kubectl -n "$ns" create secret generic leasegate-audit --from-literal=audit-pseudonym-key="$(openssl rand -hex 32)" >/dev/null
kubectl -n "$ns" create configmap leasegate-groups --from-file=groups.json=tests/fixtures/dev/groups.json >/dev/null

chart=(deploy/helm/leasegate -n "$ns" -f deploy/helm/leasegate/ci/kind-values.yaml --set image.repository="$image_repo" --set image.tag="$image_tag" --wait --timeout 5m)
log "helm install (pre-install migrate hook, doctor init container)"
helm install leasegate "${chart[@]}" >/dev/null
kubectl -n "$ns" exec -i deploy/postgres -- psql -v ON_ERROR_STOP=1 -q -U leasegate -d leasegate <tests/fixtures/dev/seed.sql
log "helm upgrade (pre-upgrade migrate hook, rolling restart)"
helm upgrade leasegate "${chart[@]}" --set podAnnotations.leasegate-upgrade-test="$id" >/dev/null
[ "$(helm -n "$ns" history leasegate -o json | jq -r '[.[].status] | join(",")')" = "superseded,deployed" ] || { helm -n "$ns" history leasegate; exit 1; }

# https-only response headers through the ingress.
# No retry: the chart's preStop sleep keeps old pods serving until Traefik has dropped them (no 504 after the rollout).
headers="$(curl -fsS -D - -o /dev/null --cacert "$state/ca.crt" --connect-to "leasegate.test:443:127.0.0.1:$port" https://leasegate.test/login)"
grep -qi '^strict-transport-security: max-age=31536000' <<<"$headers" || { echo "test-kind: HSTS missing: $headers" >&2; exit 1; }

if [ "$cni" = calico ]; then
  # NetworkPolicy enforcement: same probe image and target from an allowed and two disallowed namespaces.
  np_probe() { # <namespace> -> Succeeded | Failed (wget of the api Service port from a fresh unlabeled pod there)
    local n="np-probe-$RANDOM" p=""
    kubectl -n "$1" run "$n" --image="$PROBE_IMAGE" --restart=Never --command -- \
      wget -q -T 5 -O /dev/null "http://leasegate-api.$ns.svc:8080/health/live" >/dev/null
    for _ in $(seq 90); do
      p="$(kubectl -n "$1" get pod "$n" -o jsonpath='{.status.phase}')"; case "$p" in Succeeded|Failed) break;; esac; sleep 1
    done
    kubectl -n "$1" delete pod "$n" --wait=false >/dev/null
    echo "$p"
  }
  got="traefik=$(np_probe traefik) default=$(np_probe default) $ns=$(np_probe "$ns")"
  log "NetworkPolicy probe (api :8080): $got"
  [ "$got" = "traefik=Succeeded default=Failed $ns=Failed" ] || { echo "test-kind: NetworkPolicy not enforced as expected: $got" >&2; exit 1; }
fi

# Chromium on Linux trusts the NSS db under $HOME/.pki/nssdb; give the browser its own HOME with only the test CA added.
mkdir -p "$state/home/.pki/nssdb"
certutil -N -d "sql:$state/home/.pki/nssdb" --empty-password
certutil -A -d "sql:$state/home/.pki/nssdb" -n leasegate-kind-ca -t C,, -i "$state/ca.crt"

export E2E_BASE_URL=https://leasegate.test E2E_ENV=staging E2E_BROWSER_HOME="$state/home"
export E2E_HOST_RESOLVER_RULES="MAP leasegate.test:443 127.0.0.1:$port, MAP dex.leasegate.test:443 127.0.0.1:$port"
export E2E_USERS="alice@example.com,bob@example.com,carol@example.com" E2E_PASSWORD=password E2E_RECONCILE_SECONDS=2
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
log "Playwright against $E2E_BASE_URL (cluster $cluster)"
npm --prefix apps/web exec -- playwright install chromium >/dev/null
if [ $# -eq 0 ]; then set -- npm --prefix apps/web run e2e; fi
"$@"
