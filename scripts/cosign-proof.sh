#!/usr/bin/env bash
# Local signing proof for a snapshot (make release-proof): an EPHEMERAL cosign key pair (empty password) in a temp dir,
# sign-blob + verify-blob of dist/checksums.txt (a tampered copy must fail), then sign + verify one snapshot image by
# digest in a throwaway local registry on 127.0.0.1. No transparency log, no network signing service, nothing pushed
# outside this host; the private key is deleted on exit. Real releases are keyless in CI (.goreleaser.yaml signs).
# Writes dist/checksums.txt.cosign-proof.bundle and dist/cosign-proof.pub (proof record only).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
registry_image=registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
command -v cosign >/dev/null || { echo "cosign not on PATH" >&2; exit 1; }
[ -s dist/checksums.txt ] || { echo "dist/checksums.txt missing; run make snapshot first" >&2; exit 1; }
key="$(mktemp -d)"
reg="leasegate-cosign-proof-$$-$RANDOM"
cleanup() { rm -rf "$key"; docker rm -f "$reg" >/dev/null 2>&1 || true; }
trap cleanup EXIT
export COSIGN_PASSWORD="" COSIGN_YES=true
(cd "$key" && cosign generate-key-pair >/dev/null)
offline=(--tlog-upload=false --use-signing-config=false)
echo "== blob: dist/checksums.txt"
cosign sign-blob --key "$key/cosign.key" "${offline[@]}" --bundle dist/checksums.txt.cosign-proof.bundle dist/checksums.txt
cosign verify-blob --key "$key/cosign.pub" --insecure-ignore-tlog=true --bundle dist/checksums.txt.cosign-proof.bundle dist/checksums.txt
cp dist/checksums.txt "$key/tampered" && echo tampered >>"$key/tampered"
if cosign verify-blob --key "$key/cosign.pub" --insecure-ignore-tlog=true --bundle dist/checksums.txt.cosign-proof.bundle "$key/tampered" 2>/dev/null; then
  echo "tampered checksums verified: signing proof is broken" >&2; exit 1
fi
echo "tampered copy rejected"
cp "$key/cosign.pub" dist/cosign-proof.pub

echo "== image (local registry)"
# This snapshot's image only (older snapshots may still be loaded); amd64 sorts before arm64.
version="$(jq -er .version dist/metadata.json)"
img="$(docker images --format '{{.Repository}}:{{.Tag}}' 'ghcr.io/arush-sal/leasegate' | grep -F -- "$version-headless" | sort | head -1)"
[ -n "$img" ] || { echo "no snapshot leasegate image loaded; run make snapshot" >&2; exit 1; }
docker run -d --name "$reg" -p 127.0.0.1::5000 "$registry_image" >/dev/null
port="$(docker port "$reg" 5000/tcp | head -1 | sed 's/.*://')"
local_ref="127.0.0.1:$port/leasegate:proof"
for _ in $(seq 1 30); do curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null 2>&1 && break; sleep 1; done
docker tag "$img" "$local_ref"
docker push -q "$local_ref" >/dev/null
digest="$(curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json' \
  "http://127.0.0.1:$port/v2/leasegate/manifests/proof" | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}')"
[ -n "$digest" ] || { echo "no digest from local registry" >&2; exit 1; }
ref="127.0.0.1:$port/leasegate@$digest"
cosign sign --key "$key/cosign.key" "${offline[@]}" --allow-http-registry "$ref"
cosign verify --key "$key/cosign.pub" --insecure-ignore-tlog=true --allow-http-registry "$ref" >/dev/null
echo "image $img signed and verified by digest $digest"
docker rmi "$local_ref" >/dev/null
echo "cosign-proof: OK (ephemeral key deleted)"
