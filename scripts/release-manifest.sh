#!/usr/bin/env bash
# Emit dist/release-manifest.json for a local snapshot (spec 12.2 reproducibility record) and verify that every
# artifact maps to the same source SHA and policy digest. Exits 1 on any mismatch. Reads only; pushes nothing.
# Usage: scripts/release-manifest.sh   (after `make snapshot build-chart`)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
dist=dist
sha="$(git rev-parse HEAD)"
policy="$("$root/scripts/policy-digest.sh")"
version="$(jq -r .version $dist/metadata.json)"
fail=0
bad() { echo "MISMATCH: $*" >&2; fail=1; }

[ "$(jq -r .commit $dist/metadata.json)" = "$sha" ] || bad "goreleaser metadata commit != HEAD $sha (rebuild snapshot after committing)"
# Untracked and modified files both count (ignored files and dist/ do not): the build must be reproducible from $sha alone.
[ -z "$(git status --porcelain -- . ':(exclude)dist')" ] || bad "worktree has modified or untracked files; manifest would not describe a commit"
[ -s $dist/checksums.txt ] || bad "checksums.txt missing or empty"
(cd $dist && sha256sum -c --quiet checksums.txt) >&2 || bad "checksums.txt does not match the files in $dist"

# Binaries: run every one this host can execute (linux/amd64: raw binaries + binaries extracted from the archives).
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
bins=()
for b in $dist/leasegate-embedded_linux_amd64_v1/leasegate $dist/leasegate-headless_linux_amd64_v1/leasegate-headless $dist/leasegate-web_linux_amd64_v1/leasegate-web; do bins+=("$b"); done
shopt -s nullglob
archives=($dist/leasegate_*_linux_amd64.tar.gz $dist/leasegate-headless_*_linux_amd64.tar.gz)
[ ${#archives[@]} -eq 2 ] || bad "expected 2 linux/amd64 archives, found ${#archives[@]}"
for a in "${archives[@]}"; do
  d="$tmp/$(basename "$a" .tar.gz)"; mkdir "$d"; tar -xzf "$a" -C "$d"; bins+=("$d"/leasegate*)
done
for b in "${bins[@]}"; do [ -x "$b" ] || bad "binary missing: $b"; done
# Parse "<name> <version> commit=<sha> policy=sha256:<hex> ..." by key, not by position or trailing space.
kv() { local t; for t in $2; do [[ "$t" == "$1="* ]] && { echo "${t#*=}"; return; }; done; echo "<none>"; }
check_ver() { # name output
  [ "$(kv commit "$2")" = "$sha" ] || bad "$1 commit: $2"
  [ "$(kv policy "$2")" = "$policy" ] || bad "$1 policy (must equal scripts/policy-digest.sh): $2"
  [ "$(awk '{print $2}' <<<"$2")" = "$version" ] || bad "$1 version: $2"
}
binjson='[]'
for b in "${bins[@]}"; do
  out="$("$b" version)" || { bad "$b version failed"; continue; }
  check_ver "$b" "$out"
  binjson="$(jq -c --arg p "${b#"$tmp"/}" --arg o "$out" --arg s "$(sha256sum "$b" | cut -d' ' -f1)" '. + [{path:$p, version_output:$o, sha256:$s}]' <<<"$binjson")"
done

# Images (local snapshot images; digests are local build ids, not registry digests). 3 images x 2 platforms.
# Each name is resolved once to its immutable image ID, which must equal the digest GoReleaser recorded in artifacts.json
# (a retagged image fails here); every later inspect/run uses that ID, never the mutable name.
# arm64 images run only if qemu-aarch64 binfmt is registered; otherwise label check only and executed=false is recorded.
imgjson='[]'; nimg=0
while IFS=$'\t' read -r name digest; do
  nimg=$((nimg+1))
  id="$(docker image inspect "$name" --format '{{.Id}}')" || { bad "$name: image not found locally"; continue; }
  [ "$id" = "$digest" ] || { bad "$name: local image ID $id != GoReleaser digest $digest (retagged or rebuilt?)"; continue; }
  lbl="$(docker image inspect "$id" --format '{{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "io.leasegate.policy-digest"}}')" || { bad "$name: inspect by ID failed"; continue; }
  [ "$lbl" = "$sha $policy" ] || bad "$name labels: $lbl"
  executed=false; plat=()
  if [[ "$name" == *-amd64 ]]; then executed=true
  elif [ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then executed=true; plat=(--platform linux/arm64); fi
  if $executed; then
    iout="$(docker run --rm --network none "${plat[@]}" "$id" version)" || { bad "$name: run version failed"; continue; }
    check_ver "$name" "$iout"
  else echo "NOTE: $name not executed (no qemu-aarch64 binfmt); labels and ID only" >&2; fi
  imgjson="$(jq -c --arg n "$name" --arg d "$digest" --arg i "$id" --argjson e "$executed" '. + [{name:$n, goreleaser_digest:$d, image_id:$i, executed:$e}]' <<<"$imgjson")"
done < <(jq -er '.[]|select(.type=="Docker Image")|[.name,.extra.Digest]|@tsv' $dist/artifacts.json)
[ $nimg -eq 6 ] || bad "expected 6 images (embedded, headless, web x amd64, arm64), found $nimg"

# Web bundles: archived standalone bundle and staged embed source must equal the built bundles.
webarc=($dist/leasegate-web_*.tar.gz)
if [ ${#webarc[@]} -eq 1 ]; then
  grep -q "^$(sha256sum "${webarc[0]}" | cut -d' ' -f1)  $(basename "${webarc[0]}")\$" $dist/checksums.txt || bad "web archive sha256 not listed in checksums.txt"
  mkdir "$tmp/web"; tar -xzf "${webarc[0]}" -C "$tmp/web"
  diff -r -x LICENSE "$tmp/web" apps/web/dist-standalone >/dev/null || bad "web archive differs from apps/web/dist-standalone"
else bad "expected exactly 1 web archive, found ${#webarc[@]}"; fi
diff -r internal/webui/dist apps/web/dist-embedded >/dev/null || bad "internal/webui/dist differs from apps/web/dist-embedded"

charts=($dist/chart/leasegate-*.tgz)
[ ${#charts[@]} -eq 1 ] || bad "expected exactly 1 chart package, found ${#charts[@]}"
chart="${charts[0]:-}"
chartjson=null
if [ -n "$chart" ]; then
  appv="$(tar -xzOf "$chart" leasegate/Chart.yaml | sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p')"
  [ "$appv" = "$version" ] || bad "chart appVersion '$appv' != release version '$version' (make build-chart stamps it)"
  chartjson="$(jq -nc --arg p "$chart" --arg s "$(sha256sum "$chart" | cut -d' ' -f1)" --arg a "$appv" '{path:$p, sha256:$s, appVersion:$a}')"
fi

artifacts="$(awk '{print "{\"sha256\":\""$1"\",\"name\":\""$2"\"}"}' $dist/checksums.txt | jq -sc .)"
node_v="$(node --version)"; [ "$node_v" = "v$(tr -d '[:space:]' < .nvmrc)" ] || bad "active node $node_v != .nvmrc v$(tr -d '[:space:]' < .nvmrc)"
tool() { go list -m -f '{{.Version}}' -modfile="$1" "$2" 2>/dev/null || echo unknown; }
tools="$(jq -nc \
  --arg go "$(go env GOVERSION)" --arg node "$node_v" --arg npm "$(npm --version)" --arg helm "$(helm version --short)" \
  --arg docker "$(docker --version)" \
  --arg goreleaser "$(tool tools/goreleaser/go.mod github.com/goreleaser/goreleaser/v2)" \
  --arg golangci "$(tool tools/golangci-lint/go.mod github.com/golangci/golangci-lint/v2)" \
  --arg osv "$(tool tools/osv-scanner/go.mod github.com/google/osv-scanner/v2)" \
  --arg syft "$(tool tools/go.mod github.com/anchore/syft)" --arg opa "$(tool tools/go.mod github.com/open-policy-agent/opa)" \
  --arg regal "$(tool tools/go.mod github.com/open-policy-agent/regal)" --arg govulncheck "$(tool tools/go.mod golang.org/x/vuln)" \
  '$ARGS.named')"

jq -n --arg sha "$sha" --arg version "$version" --arg policy "$policy" \
  --arg gosum "$(sha256sum go.sum | cut -d' ' -f1)" --arg lock "$(sha256sum apps/web/package-lock.json | cut -d' ' -f1)" \
  --argjson tools "$tools" --argjson artifacts "$artifacts" --argjson binaries "$binjson" \
  --argjson images "$imgjson" --argjson chart "$chartjson" \
  '{source_sha:$sha, version:$version, policy_bundle_digest:$policy, go_sum_sha256:$gosum,
    package_lock_sha256:$lock, tools:$tools, artifacts:$artifacts, binaries:$binaries, images:$images, chart:$chart,
    note:"local snapshot: image digests are local, nothing was pushed or signed"}' > $dist/release-manifest.json

echo "wrote $dist/release-manifest.json (sha=$sha policy=$policy version=$version)"
[ $fail -eq 0 ] && echo "OK: ${#bins[@]} binaries, $nimg images, chart and web bundles match the source SHA, version and policy digest" || { echo "FAILED" >&2; exit 1; }
