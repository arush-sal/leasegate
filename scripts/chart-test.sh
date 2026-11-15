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
done
exit $fail
