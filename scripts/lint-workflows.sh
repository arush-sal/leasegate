#!/usr/bin/env bash
# Local-only workflow validation (ADR-0011): actionlint, zizmor --offline (no finding >= medium), and structural
# assertions. Nothing is pushed or run on GitHub.
#   scripts/lint-workflows.sh              self-test, then validate .github/workflows
#   scripts/lint-workflows.sh --self-test  self-test only
# Env overrides (used by the self-test): WF_DIR, WF_MAKEFILE, WF_ALLOWLIST.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Assertions: 40-hex SHA pin plus version comment on every non-local `uses:`, no @main/tags, every `make X` target in a
# workflow exists in the Makefile, every third-party action matches a pattern in the allow-list doc.
assert_workflows() {
  local dir="${WF_DIR:-.github/workflows}" mk="${WF_MAKEFILE:-Makefile}" allow="${WF_ALLOWLIST:-docs/github-actions-allowlist.md}"
  local fail=0 f line ref owner target
  shopt -s nullglob
  local files=("$dir"/*.yml "$dir"/*.yaml)
  [ ${#files[@]} -gt 0 ] || { echo "no workflows in $dir" >&2; return 1; }
  for f in "${files[@]}"; do
    while IFS= read -r line; do
      ref="$(sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]*#.*$//' <<<"$line")"
      case "$ref" in ./*) continue ;; esac
      if ! [[ "$ref" =~ @[0-9a-f]{40}$ ]]; then echo "$f: not pinned to a 40-hex SHA: $ref" >&2; fail=1; continue; fi
      if ! [[ "$line" =~ \#[[:space:]]*v[0-9] ]]; then echo "$f: missing '# vX.Y.Z' comment: $ref" >&2; fail=1; fi
      owner="${ref%%/*}"
      case "$owner" in actions|github) continue ;; esac
      grep -qF -- "\`${ref%@*}@*\`" "$allow" || { echo "$f: $ref not in $allow" >&2; fail=1; }
    done < <(grep -E '^[[:space:]-]*uses:' "$f" || true)
    while IFS= read -r target; do
      grep -qE "^${target}:" "$mk" || { echo "$f: make target '$target' not in $mk" >&2; fail=1; }
    done < <(grep -E '(^|[[:space:];&|])make[[:space:]]' "$f" | grep -v '^[[:space:]]*#' \
               | sed -E 's/.*(^|[[:space:];&|])make[[:space:]]+//' | tr -s ' ' '\n' | grep -E '^[a-z][a-z0-9-]*$' | sort -u || true)
  done
  return $fail
}

# Structural assertions for the Phase 1 CI hardening (each has a mutation case in self_test).
jobblock() { awk -v j="$2:" '/^  [A-Za-z0-9_-]+:/{p=($1==j)} /^[^ #]/{p=0} p' "$1"; }
assert_structure() {
  local dir="${WF_DIR:-.github/workflows}" fail=0 j b rel tst sec
  rel="$dir/release.yml"; tst="$dir/test.yml"; sec="$dir/security.yml"
  need() { grep -qE -- "$2" "$1" || { echo "$1: missing $3" >&2; fail=1; }; }
  b="$(jobblock "$rel" publish)"
  if grep -qE 'setup-node|npm |npx |build-web|make (snapshot|release-proof|build|build-embedded|build-standalone)' <<<"$b"; then echo "$rel: publish job must not run node/npm/build-web" >&2; fail=1; fi
  for j in $(grep -E '^  [A-Za-z0-9_-]+:' "$rel" | tr -d ' :'); do
    [ "$j" = publish ] && continue
    if jobblock "$rel" "$j" | grep -qE '(contents|id-token|attestations|packages):[[:space:]]*write'; then
      echo "$rel: job $j has write/id-token permissions (only publish may)" >&2; fail=1; fi
  done
  grep -qE '^    needs:[[:space:]]*(build|\[[^]]*\bbuild\b[^]]*\])[[:space:]]*$' <<<"$(jobblock "$rel" publish)" || { echo "$rel: publish must need build" >&2; fail=1; }
  b="$(jobblock "$rel" verify-tag)"
  for j in 'git verify-tag "refs/tags/\$TAG"' 'merge-base --is-ancestor .*origin/master' 'cat-file -t "refs/tags/\$TAG"\)" = tag' '-s "\$keys"' 'tag object name mismatch' '\^\{commit\}'; do
    grep -qE -- "$j" <<<"$b" || { echo "$rel: verify-tag missing /$j/" >&2; fail=1; }
  done
  need "$tst" 'make test-dex' 'a job running make test-dex'
  need "$tst" 'make build-chart' 'a job running make build-chart'
  need "$sec" 'scanners:.*misconfig' 'trivy misconfig scanner on the application target'
  need "$sec" 'make license-inventory' 'make license-inventory'
  need "$sec" 'trivy-config:[[:space:]]*\$\{\{[[:space:]]*matrix\.target\.config' 'trivy-config wired to the matrix target config'
  need "$sec" 'config:[[:space:]]*trivy\.yaml' 'application target config: trivy.yaml'
  tcfg="${WF_TRIVY_CONFIG:-trivy.yaml}"
  grep -qE 'ci/demo-values\.yaml' "$tcfg" 2>/dev/null || { echo "$tcfg: missing Helm demo-values.yaml (chart would not be scanned)" >&2; fail=1; }
  grep -qE '^[[:space:]]*helm:' "$tcfg" 2>/dev/null || { echo "$tcfg: missing misconfiguration.helm values" >&2; fail=1; }
  return $fail
}

self_test() {
  local t ok=0
  t="$(mktemp -d)"; trap 'rm -rf "$t"' RETURN
  mkdir "$t/wf"
  printf 'a:\n\tcmd\nb:\n' >"$t/Makefile"
  printf -- '- `acme/tool@*`\n' >"$t/allow.md"
  local sha=0123456789abcdef0123456789abcdef01234567
  expect() { # expect <pass|fail> <name> <workflow body>
    printf '%s\n' "$3" >"$t/wf/x.yml"
    if WF_DIR="$t/wf" WF_MAKEFILE="$t/Makefile" WF_ALLOWLIST="$t/allow.md" assert_workflows >/dev/null 2>&1; then
      [ "$1" = pass ] || { echo "self-test: $2 should fail" >&2; ok=1; }
    else
      [ "$1" = fail ] || { echo "self-test: $2 should pass" >&2; ok=1; }
    fi
  }
  expect pass good "      - uses: actions/checkout@$sha # v1.2.3
      - uses: acme/tool@$sha # v1.0.0
      - run: make a"
  expect fail tag "      - uses: actions/checkout@v4"
  expect fail main "      - uses: acme/tool@main"
  expect fail short-sha "      - uses: actions/checkout@0123456 # v1"
  expect fail no-comment "      - uses: actions/checkout@$sha"
  expect fail not-allowed "      - uses: other/thing@$sha # v1.0.0"
  expect fail missing-target "      - run: make nope"

  # Structural fixtures: a good trio, then one mutation per hardening item.
  local s="$t/st"; mkdir "$s"
  mk_st() { rm -rf "$s"/*; cat >"$s/release.yml" <<'Y'
jobs:
  verify-tag:
    permissions:
      contents: read
    steps:
      - run: |
          [ -s "$keys" ] || exit 1
          git merge-base --is-ancestor "$GITHUB_SHA" origin/master || exit 1
          [ "$(git cat-file -t "refs/tags/$TAG")" = tag ] || exit 1
          git verify-tag "refs/tags/$TAG"
          [ "$x" = "$TAG" ] || { echo 'tag object name mismatch' >&2; exit 1; }
          [ "$(git rev-parse "refs/tags/$TAG^{commit}")" = "$GITHUB_SHA" ] || exit 1
  build:
    permissions:
      contents: read
    steps:
      - run: make build-web
  publish:
    needs: build
    permissions:
      contents: write
      id-token: write
    steps:
      - run: make release
Y
    printf 'jobs:\n  dex:\n    steps:\n      - run: make test-dex\n  helm:\n    steps:\n      - run: make build-chart\n' >"$s/test.yml"
    printf '    scanners: vuln,secret,misconfig\n    config: trivy.yaml\n    trivy-config: ${{ matrix.target.config }}\n    - run: make license-inventory\n' >"$s/security.yml"
    printf 'misconfiguration:\n  helm:\n    values:\n      - deploy/helm/leasegate/ci/demo-values.yaml\n' >"$s/trivy.yaml"; }
  st_expect() { # st_expect <pass|fail> <name> [file sed-expr]
    mk_st; [ -z "${3:-}" ] || sed -i -E "$4" "$s/$3"
    if WF_DIR="$s" WF_TRIVY_CONFIG="$s/trivy.yaml" assert_structure >/dev/null 2>&1; then
      [ "$1" = pass ] || { echo "self-test: $2 should fail" >&2; ok=1; }
    else [ "$1" = fail ] || { echo "self-test: $2 should pass" >&2; ok=1; }; fi
  }
  st_expect pass st-good
  st_expect fail st-publish-npm release.yml 's/make release/npm ci/'
  st_expect fail st-build-write release.yml '/^  build:/,/^  publish:/s/contents: read/contents: write/'
  st_expect fail st-no-verify-tag release.yml '/git verify-tag/d'
  st_expect fail st-no-keys-guard release.yml '/-s "\$keys"/d'
  st_expect fail st-no-name-check release.yml '/name mismatch/d'
  st_expect fail st-no-peel-check release.yml '/\^\{commit\}/d'
  st_expect fail st-publish-npx release.yml 's/make release/npx vite build/'
  st_expect fail st-publish-make-build release.yml 's/make release/make build-embedded/'
  st_expect fail st-publish-make-snapshot release.yml 's/make release/make snapshot/'
  st_expect fail st-publish-no-needs-build release.yml '/^    needs: build$/d'
  st_expect fail st-no-ancestor release.yml '/merge-base --is-ancestor/d'
  st_expect fail st-no-annotated release.yml '/cat-file -t/d'
  st_expect fail st-verify-bare-tag release.yml 's#git verify-tag "refs/tags/\$TAG"#git verify-tag "$TAG"#'
  st_expect fail st-no-trivy-config security.yml '/trivy-config:/d'
  st_expect fail st-no-app-config security.yml '/^    config: trivy.yaml/d'
  st_expect fail st-no-helm-values trivy.yaml '/demo-values/d'
  st_expect fail st-no-dex test.yml '/test-dex/d'
  st_expect fail st-no-chart test.yml '/build-chart/d'
  st_expect fail st-no-misconfig security.yml 's/,misconfig//'
  st_expect fail st-no-license security.yml '/license-inventory/d'
  [ $ok -eq 0 ] || return 1
  echo "lint-workflows: self-test ok"
}

self_test
[ "${1:-}" = --self-test ] && exit 0

actionlint_bin() { command -v actionlint >/dev/null && echo actionlint || echo "go tool -modfile=tools/actionlint/go.mod actionlint"; }
$(actionlint_bin)
command -v zizmor >/dev/null || { echo "zizmor not installed (pip/cargo install zizmor; CI pins 1.33.1)" >&2; exit 1; }
# --min-severity medium: exit non-zero for any finding >= medium. Offline: no audits that call GitHub.
zizmor --offline --min-severity medium --no-progress .github/workflows
assert_workflows
assert_structure
echo "lint-workflows: ok"
