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
  [ $ok -eq 0 ] || return 1
  echo "lint-workflows: self-test ok"
}

self_test
[ "${1:-}" = --self-test ] && exit 0

actionlint_bin() { command -v actionlint >/dev/null && echo actionlint || echo "go tool -modfile=tools/go.mod actionlint"; }
$(actionlint_bin)
command -v zizmor >/dev/null || { echo "zizmor not installed (pip/cargo install zizmor; CI pins 1.32.0)" >&2; exit 1; }
# --min-severity medium: exit non-zero for any finding >= medium. Offline: no audits that call GitHub.
zizmor --offline --min-severity medium --no-progress .github/workflows
assert_workflows
echo "lint-workflows: ok"
