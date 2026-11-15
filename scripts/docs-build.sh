#!/usr/bin/env bash
# Build the Hugo + Hextra site into docs/public and check that every relative link in README.md and CONTRIBUTING.md
# resolves. Needs hugo extended >= the min in docs/hugo.yaml and network access for the Hextra Go module (cached by GOMODCACHE).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
for md in README.md CONTRIBUTING.md SECURITY.md; do
  dir="$(dirname "$md")"
  # [text](target) with a relative target; skip URLs, anchors and mailto.
  while IFS= read -r target; do
    path="${target%%#*}"
    [ -n "$path" ] || continue
    [ -e "$dir/$path" ] || { echo "$md: broken relative link: $target" >&2; fail=1; }
  done < <(grep -oE '\]\([^)]+\)' "$md" | sed -E 's/^\]\(//; s/\)$//' | grep -vE '^(https?:|mailto:|#)' || true)
  # <img src="..."> as used in the centered header.
  while IFS= read -r target; do
    [ -e "$dir/$target" ] || { echo "$md: broken image src: $target" >&2; fail=1; }
  done < <(grep -oE 'src="[^"]+"' "$md" | sed -E 's/^src="//; s/"$//' | grep -vE '^https?:' || true)
done
[ $fail -eq 0 ] || exit 1

command -v hugo >/dev/null || { echo "hugo (extended) not installed" >&2; exit 1; }
rm -rf docs/public
hugo --gc --minify --source docs
[ -s docs/public/index.html ] || { echo "docs build produced no index.html" >&2; exit 1; }
echo "docs: ok"
