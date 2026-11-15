#!/usr/bin/env bash
# Reproduces the dependency license inventory (Phase 0, workstream H).
# Usage: scripts/license-inventory.sh [outdir]   (default: ./.license-out, git-ignored by you; do not commit)
# Not legal advice; output is evidence for review, never a compliance pass.
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(realpath -m "${1:-.license-out}")"; mkdir -p "$out"

echo "== Go modules linked into the binary (scoped; NOT ./..., apps/web/node_modules has Go files)"
go list -deps -f '{{if not .Standard}}{{with .Module}}{{.Path}} {{.Version}}{{end}}{{end}}' \
  ./cmd/... ./internal/... ./policies/... | sort -u | grep -v '^github.com/arush-sal/leasegate ' > "$out/go-linked.txt"
wc -l < "$out/go-linked.txt"

echo "== Go license per package (go-licenses v2.0.1, pinned in tools/go-licenses; 'Unknown' rows for github.com/arush-sal/leasegate/* are our own code)"
# Allow-list per docs/license-risk-matrix.md: permissive licenses plus MPL-2.0 for River modules only. Anything else, or unknown, fails.
go_allow='^(MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|ISC)$'
go build -modfile=tools/go-licenses/go.mod -o "$out/go-licenses" github.com/google/go-licenses/v2
# The tool exits non-zero for our own unlicensed packages; the allow-list check below is the gate, so tolerate only that.
"$out/go-licenses" report ./cmd/... ./internal/... ./policies/... \
  --template=<(printf '{{range .}}{{.Name}}|{{.Version}}|{{.LicenseName}}|{{.LicenseURL}}\n{{end}}') \
  > "$out/go-licenses.txt" 2> "$out/go-licenses.err" || true
[ -s "$out/go-licenses.txt" ] || { echo "go-licenses produced no output; see $out/go-licenses.err" >&2; exit 1; }
grep -v 'arush-sal/leasegate' "$out/go-licenses.txt" | cut -d'|' -f3 | sort | uniq -c
bad=$(grep -v 'arush-sal/leasegate' "$out/go-licenses.txt" | awk -F'|' -v re="$go_allow" '
  $3 ~ re {next}
  $3 == "MPL-2.0" && $1 ~ /^github\.com\/riverqueue\/river(\/|$)/ {next}
  {print}')
if [ -n "$bad" ]; then echo "DISALLOWED OR UNKNOWN GO LICENSE:" >&2; echo "$bad" >&2; exit 1; fi

echo "== npm: bundled packages (rebuild with sourcemap, list node_modules sources) and prod/dev split"
( cd apps/web
  [ -d node_modules ] || npm ci --no-audit --no-fund
  npx vite build --mode standalone --sourcemap --outDir "$out/dist-sm" >/dev/null
  node -e '
const fs=require("fs"),path=require("path");
const dir=process.argv[1],lock=require("./package-lock.json"),b=new Set();
for(const f of fs.readdirSync(dir+"/assets").filter(f=>f.endsWith(".map"))){
 for(const s of JSON.parse(fs.readFileSync(dir+"/assets/"+f)).sources){const i=s.lastIndexOf("node_modules/");
  if(i>=0){const r=s.slice(i+13).split("/");b.add(r[0].startsWith("@")?r[0]+"/"+r[1]:r[0])}}}
const rows=[];
for(const [k,v] of Object.entries(lock.packages)){ if(!k)continue; const n=k.replace(/^.*node_modules\//,"");
 let lic=v.license||"UNKNOWN"; try{const p=require("./"+k+"/package.json"); if(typeof p.license==="string")lic=p.license}catch(e){}
 rows.push([n,v.version,lic,v.dev?"dev":"prod",b.has(n)?"bundled":"-",v.optional?"optional":""].join("|"))}
fs.writeFileSync(process.argv[2],rows.sort().join("\n")+"\n")' "$out/dist-sm" "$out/npm-all.txt" )
echo "bundled:"; grep '|bundled|' "$out/npm-all.txt"
echo "-- disallowed/unknown in bundled (allow-list: MIT, Apache-2.0, ISC, BSD-2/3-Clause, 0BSD):"
badn=$(grep '|bundled|' "$out/npm-all.txt" | awk -F'|' '$3 !~ /^(MIT|Apache-2\.0|ISC|BSD-2-Clause|BSD-3-Clause|0BSD)$/')
if [ -n "$badn" ]; then echo "$badn" >&2; echo "DISALLOWED OR UNKNOWN NPM LICENSE IN BUNDLE" >&2; exit 1; fi; echo none
echo "-- license counts, all npm (dev included):"; cut -d'|' -f3 "$out/npm-all.txt" | sort | uniq -c | sort -rn

echo "== LICENSE fidelity: terms must equal canonical BSL 1.1 (SPDX text); only the Parameters block may differ"
if curl -sfL https://raw.githubusercontent.com/spdx/license-list-data/main/text/BUSL-1.1.txt -o "$out/busl.txt"; then
  norm() { perl -CSD -pe 's/[\x{201c}\x{201d}]/"/g; s/\x{2019}/\x27/g' "$1" | tr -s ' \n' ' '; }
  terms() { sed -n '/^Terms$/,$p' "$1"; }
  if [ "$(norm <(terms LICENSE))" = "$(norm <(terms "$out/busl.txt"))" ]; then echo "LICENSE terms match canonical"; else echo "LICENSE TERMS DIFFER FROM CANONICAL BSL 1.1"; fi
else echo "could not fetch canonical text; skipped"; fi
