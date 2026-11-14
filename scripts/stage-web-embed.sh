#!/usr/bin/env bash
# Stage the embedded Vite build into internal/webui/dist for the embedded_ui Go build.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="${1:-$root/apps/web/dist-embedded}"
dst="$root/internal/webui/dist"
if [ ! -f "$src/index.html" ] || [ -z "$(ls -A "$src")" ]; then
  echo "stage-web-embed: $src is empty or missing index.html; run 'npm run build:embedded' in apps/web" >&2
  exit 1
fi
rm -rf "$dst"
mkdir -p "$dst"
cp -R "$src"/. "$dst"/
echo "staged $(find "$dst" -type f | wc -l) files into $dst"
