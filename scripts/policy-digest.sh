#!/usr/bin/env bash
# Print the OPA policy bundle digest (sha256:<hex>). Single source of truth for the algorithm
# (spec 7.4/12.5): sha256 over the sorted per-file sha256sum listing of policies/{leasegate,data}.
# Tests and fixtures are not part of the bundle.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/policies"
printf 'sha256:%s\n' "$(find leasegate data -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
