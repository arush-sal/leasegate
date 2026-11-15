#!/usr/bin/env bash
# Print the OPA policy bundle digest (sha256:<hex>): sha256 over the byte-sorted per-file
# sha256sum listing of policies/{leasegate,data} (spec 7.4/12.5). Tests and fixtures are not
# part of the bundle. Must equal policy.Digest(policies.Bundle), which `leasegate version`
# prints; TestDigestMatchesReleaseScript enforces this.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/policies"
# Assign first: a failing pipeline inside printf's argument would not trip set -e.
digest="$(find leasegate data -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
printf 'sha256:%s\n' "$digest"
