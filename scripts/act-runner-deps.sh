#!/usr/bin/env bash
# act only (workflows call it under `if: env.ACT`): tools GitHub-hosted runners ship but the catthehacker image lacks.
#   helm      pinned version + sha256 (test.yml helm, build.yml release-proof)
#   envsubst  gettext-base, used by sigstore/cosign-installer
set -euo pipefail
command -v envsubst >/dev/null || { apt-get update -qq && apt-get install -y -qq gettext-base >/dev/null; }
command -v helm >/dev/null && exit 0
v=v3.22.2 sum=ceb5ab7ba9f8e973a79c23fe68b5932dbf4f943cb2de0679aaf54e68794a9ffd
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
curl -fsSL "https://get.helm.sh/helm-$v-linux-amd64.tar.gz" -o "$d/helm.tgz"
echo "$sum  $d/helm.tgz" | sha256sum --check --strict --quiet
tar -xzf "$d/helm.tgz" -C "$d" linux-amd64/helm
install -m 0755 "$d/linux-amd64/helm" /usr/local/bin/helm
