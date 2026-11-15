#!/usr/bin/env bash
# Session smoke test against a digest-pinned local Dex plus a throwaway PostgreSQL (scripts/test-integration.sh).
# Dex and the callback listener use random 127.0.0.1 ports; containers are always removed on exit. Requires docker.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=ghcr.io/dexidp/dex:v2.46.1@sha256:65b72ca0f4b0bf6d4ada84ec21da8851782563404ac7b8f926923d27ceced9ab
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
dex_port="$(free_port)"
cb_port="$(free_port)"
work="$(mktemp -d)"
name="leasegate-dex-$$-$RANDOM"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
sed -e "s#^issuer: .*#issuer: http://127.0.0.1:${dex_port}/dex#" -e "s#127.0.0.1:18080#127.0.0.1:${cb_port}#" \
  tests/fixtures/dex/config.yaml > "$work/config.yaml"
chmod 644 "$work/config.yaml"
docker run -d --name "$name" -p "127.0.0.1:${dex_port}:5556" -v "$work/config.yaml:/etc/dex/config.yaml:ro" "$image" \
  dex serve /etc/dex/config.yaml >/dev/null
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:${dex_port}/dex/.well-known/openid-configuration" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "http://127.0.0.1:${dex_port}/dex/.well-known/openid-configuration" >/dev/null || { docker logs "$name" >&2; exit 1; }
DEX_ISSUER="http://127.0.0.1:${dex_port}/dex" DEX_CALLBACK_PORT="$cb_port" EXTRA_TAGS=dexsmoke \
  scripts/test-integration.sh ./internal/auth/session/...
