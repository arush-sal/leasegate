#!/usr/bin/env bash
# Run the River integration suite against a throwaway PostgreSQL bound to 127.0.0.1 with a random password.
# The container is always removed on exit. Requires docker.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=postgres:18.7@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b
pw="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
name="leasegate-it-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" -e POSTGRES_PASSWORD="$pw" -p 127.0.0.1::5432 "$image" >/dev/null
port="$(docker port "$name" 5432/tcp | head -1 | sed 's/.*://')"
for _ in $(seq 1 60); do
  # The official image restarts postgres once after init; require a real TCP login, not just pg_isready.
  docker exec -e PGPASSWORD="$pw" "$name" psql -h 127.0.0.1 -U postgres -tAc 'select 1' >/dev/null 2>&1 && break
  sleep 1
done
docker exec -e PGPASSWORD="$pw" "$name" psql -h 127.0.0.1 -U postgres -tAc 'select 1' >/dev/null
LEASEGATE_TEST_DATABASE_URL="postgres://postgres:$pw@127.0.0.1:$port/postgres?sslmode=disable" \
  go test -race -count=1 -tags integration ./tests/integration/river/...
