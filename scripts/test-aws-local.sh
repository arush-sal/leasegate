#!/usr/bin/env bash
# Optional smoke test of the AWS IAM adapter's SDK wiring against LocalStack (never AWS, never part of make test).
# Dummy static credentials, endpoint on 127.0.0.1 (random port), no shared AWS config or credential files are read.
# LocalStack 4.14 is the last community image that starts without an auth token; later images need one (not used).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=localstack/localstack:4.14@sha256:3ebc37595918b8accb852f8048fef2aff047d465167edd655528065b07bc364a
name="leasegate-awslocal-$$-$RANDOM"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" -e SERVICES=iam,sts -p 127.0.0.1::4566 "$image" >/dev/null
port="$(docker port "$name" 4566/tcp | head -1 | sed 's/.*://')"
for _ in $(seq 1 90); do
  curl -fsS "http://127.0.0.1:$port/_localstack/health" 2>/dev/null | grep -q '"iam": "\(available\|running\)"' && break
  sleep 1
done
curl -fsS "http://127.0.0.1:$port/_localstack/health" | grep -q '"iam": "\(available\|running\)"'
env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true \
  LEASEGATE_TEST_AWS_ENDPOINT="http://127.0.0.1:$port" \
  go test -race -count=1 -tags awslocal -run TestLocalStack ./internal/providers/awsiam/
