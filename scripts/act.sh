#!/usr/bin/env bash
# Run GitHub Actions workflows locally with nektos/act on a digest-pinned runner image.
#   scripts/act.sh [act args...]   e.g. -W .github/workflows/test.yml -j lint
# Runs on a throwaway clone of HEAD (committed state only, like CI; works from git worktrees).
# GITHUB_TOKEN comes from `gh auth token` via the environment (never argv, never written); extra secrets from an
# untracked .secrets file. No cache server: actions/cache misses instead of hanging. Plan-gated steps (CodeQL,
# Pages deploy, attestations) skip because act has no repository variables. Event: ACT_EVENT (default push).
# Jobs that start sibling containers through the host Docker socket (Dex, compose E2E, testcontainers) need two
# things a hosted runner gets for free: host networking (their 127.0.0.1 ports) and a TMPDIR that exists at the same
# path on the host (bind-mounted mktemp files), so the job containers use --network host and a shared $work/tmp.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="catthehacker/ubuntu:act-latest@sha256:db781e887cc8caf5b0bc42ae9b8101b2a882c8fd1c29070b64d73b3cd5a7fd39"
docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
work="$(mktemp -d)"
cleanup() {
  # Job containers run as root, so root-owned files in the shared TMPDIR are removed from a container.
  docker run --rm -v "$work:/w" --entrypoint rm "$image" -rf /w/tmp >/dev/null 2>&1 || true
  rm -rf "$work"
  # Job containers are removed by --rm; drop their volumes too (keep act-toolcache for speed).
  docker volume ls -q | grep '^act-' | grep -vx act-toolcache | xargs -r docker volume rm >/dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p "$work/tmp"
git clone -q --no-checkout "$root" "$work/leasegate"
git -C "$work/leasegate" checkout -q "$(git -C "$root" rev-parse HEAD)"
secrets=()
[ -f "$root/.secrets" ] && secrets=(--secret-file "$root/.secrets")
GITHUB_TOKEN="$(gh auth token)"; export GITHUB_TOKEN
cd "$work/leasegate"
go tool -modfile="$root/tools/act/go.mod" act "${ACT_EVENT:-push}" \
  --container-architecture linux/amd64 -P "ubuntu-latest=$image" --pull=false --rm --no-cache-server \
  --network host --container-options "-v $work/tmp:$work/tmp" --env "TMPDIR=$work/tmp" \
  --artifact-server-path "$work/artifacts" -s GITHUB_TOKEN "${secrets[@]}" "$@"
