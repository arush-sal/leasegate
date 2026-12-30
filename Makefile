# LeaseGate local command contract (spec 11.3). Targets whose script a later Phase 1 workstream owns fail loudly
# until it merges. Go commands are scoped because apps/web/node_modules contains Go files.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

GOPKGS      := ./cmd/... ./internal/... ./policies/... ./migrations/...
GODIRS      := cmd internal policies migrations tests
# Generated sources checked by check-generated (sqlc; OpenAPI TS types once W6 adds gen:api).
GENERATED   := internal/storage/postgres/db apps/web/src/api/generated
GO_TOOL     := go tool -modfile=tools/go.mod
GORELEASER  := go tool -modfile=tools/goreleaser/go.mod goreleaser
GOLANGCI    := go tool -modfile=tools/golangci-lint/go.mod golangci-lint
OSV         := go tool -modfile=tools/osv-scanner/go.mod osv-scanner

COMMIT        := $(shell git rev-parse HEAD)
POLICY_DIGEST := $(shell scripts/policy-digest.sh)
# $(shell) swallows exit status: fail hard instead of building with an empty identity.
ifeq ($(filter sha256:%,$(POLICY_DIGEST)),)
$(error scripts/policy-digest.sh failed or printed no sha256 digest: '$(POLICY_DIGEST)')
endif
ifneq ($(words $(COMMIT)):$(shell printf '%s' '$(COMMIT)' | wc -c),1:40)
$(error git rev-parse HEAD failed or is not a 40-char SHA: '$(COMMIT)')
endif
VERSION       ?= 0.0.0-dev
LDFLAGS       := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.policyDigest=$(POLICY_DIGEST)
export POLICY_DIGEST
# Same pinned syft that `make sbom` and GoReleaser use.
export PATH := $(CURDIR)/tools/goreleaser/bin:$(PATH)

# Node comes from .nvmrc via nvm when available; CI uses actions/setup-node instead. Either way the active node must
# equal .nvmrc or the recipe fails (no silent fallback to whatever node is on PATH). A failed `nvm use` (e.g. version not installed in the runner image nvm) is not fatal: the version check below is the gate.
NVM := { [ ! -s "$${NVM_DIR:-$$HOME/.nvm}/nvm.sh" ] || { . "$${NVM_DIR:-$$HOME/.nvm}/nvm.sh" >/dev/null 2>&1 && nvm use >/dev/null 2>&1 || true; }; } \
	&& [ "$$(node --version)" = "v$$(tr -d '[:space:]' < .nvmrc)" ] \
	|| { echo "node $$(node --version 2>&1) != v$$(tr -d '[:space:]' < .nvmrc) (.nvmrc); run nvm install/use" >&2; exit 1; };

.PHONY: setup generate check-generated test test-embedded test-policy test-migrations test-integration test-dex test-e2e test-kind test-aws-local test-backup test-alerts \
        lint lint-openapi lint-workflows security license-inventory build-web build-embedded build-standalone build build-chart snapshot \
        docker-local sbom release-manifest release-proof release dev docs verify-release sandbox-check act

define not-implemented
	@echo "make $@: not implemented" >&2; exit 1
endef
docker-local verify-release sandbox-check:
	$(not-implemented)

# Run a workstream-owned script; fail loudly until it is merged.
define script
	@[ -x $(1) ] || { echo "make $@: $(1) does not exist yet" >&2; exit 1; }
	$(1)
endef

generate:
	$(GO_TOOL) sqlc generate
	$(NVM) npm --prefix apps/web run --if-present gen:api

check-generated: generate
	git diff --exit-code -- $(GENERATED)
	@out="$$(git status --porcelain --untracked-files=all -- $(GENERATED))"; [ -z "$$out" ] || { echo "untracked generated files:"; echo "$$out"; exit 1; }

# Goose up/down/up per step, CHECK parity and DB-enforced invariants on PostgreSQL 18.7.
test-migrations:
	scripts/test-integration.sh ./migrations/... ./internal/storage/...

# Every integration-tagged package, once headless and once with the embedded UI.
test-integration: build-web
	scripts/test-integration.sh
	EXTRA_TAGS=embedded_ui scripts/test-integration.sh

test-dex:
	$(call script,scripts/test-dex.sh)

# Browser E2E against a throwaway stack (random ports, unique compose project): embedded binary + Vite proxy topology.
test-e2e:
	$(NVM) scripts/test-e2e.sh

# Helm chart on a throwaway kind cluster (Traefik, cert-manager CA, in-cluster Postgres + Dex), then the browser E2E over https.
test-kind:
	$(NVM) scripts/test-kind.sh

# Backup (pg_dump) -> restore into a fresh PostgreSQL -> doctor -> migrations at head -> read-only reconcile -> data equal.
test-backup:
	scripts/test-backup.sh

# Alert rules: promtool check + unit tests; the chart's copy must be byte-identical to deploy/prometheus/rules.yaml.
test-alerts:
	cmp deploy/prometheus/rules.yaml deploy/helm/leasegate/files/prometheus-rules.yaml
	cd deploy/prometheus && promtool check rules rules.yaml && promtool test rules rules_test.yaml

# Optional: AWS IAM adapter SDK smoke test against a digest-pinned LocalStack on 127.0.0.1 (dummy creds; never AWS).
test-aws-local:
	scripts/test-aws-local.sh

dev:
	$(call script,scripts/dev.sh)

docs:
	$(call script,scripts/docs-build.sh)

lint-workflows:
	$(call script,scripts/lint-workflows.sh)

lint-openapi:
	$(NVM) npm --prefix apps/web run lint:openapi

setup:
	$(NVM) cd apps/web && npm ci
	go mod download

test:
	go test -race $(GOPKGS)
	$(NVM) cd apps/web && npm test

# Embedded build tag needs staged assets (make build-web first).
test-embedded: build-web
	go test -race -tags embedded_ui $(GOPKGS)

test-policy:
	$(GO_TOOL) opa fmt --list --fail policies
	$(GO_TOOL) opa check --strict policies
	$(GO_TOOL) opa test policies
	$(GO_TOOL) regal lint policies

lint:
	@out="$$(gofmt -l $(GODIRS))"; [ -z "$$out" ] || { echo "gofmt needed:"; echo "$$out"; exit 1; }
	go vet $(GOPKGS)
	go vet -tags integration $(GOPKGS) ./tests/...
	$(GOLANGCI) run $(GOPKGS)
	$(GOLANGCI) run --build-tags integration $(GOPKGS) ./tests/...
	$(NVM) cd apps/web && npm run lint
	$(MAKE) lint-openapi

security:
	$(GO_TOOL) govulncheck $(GOPKGS)
	$(OSV) scan source -L go.mod -L apps/web/package-lock.json
	# Tool modules have no packages of their own, so govulncheck call analysis cannot run there.
	# Exceptions for them live in tools/**/osv-scanner.toml (owner-approved, time-limited).
	$(OSV) scan source --no-call-analysis=go -L tools/go.mod \
		-L tools/goreleaser/go.mod -L tools/act/go.mod -L tools/actionlint/go.mod -L tools/golangci-lint/go.mod -L tools/osv-scanner/go.mod -L tools/go-licenses/go.mod -L docs/go.mod

# Fails on disallowed/unknown licenses (allow-list in script); evidence only, not a compliance pass; output lands in .license-out/ (git-ignored).
license-inventory:
	$(call script,scripts/license-inventory.sh)

build-web:
	$(NVM) cd apps/web && npm ci && npm run build:embedded && npm run build:standalone
	scripts/stage-web-embed.sh

build-embedded: build-web
	CGO_ENABLED=0 go build -trimpath -tags embedded_ui -ldflags '$(LDFLAGS)' -o dist/leasegate ./cmd/leasegate

build-standalone: build-web
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/leasegate-headless ./cmd/leasegate
	tar -C apps/web/dist-standalone -czf dist/leasegate-web_$(VERSION).tar.gz .

build: build-embedded build-standalone

# Run after `make snapshot`: appVersion is stamped from dist/metadata.json so chart image tags match the built images.
build-chart:
	mkdir -p dist/chart
	helm lint deploy/helm/leasegate -f deploy/helm/leasegate/ci/demo-values.yaml --set frontend.mode=embedded
	helm lint deploy/helm/leasegate -f deploy/helm/leasegate/ci/demo-values.yaml --set frontend.mode=standalone
	scripts/chart-test.sh
	helm package deploy/helm/leasegate --destination dist/chart --app-version "$$(jq -er .version dist/metadata.json)"
	@echo "NOT pushed. Intended: helm push dist/chart/leasegate-0.1.0.tgz oci://ghcr.io/arush-sal/charts"

# No publish, no signing. Builds archives, checksums, SBOMs and (host-loadable) images.
snapshot: build-web
	$(GORELEASER) release --snapshot --clean --skip=sign,publish

# SPDX JSON for the chart package and any archive lacking one (snapshot already creates archive SBOMs).
sbom:
	@shopt -s nullglob; for f in dist/*.tar.gz dist/*.zip dist/chart/*.tgz; do \
		[ -f "$$f.spdx.json" ] || syft scan "$$f" --output spdx-json="$$f.spdx.json"; done; ls dist/*.spdx.json dist/chart/*.spdx.json 2>/dev/null || true

# Full local release proof (ends with an ephemeral-key cosign sign/verify of checksums and one image). Order matters: snapshot runs --clean and wipes dist/, so chart and SBOMs come after it.
release-proof:
	$(MAKE) snapshot
	$(MAKE) build-chart
	$(MAKE) sbom
	$(MAKE) release-manifest
	scripts/cosign-proof.sh

# Publishing release: CI only (release.yml, after make build-web and registry login; needs GITHUB_TOKEN).
release:
	$(GORELEASER) release --clean

release-manifest:
	$(NVM) scripts/release-manifest.sh

# Local GitHub Actions runs with nektos/act (pinned in tools/act/go.mod); see scripts/act.sh and CONTRIBUTING.md.
# `make act` runs every push workflow; `make act-<workflow>` one (e.g. make act-test ACT_ARGS='-j lint').
# Every workflow GitHub runs on a master push, one at a time (parallel workflows race on the shared act toolcache).
# release.yml is tag-only and GitHub-only (GHCR push, OIDC signing).
act:
	for w in test security build docs codeql; do scripts/act.sh -W .github/workflows/$$w.yml $(ACT_ARGS) || exit 1; done

act-%:
	scripts/act.sh -W .github/workflows/$*.yml $(ACT_ARGS)
