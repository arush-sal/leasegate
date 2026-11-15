# LeaseGate local command contract (spec 11.3). Phase 0 implements the targets that have something to run;
# the rest fail loudly. Go commands are scoped because apps/web/node_modules contains Go files.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

GOPKGS      := ./cmd/... ./internal/... ./policies/...
GODIRS      := cmd internal policies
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
# equal .nvmrc or the recipe fails (no silent fallback to whatever node is on PATH).
NVM := { [ ! -s "$${NVM_DIR:-$$HOME/.nvm}/nvm.sh" ] || { . "$${NVM_DIR:-$$HOME/.nvm}/nvm.sh" >/dev/null 2>&1 && nvm use >/dev/null 2>&1; }; } \
	&& [ "$$(node --version)" = "v$$(tr -d '[:space:]' < .nvmrc)" ] \
	|| { echo "node $$(node --version 2>&1) != v$$(tr -d '[:space:]' < .nvmrc) (.nvmrc); run nvm install/use" >&2; exit 1; };

.PHONY: setup test test-embedded test-policy lint security build-web build-embedded build-standalone build \
        build-chart snapshot docker-local sbom release-manifest release-proof dev test-integration test-e2e verify-release sandbox-check

define not-implemented
	@echo "make $@: not implemented in Phase 0" >&2; exit 1
endef
dev docker-local test-e2e verify-release sandbox-check:
	$(not-implemented)

# River OSS integration suite (CORE-006/OPS-001) against a throwaway PostgreSQL container.
test-integration:
	scripts/test-integration.sh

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
	$(GOLANGCI) run $(GOPKGS)

security:
	$(GO_TOOL) govulncheck $(GOPKGS)
	$(OSV) scan source -L go.mod -L apps/web/package-lock.json
	# Tool modules have no packages of their own, so govulncheck call analysis cannot run there.
	# Exceptions for them live in tools/**/osv-scanner.toml (owner-approved, time-limited).
	$(OSV) scan source --no-call-analysis=go -L tools/go.mod \
		-L tools/goreleaser/go.mod -L tools/golangci-lint/go.mod -L tools/osv-scanner/go.mod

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

# Full local release proof. Order matters: snapshot runs --clean and wipes dist/, so chart and SBOMs come after it.
release-proof:
	$(MAKE) snapshot
	$(MAKE) build-chart
	$(MAKE) sbom
	$(MAKE) release-manifest

release-manifest:
	$(NVM) scripts/release-manifest.sh
