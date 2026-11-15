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
VERSION       ?= 0.0.0-dev
LDFLAGS       := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.policyDigest=$(POLICY_DIGEST)
export POLICY_DIGEST
# Same pinned syft that `make sbom` and GoReleaser use.
export PATH := $(CURDIR)/tools/goreleaser/bin:$(PATH)

# Node comes from .nvmrc via nvm when available; CI uses actions/setup-node instead.
NVM := source $${NVM_DIR:-$$HOME/.nvm}/nvm.sh >/dev/null 2>&1 && nvm use >/dev/null 2>&1 || true;

.PHONY: setup test test-embedded test-policy lint security build-web build-embedded build-standalone build \
        build-chart snapshot docker-local sbom release-manifest dev test-integration test-e2e verify-release sandbox-check

define not-implemented
	@echo "make $@: not implemented in Phase 0" >&2; exit 1
endef
dev test-integration test-e2e verify-release sandbox-check:
	$(not-implemented)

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
	$(OSV) scan source -L go.mod -L apps/web/package-lock.json -L tools/go.mod \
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

build-chart:
	mkdir -p dist/chart
	helm lint deploy/helm/leasegate -f deploy/helm/leasegate/ci/demo-values.yaml --set frontend.mode=embedded
	helm lint deploy/helm/leasegate -f deploy/helm/leasegate/ci/demo-values.yaml --set frontend.mode=standalone
	helm package deploy/helm/leasegate --destination dist/chart
	@echo "NOT pushed. Intended: helm push dist/chart/leasegate-0.1.0.tgz oci://ghcr.io/arush-sal/charts"

# No publish, no signing. Builds archives, checksums, SBOMs and (host-loadable) images.
snapshot: build-web
	$(GORELEASER) release --snapshot --clean --skip=sign,publish

# SPDX JSON for the chart package and any archive lacking one (snapshot already creates archive SBOMs).
sbom:
	@shopt -s nullglob; for f in dist/*.tar.gz dist/*.zip dist/chart/*.tgz; do \
		[ -f "$$f.spdx.json" ] || syft scan "$$f" --output spdx-json="$$f.spdx.json"; done; ls dist/*.spdx.json dist/chart/*.spdx.json 2>/dev/null || true

release-manifest:
	scripts/release-manifest.sh
