# Makefile — AegisMesh developer entrypoints
# Keep targets boring and explicit. CI mirrors these commands.

BINARY  := bin/aegismesh
MODULE  := github.com/metaforismo/aegismesh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X $(MODULE)/internal/version.Version=$(VERSION) -X $(MODULE)/internal/version.Commit=$(COMMIT) -X $(MODULE)/internal/version.Date=$(DATE)

# All local gates and release tools use the exact module toolchain.
GO_VERSION := $(shell awk '/^go / {print $$2; exit}' go.mod)
export GOTOOLCHAIN := go$(GO_VERSION)

.DEFAULT_GOAL := help

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-14s %s\n", $$1, $$2}'

.PHONY: build
build: ## build ./bin/aegismesh
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/aegismesh

.PHONY: test
test: ## run all tests with race detector, then the long comparisons it skips
	go test -race -timeout 30m ./...
	go test ./internal/console/visitormemory

.PHONY: lint
lint: ## gofmt check + go vet (+ golangci-lint when available)
	@out=$$("$$(go env GOROOT)/bin/gofmt" -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run || echo "golangci-lint not installed; skipped (vet+fmt ran)"

BENCH_COUNT ?= 1
BENCH_TIME ?= 100ms

.PHONY: bench
bench: ## run synthetic backend benchmarks sequentially (100ms; not a CI gate)
	@set -e; for pkg in evidenceindex console storage runtime fleet/hub; do \
		go test -run '^$$' -bench . -benchmem -benchtime=$(BENCH_TIME) -count=$(BENCH_COUNT) ./internal/$$pkg; \
	done

PERF_PROFILE ?= large

.PHONY: perf
perf: ## seeded console latency/alloc/backfill/SSE harness (PERF_PROFILE=large|small; not a CI gate)
	AEGISMESH_PERF_PROFILE=$(PERF_PROFILE) go test -tags perf -run '^TestPerfSeededConsole$$' -count=1 -v -timeout 30m ./internal/console

STRESS_OUT ?= $(CURDIR)/stress-results.jsonl
STRESS_PHASE ?= current

.PHONY: stress
stress: ## loopback stress harness (build tag stress; records numbers, no timing gates; not part of test)
	@rm -f "$(STRESS_OUT)"
	@set -e; for pkg in sensor/sshsensor sensor/tcpsensor runtime; do \
		AEGISMESH_STRESS_OUT="$(STRESS_OUT)" AEGISMESH_STRESS_PHASE="$(STRESS_PHASE)" \
			go test -tags stress -run '^TestStress' -count=1 -p 1 -timeout 15m ./internal/$$pkg; \
	done
	@echo "stress results: $(STRESS_OUT)"

.PHONY: ui-test
ui-test: ## run console UI tests (Node.js >= 20, no npm install)
	node --test 'internal/consoleui/webtest/*.test.mjs'

.PHONY: ui-dev
ui-dev: ## serve UI + mock API on 127.0.0.1:9121 (Node.js >= 20, no npm install)
	node internal/consoleui/devserver/mock-server.mjs --port 9121

.PHONY: helm-contract
helm-contract: ## verify Helm chart contract (guarded test; needs local helm v4)
	@command -v helm >/dev/null 2>&1 || { echo "helm-contract: BLOCKED - helm binary not found in PATH"; exit 1; }
	AEGISMESH_HELM_CONTRACT_TEST=1 go test ./deploy/helm/aegismesh -count=1 -v

.PHONY: fuzz-seed
fuzz-seed: ## run bounded real fuzzing without post-discovery minimization
	go test -run '^$$' -fuzz=FuzzEnvironmentLookup ./internal/sensor/mcpsensor -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzEscapers ./internal/eventexport -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzTenantSlug ./internal/console/tenant -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzDecode ./internal/console/accounts -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzDecode ./internal/console/settings -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzDecode ./internal/console/visitormemory -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzEvidenceBatch ./internal/fleet/protocol -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzFleetProtocol ./internal/fleet/protocol -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzObservationProjection ./internal/evidenceindex -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzCursorFilter ./internal/evidenceindex -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzParseConfig ./internal/config -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzDecodeEventEnvelope ./internal/event -fuzztime=15s -fuzzminimizetime=0
	# V2 compatibility and V3 checkpoint/seal structure and prefix invariants.
	go test -run '^$$' -fuzz=FuzzEncryptedFrameStructure ./internal/storage -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzMatchTCPLine ./internal/sensor/tcpsensor -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzSSHMetadataHelpers ./internal/sensor/sshsensor -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzGenerateObservation ./internal/recommend -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzImportBeelzebubDoc ./internal/migrate/beelzebub -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzRejectDuplicateJSONKeys ./internal/ext -fuzztime=15s -fuzzminimizetime=0
	go test -run '^$$' -fuzz=FuzzDecodeSensorProcessFrame ./internal/sensorproc -fuzztime=15s -fuzzminimizetime=0

.PHONY: fuzz-short
fuzz-short: ## short real fuzzing pass (~1m/target); CI runs fuzz-seed instead
	go test -run '^$$' -fuzz=FuzzParseConfig ./internal/config -fuzztime=60s -fuzzminimizetime=0

.PHONY: vuln
vuln: ## run the pinned govulncheck release
	GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GONOSUMDB= GOFLAGS=-mod=readonly go run golang.org/x/vuln/cmd/govulncheck@v1.7.0 ./...

.PHONY: secrets-scan
secrets-scan: ## heuristic secret scan over tracked files
	./scripts/secrets-scan.sh

.PHONY: license-check
license-check: ## verify dependency licenses against policy
	./scripts/license-check.sh

.PHONY: sbom
sbom: ## emit the application SBOM to dist/
	@mkdir -p dist
	./scripts/sbom.sh dist/sbom-aegismesh.cdx.json

.PHONY: sbom-check
sbom-check: ## validate an existing application SBOM without acquisition
	test -s dist/sbom-aegismesh.cdx.json
	GOFLAGS=-mod=readonly go run ./tools/sbomcheck dist/sbom-aegismesh.cdx.json

.PHONY: supply-chain-check
supply-chain-check: ## verify immutable workflow, image, and tool references
	./scripts/check-supply-chain.sh

.PHONY: demo
demo: build ## scripted end-to-end demo into a temp dir
	./scripts/demo.sh

.PHONY: release
release: ## cross-build release artifacts + checksums + sbom into dist/
	@set -eu; \
	mkdir -p dist; \
	go mod download; \
	go mod verify; \
	build() { \
		os=$$1; arch=$$2; \
		out="dist/aegismesh-$(VERSION)-$$os-$$arch"; \
		GOPROXY=off GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -buildvcs=true -ldflags '$(LDFLAGS)' -o "$$out" ./cmd/aegismesh; \
		test -s "$$out"; \
	}; \
	generate_sbom() { \
		os=$$1; arch=$$2; \
		GOOS="$$os" GOARCH="$$arch" CGO_ENABLED=0 ./scripts/sbom.sh "dist/sbom-aegismesh-$$os-$$arch.cdx.json"; \
	}; \
	validate_sbom() { \
		os=$$1; arch=$$2; \
		GOFLAGS=-mod=readonly go run ./tools/sbomcheck "dist/sbom-aegismesh-$$os-$$arch.cdx.json"; \
	}; \
	build linux amd64; \
	build linux arm64; \
	build darwin amd64; \
	build darwin arm64; \
	generate_sbom linux amd64; \
	generate_sbom linux arm64; \
	generate_sbom darwin amd64; \
	generate_sbom darwin arm64; \
	validate_sbom linux amd64; \
	validate_sbom linux arm64; \
	validate_sbom darwin amd64; \
	validate_sbom darwin arm64; \
	if command -v sha256sum >/dev/null 2>&1; then \
		(cd dist && sha256sum \
			aegismesh-$(VERSION)-linux-amd64 \
			aegismesh-$(VERSION)-linux-arm64 \
			aegismesh-$(VERSION)-darwin-amd64 \
			aegismesh-$(VERSION)-darwin-arm64 \
			sbom-aegismesh-linux-amd64.cdx.json \
			sbom-aegismesh-linux-arm64.cdx.json \
			sbom-aegismesh-darwin-amd64.cdx.json \
			sbom-aegismesh-darwin-arm64.cdx.json > SHA256SUMS.txt); \
	elif command -v shasum >/dev/null 2>&1; then \
		(cd dist && shasum -a 256 \
			aegismesh-$(VERSION)-linux-amd64 \
			aegismesh-$(VERSION)-linux-arm64 \
			aegismesh-$(VERSION)-darwin-amd64 \
			aegismesh-$(VERSION)-darwin-arm64 \
			sbom-aegismesh-linux-amd64.cdx.json \
			sbom-aegismesh-linux-arm64.cdx.json \
			sbom-aegismesh-darwin-amd64.cdx.json \
			sbom-aegismesh-darwin-arm64.cdx.json > SHA256SUMS.txt); \
	else \
		echo "release: sha256sum or shasum is required" >&2; exit 2; \
	fi

.PHONY: clean
clean:
	rm -rf bin dist coverage
