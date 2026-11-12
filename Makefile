PY := .venv/bin
.PHONY: help setup versions test test-go test-py lint labels scan-demo cbom-demo report-demo plan-demo patch-demo verify-demo demo migrate api web web-test web-dev dev audit benchmark clean

help: ## list every target
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 16

setup: ## create the virtualenv and install Kyberlift in editable mode
	python3 -m venv .venv
	$(PY)/python -m pip install -q --upgrade pip
	$(PY)/pip install -q -e ".[dev]"

versions: ## print tool versions
	@python3 --version; go version; node --version; git --version; docker --version || true

audit: ## committed secrets and known-vulnerable dependencies (Python, npm, Go)
	$(PY)/python scripts/scan_secrets.py
	$(PY)/pip-audit --skip-editable --progress-spinner off
	cd apps/web && npm audit --audit-level=low
	@GV="$$(command -v govulncheck || echo "$$(go env GOPATH)/bin/govulncheck")"; \
	if [ -x "$$GV" ]; then cd go/analyzer && "$$GV" ./...; \
	else echo "govulncheck is not installed, so the Go check was skipped. Install it with: go install golang.org/x/vuln/cmd/govulncheck@latest"; fi

benchmark: ## scanner precision/recall on labelled repositories; fails if docs/benchmark.md is stale
	$(PY)/python scripts/benchmark.py
	$(PY)/python scripts/benchmark.py --check

test: test-go test-py ## Go and Python tests

test-go: ## Go analyzer vet and tests
	cd go/analyzer && go vet ./... && go test -count=1 ./...

test-py: ## Python tests
	$(PY)/pytest -q

lint: ## ruff, mypy, go vet and the label check
	@test -z "$$(gofmt -l go/analyzer)" || (echo "gofmt needed in go/analyzer"; exit 1)
	$(PY)/ruff check .
	$(PY)/ruff format --check .
	$(PY)/mypy
	$(PY)/python scripts/build_expected_labels.py --check

labels: ## regenerate examples/go/expected-findings.json from '// want:' markers
	$(PY)/python scripts/build_expected_labels.py

scan-demo: ## scan the classical TLS fixture (exit status 1 = findings need attention)
	-$(PY)/kyberlift scan ./examples/go/classical-tls

cbom-demo: ## export a validated CycloneDX 1.7 CBOM for the classical TLS fixture
	$(PY)/kyberlift cbom ./examples/go/classical-tls --output kyberlift.cdx.json

report-demo: ## risk report for the classical TLS fixture using the example context
	$(PY)/kyberlift report ./examples/go/classical-tls --context examples/context.example.json

plan-demo: ## migration plan for the classical TLS fixture (read-only)
	$(PY)/kyberlift plan ./examples/go/classical-tls

patch-demo: ## preview the TLS recipe diff for the classical TLS fixture (writes nothing)
	$(PY)/kyberlift patch ./examples/go/classical-tls --recipe go-tls-pq-readiness --dry-run

verify-demo: ## scan, plan, patch and verify a scratch copy of the classical TLS fixture
	./scripts/verify_demo.sh

demo: ## full end-to-end demo (scan, CBOM, report, graph, plan, approved patch, verification) into ./demo-output
	./scripts/demo.sh

migrate: ## apply database migrations (KYBERLIFT_DATABASE_URL, default ./kyberlift.db)
	$(PY)/kyberlift db upgrade

KYBERLIFT_WORKSPACES ?= $(CURDIR)/examples/go

api: migrate ## run the API on 127.0.0.1:8000 (approved workspace: KYBERLIFT_WORKSPACES, default examples/go)
	KYBERLIFT_WORKSPACES="$(KYBERLIFT_WORKSPACES)" $(PY)/kyberlift serve

web: ## install and build the dashboard; `make api` then serves it at http://127.0.0.1:8000
	cd apps/web && npm ci --silent && npm run build

web-test: ## type-check and unit-test the dashboard
	cd apps/web && npm ci --silent && npm run typecheck && npm test

web-dev: ## dashboard dev server on http://127.0.0.1:5173 (needs `make api` running)
	cd apps/web && npm run dev

dev: ## start PostgreSQL for development (docker compose, postgres profile)
	docker compose --profile postgres up -d postgres

clean: ## remove test caches and demo output
	rm -rf .pytest_cache .mypy_cache .ruff_cache findings.json demo-output
