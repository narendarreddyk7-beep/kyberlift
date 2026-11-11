PY := .venv/bin
.PHONY: setup versions test test-go test-py lint labels scan-demo dev clean

setup: ## create the virtualenv and install Kyberlift in editable mode
	python3 -m venv .venv
	$(PY)/pip install -q -e ".[dev]"

versions: ## print tool versions
	@python3 --version; go version; node --version; git --version; docker --version || true

test: test-go test-py

test-go:
	cd go/analyzer && go vet ./... && go test -count=1 ./...

test-py:
	$(PY)/pytest -q

lint:
	@test -z "$$(gofmt -l go/analyzer)" || (echo "gofmt needed in go/analyzer"; exit 1)
	$(PY)/ruff check .
	$(PY)/ruff format --check .
	$(PY)/mypy
	$(PY)/python scripts/build_expected_labels.py --check

labels: ## regenerate examples/go/expected-findings.json from '// want:' markers
	$(PY)/python scripts/build_expected_labels.py

scan-demo: ## scan the classical TLS fixture (exit status 1 = findings need attention)
	-$(PY)/kyberlift scan ./examples/go/classical-tls

dev: ## start local services (PostgreSQL only until the API exists)
	docker compose up -d postgres

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache findings.json
