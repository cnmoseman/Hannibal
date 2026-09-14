# Command Post prototype. `make test` is the P0 gate: pure-logic pytest,
# stdlib only, run through the project venv (.venv) with nothing else installed.
# up/down/ca-bootstrap/e2e need Docker; each guards on require-docker and fails
# with a clear message when Docker is unavailable (not yet wired into WSL).

.DEFAULT_GOAL := help
DOCKER  ?= docker
# Overridable so a host with only the legacy v1 binary can run `make up COMPOSE=docker-compose`.
COMPOSE ?= $(DOCKER) compose

.PHONY: help test require-docker up down ca-bootstrap e2e doctor doctor-check

help:  ## List targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n", $$1, $$2}'

test:  ## Run the pure-logic unit suite (stdlib + pytest only, via .venv)
	@if [ -x .venv/bin/python ]; then .venv/bin/python -m pytest; \
	elif command -v uv >/dev/null 2>&1; then uv run pytest; \
	else python3 -m pytest; fi

require-docker:
	@command -v $(DOCKER) >/dev/null 2>&1 || { \
		echo "ERROR: '$(DOCKER)' not found. Enable Docker Desktop WSL integration for this distro, or pass DOCKER=<path>."; exit 1; }
	@$(COMPOSE) version >/dev/null 2>&1 || { \
		echo "ERROR: '$(COMPOSE)' is not usable. Install the Docker Compose v2 plugin (or pass COMPOSE=docker-compose for the legacy v1 binary), and ensure the Docker daemon is running with WSL integration enabled."; exit 1; }

up: require-docker  ## Bring up the full topology (needs Docker)
	$(COMPOSE) up -d --build

down: require-docker  ## Tear down the topology and volumes (needs Docker)
	$(COMPOSE) down -v

ca-bootstrap: require-docker  ## Init the team CA + mint operator certs (needs Docker)
	$(COMPOSE) run --rm step-ca /certs/../bootstrap.sh

e2e: require-docker  ## P0 acceptance: up -> mTLS push -> assert Postgres rows + no-cert reject
	bash scripts/e2e.sh

doctor:  ## Self-heal: pull -> rebuild -> restart -> re-resolve nginx -> verify (run on the box)
	bash scripts/cp-doctor.sh

doctor-check:  ## Diagnose only - report health + fixes, change nothing
	bash scripts/cp-doctor.sh --check
