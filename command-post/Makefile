# Command Post prototype. `make test` is the P0 gate: pure-logic pytest,
# stdlib only, runs in the existing venv with nothing installed.
# up/down/ca-bootstrap are deferred (Docker not yet wired into WSL).

.DEFAULT_GOAL := help
COMPOSE := docker compose

.PHONY: help test up down ca-bootstrap e2e doctor doctor-check

help:  ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n", $$1, $$2}'

test:  ## Run the pure-logic unit suite (stdlib + pytest only)
	python -m pytest -q

up:  ## Bring up the full topology (deferred: Docker not yet wired into WSL)
	$(COMPOSE) up -d --build

down:  ## Tear down the topology and volumes
	$(COMPOSE) down -v

ca-bootstrap:  ## Init the team CA + mint operator certs (deferred)
	$(COMPOSE) run --rm step-ca /certs/../bootstrap.sh

e2e:  ## P0 acceptance: up -> mTLS push -> assert Postgres rows + no-cert reject
	bash scripts/e2e.sh

doctor:  ## Self-heal: pull -> rebuild -> restart -> re-resolve nginx -> verify (run on the box)
	bash scripts/cp-doctor.sh

doctor-check:  ## Diagnose only — report health + fixes, change nothing
	bash scripts/cp-doctor.sh --check
