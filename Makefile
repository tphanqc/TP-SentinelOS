PYTHON := .venv/bin/python
RUFF := .venv/bin/ruff
MYPY := .venv/bin/mypy
PYTEST := .venv/bin/pytest
COMPOSE_DEV := deployments/docker/docker-compose.dev.yml

.PHONY: help venv lint format typecheck test test-cov infra-up infra-down

help:
	@echo "TP-SentinelOS Developer Targets:"
	@echo "  make venv       Create Python 3.12 virtualenv and install dev dependencies"
	@echo "  make lint       Run Ruff linter"
	@echo "  make format     Format Python code with Ruff"
	@echo "  make typecheck  Run strict Mypy type checking"
	@echo "  make test       Run Pytest suite"
	@echo "  make test-cov   Run Pytest suite with coverage"
	@echo "  make infra-up   Start local Postgres/NATS/Redis/OPA/OTel stack"
	@echo "  make infra-down Stop local dev infrastructure stack"

venv:
	uv venv --python 3.12 .venv
	uv pip install --python .venv/bin/python -e ".[dev]"

lint:
	$(RUFF) check .

format:
	$(RUFF) format .

typecheck:
	$(MYPY) core security

test:
	$(PYTEST) -q

test-cov:
	$(PYTEST) -q --cov=core --cov=security --cov-report=term-missing

infra-up:
	docker compose -f $(COMPOSE_DEV) up -d

infra-down:
	docker compose -f $(COMPOSE_DEV) down
