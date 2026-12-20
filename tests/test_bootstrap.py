"""Bootstrap smoke tests verifying package structure, config, and dev infrastructure."""

from __future__ import annotations

import importlib
import tomllib
from pathlib import Path

import pytest
import yaml

TOP_LEVEL_PACKAGES = (
    "core",
    "security",
    "agents",
    "skills",
    "integrations",
    "intelligence",
    "execution",
    "learning",
    "simulation",
)


@pytest.mark.unit
@pytest.mark.parametrize("package_name", TOP_LEVEL_PACKAGES)
def test_top_level_package_is_importable_with_docstring(package_name: str) -> None:
    """Verify every top-level TP-SentinelOS subsystem package imports cleanly."""
    module = importlib.import_module(package_name)
    assert module.__doc__ is not None
    assert len(module.__doc__.strip()) > 0


@pytest.mark.unit
def test_pyproject_metadata_matches_tp_sentinelos(repo_root: Path) -> None:
    """Verify pyproject.toml defines tp-sentinelos under Apache-2.0 with Python 3.12+."""
    data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "tp-sentinelos"
    assert project["license"]["text"] == "Apache-2.0"
    assert project["requires-python"] == ">=3.12"


@pytest.mark.unit
def test_dev_compose_contains_required_backing_services(repo_root: Path) -> None:
    """Verify local Docker dev stack defines Postgres, NATS, Redis, OPA, and OTel."""
    compose_path = repo_root / "deployments" / "docker" / "docker-compose.dev.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = set(compose["services"].keys())
    assert {"postgres", "nats", "redis", "opa", "otel-collector"}.issubset(services)
