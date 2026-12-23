"""Asset Inventory service providing criticality, subnet, and ownership lookup."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.schemas.evidence import DataClassification, ensure_utc_datetime

AssetKind = Literal[
    "host",
    "server",
    "subnet",
    "account",
    "cloud_resource",
    "firewall",
    "service",
]
AssetEnvironment = Literal["dev", "lab", "staging", "prod"]

DEFAULT_UNKNOWN_ASSET_CRITICALITY = 75


class AssetRecord(BaseModel):
    """Canonical asset inventory entry used for context enrichment and risk scoring."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = Field(min_length=1, max_length=256)
    kind: AssetKind
    name: str = Field(min_length=1, max_length=256)
    environment: AssetEnvironment
    criticality_score: int = Field(ge=0, le=100)
    data_classification: DataClassification = "internal"
    owner: str = Field(min_length=1, max_length=128)
    ip_addresses: tuple[str, ...] = ()
    cidr: str | None = None
    hostname: str | None = Field(default=None, max_length=256)
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("ip_addresses")
    @classmethod
    def _validate_ips(cls, ips: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for raw_ip in ips:
            parsed = ipaddress.ip_address(raw_ip.strip())
            normalized.append(str(parsed))
        return tuple(normalized)

    @field_validator("cidr")
    @classmethod
    def _validate_cidr(cls, value: str | None) -> str | None:
        if value is None:
            return None
        network = ipaddress.ip_network(value.strip(), strict=False)
        return str(network)

    @field_validator("hostname")
    @classmethod
    def _normalize_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip().lower()
        return stripped or None

    @field_validator("updated_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class AssetInventory:
    """In-memory queryable Asset Inventory for risk scoring, correlation, and Digital Twin."""

    def __init__(self) -> None:
        self._assets: dict[str, AssetRecord] = {}

    def upsert(self, asset: AssetRecord) -> AssetRecord:
        """Insert or update an asset record keyed by `asset_id`."""
        self._assets[asset.asset_id] = asset
        return asset

    def get(self, asset_id: str) -> AssetRecord | None:
        """Return asset by exact `asset_id`, or None."""
        return self._assets.get(asset_id)

    def remove(self, asset_id: str) -> None:
        """Delete an asset by `asset_id` if present."""
        self._assets.pop(asset_id, None)

    def list_all(self) -> list[AssetRecord]:
        """Return all assets sorted deterministically by `asset_id`."""
        return [self._assets[key] for key in sorted(self._assets)]

    def find_by_ip(self, ip_address: str) -> list[AssetRecord]:
        """Find assets matching `ip_address` exactly or via containing `cidr` subnet."""
        target = ipaddress.ip_address(ip_address.strip())
        target_str = str(target)
        matches: list[AssetRecord] = []
        for asset in self.list_all():
            if target_str in asset.ip_addresses:
                matches.append(asset)
                continue
            if asset.cidr is not None:
                network = ipaddress.ip_network(asset.cidr, strict=False)
                if target in network:
                    matches.append(asset)
        return matches

    def find_by_hostname(self, hostname: str) -> AssetRecord | None:
        """Find an asset by case-insensitive hostname."""
        normalized = hostname.strip().lower()
        for asset in self._assets.values():
            if asset.hostname == normalized:
                return asset
        return None

    def find_by_owner(self, owner: str) -> list[AssetRecord]:
        """List assets owned by `owner`."""
        return [a for a in self.list_all() if a.owner == owner]

    def find_by_environment(self, environment: AssetEnvironment) -> list[AssetRecord]:
        """List assets deployed in `environment`."""
        return [a for a in self.list_all() if a.environment == environment]

    def find_by_kind(self, kind: AssetKind) -> list[AssetRecord]:
        """List assets of a given `kind` (`host`, `subnet`, `account`, `cloud_resource`, etc.)."""
        return [a for a in self.list_all() if a.kind == kind]

    def lookup_criticality(
        self,
        target_resource: str,
        *,
        default_unknown: int = DEFAULT_UNKNOWN_ASSET_CRITICALITY,
    ) -> int:
        """Resolve asset criticality (`0-100`) by asset ID, IP, or hostname.

        Uses a conservative fail-safe default (`75`) for unknown/uninventoried assets
        so risk scoring never underestimates unmapped targets.
        """
        direct = self._assets.get(target_resource)
        if direct is not None:
            return direct.criticality_score

        # Support prefixed resource identifiers like "device:fw-lab-01" or "host:10.20.4.15"
        candidate = target_resource.split(":", 1)[1] if ":" in target_resource else target_resource
        direct_stripped = self._assets.get(candidate)
        if direct_stripped is not None:
            return direct_stripped.criticality_score

        by_host = self.find_by_hostname(candidate)
        if by_host is not None:
            return by_host.criticality_score

        try:
            ip_matches = self.find_by_ip(candidate)
        except ValueError:
            ip_matches = []
        if ip_matches:
            return max(asset.criticality_score for asset in ip_matches)

        return default_unknown
