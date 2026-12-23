"""Unit tests for content-addressed EvidenceStore tamper detection and AssetInventory."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from core.schemas import compute_sha256
from core.storage import (
    DEFAULT_UNKNOWN_ASSET_CRITICALITY,
    AssetInventory,
    AssetRecord,
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    EvidenceStore,
    InMemoryBlobBackend,
    LocalFilesystemBlobBackend,
    S3CompatibleBlobBackend,
)


@pytest.mark.unit
def test_evidence_store_filesystem_round_trip_and_tamper_detection(tmp_path: Path) -> None:
    """Verify filesystem EvidenceStore archives artifacts and raises on disk tampering."""
    backend = LocalFilesystemBlobBackend(tmp_path / "evidence_archive")
    store = EvidenceStore(backend=backend)
    inv_id = uuid4()

    payload = b'{"event_type":"alert","src_ip":"10.20.4.15","dest_ip":"198.51.100.77"}'
    record = store.put(
        payload,
        investigation_id=inv_id,
        source_tool="suricata",
        collected_by="agent:specialist:network_security",
        content_type="application/json",
        classification="confidential",
        metadata={"sensor": "ids-lab-01"},
    )

    assert record.digest == compute_sha256(payload)
    assert record.byte_size == len(payload)
    assert store.exists(record.digest) is True

    # Idempotent re-put returns the same record
    duplicate = store.put(
        payload,
        investigation_id=inv_id,
        source_tool="suricata",
        collected_by="agent:specialist:network_security",
    )
    assert duplicate.digest == record.digest

    artifact = store.get(record.digest)
    assert artifact.content == payload
    assert artifact.record.source_tool == "suricata"
    assert store.list_for_investigation(inv_id) == [record]
    assert store.verify_all() == {record.digest: True}

    # Tamper with the stored blob on disk -> MUST raise EvidenceIntegrityError
    hex_digest = record.digest.split(":", 1)[1]
    blob_file = tmp_path / "evidence_archive" / "objects" / hex_digest[:2] / f"{hex_digest}.blob"
    blob_file.write_bytes(payload.replace(b"198.51.100.77", b"198.51.100.99"))

    with pytest.raises(EvidenceIntegrityError, match="integrity mismatch"):
        store.get(record.digest)

    with pytest.raises(EvidenceIntegrityError, match="integrity mismatch"):
        store.verify_all()


@pytest.mark.unit
def test_evidence_store_in_memory_not_found_and_tampering() -> None:
    """Verify EvidenceNotFoundError on missing digest and tamper catch in memory backend."""
    backend = InMemoryBlobBackend()
    store = EvidenceStore(backend=backend)
    inv_id = uuid4()

    missing_digest = compute_sha256("does-not-exist")
    assert store.exists(missing_digest) is False
    with pytest.raises(EvidenceNotFoundError):
        store.get(missing_digest)

    rec = store.put(
        "firewall-running-config",
        investigation_id=inv_id,
        source_tool="cisco_readonly",
        collected_by="agent:specialist:network_security",
        content_type="text/plain",
    )
    # Corrupt stored bytes directly in backend
    backend._blobs[rec.digest] = b"corrupted-config"

    with pytest.raises(EvidenceIntegrityError, match="integrity mismatch"):
        store.get(rec.digest)


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(
        self,
        *,
        Bucket: str,  # noqa: N803
        Key: str,  # noqa: N803
        Body: bytes,  # noqa: N803
    ) -> dict[str, Any]:
        self.objects[(Bucket, Key)] = Body
        return {"ETag": "ok"}

    def get_object(
        self,
        *,
        Bucket: str,  # noqa: N803
        Key: str,  # noqa: N803
    ) -> dict[str, Any]:
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}


@pytest.mark.unit
def test_evidence_store_s3_compatible_backend_round_trip_and_tamper_detection() -> None:
    """Verify S3-compatible backend stores content-addressed keys and catches tampering."""
    s3 = _FakeS3Client()
    backend = S3CompatibleBlobBackend(s3, bucket="sentinel-evidence")
    store = EvidenceStore(backend=backend)
    inv_id = uuid4()

    rec = store.put(
        b"pcap-metadata-summary",
        investigation_id=inv_id,
        source_tool="zeek",
        collected_by="agent:specialist:network_security",
    )
    fetched = store.get(rec.digest)
    assert fetched.content == b"pcap-metadata-summary"

    # Corrupt object in S3 bucket
    blob_key = backend._blob_key(rec.digest)
    s3.objects[("sentinel-evidence", blob_key)] = b"tampered-pcap"
    with pytest.raises(EvidenceIntegrityError):
        store.get(rec.digest)


@pytest.mark.unit
def test_asset_inventory_queries_subnet_matching_and_criticality_lookup() -> None:
    """Verify AssetInventory indexes hosts, subnets, accounts, cloud assets, and criticality."""
    inventory = AssetInventory()

    app_server = AssetRecord(
        asset_id="host-app-01",
        kind="server",
        name="Payments App Server",
        environment="prod",
        criticality_score=90,
        data_classification="restricted",
        owner="payments-team",
        ip_addresses=("10.20.4.15",),
        hostname="APP-SRV-01.internal",
        tags=("pci", "tier-1"),
    )
    app_subnet = AssetRecord(
        asset_id="subnet-app-prod",
        kind="subnet",
        name="Production App Subnet",
        environment="prod",
        criticality_score=85,
        owner="network-ops",
        cidr="10.20.4.0/24",
    )
    fw_lab = AssetRecord(
        asset_id="fw-lab-01",
        kind="firewall",
        name="Lab Perimeter Firewall",
        environment="lab",
        criticality_score=40,
        owner="secops",
        ip_addresses=("10.20.0.1",),
    )
    svc_account = AssetRecord(
        asset_id="acct-svc-backup",
        kind="account",
        name="svc_backup",
        environment="prod",
        criticality_score=80,
        owner="infra-iam",
    )
    cloud_bucket = AssetRecord(
        asset_id="s3-audit-archive",
        kind="cloud_resource",
        name="Audit Archive Bucket",
        environment="staging",
        criticality_score=70,
        owner="secops",
    )

    for asset in (app_server, app_subnet, fw_lab, svc_account, cloud_bucket):
        inventory.upsert(asset)

    # IP lookup matches both exact server and containing subnet
    ip_hits = inventory.find_by_ip("10.20.4.15")
    assert {a.asset_id for a in ip_hits} == {"host-app-01", "subnet-app-prod"}

    # Another IP in the same subnet matches the subnet
    subnet_only = inventory.find_by_ip("10.20.4.99")
    assert [a.asset_id for a in subnet_only] == ["subnet-app-prod"]

    # Case-insensitive hostname, owner, environment, and kind filters
    assert inventory.find_by_hostname("app-srv-01.internal") == app_server
    assert {a.asset_id for a in inventory.find_by_owner("secops")} == {
        "fw-lab-01",
        "s3-audit-archive",
    }
    assert len(inventory.find_by_environment("prod")) == 3
    assert [a.asset_id for a in inventory.find_by_kind("cloud_resource")] == ["s3-audit-archive"]

    # Criticality lookup supports exact ID, prefixed ID, hostname, IP, and safe unknown default
    assert inventory.lookup_criticality("host-app-01") == 90
    assert inventory.lookup_criticality("device:fw-lab-01") == 40
    assert inventory.lookup_criticality("app-srv-01.internal") == 90
    assert inventory.lookup_criticality("host:10.20.4.15") == 90
    assert inventory.lookup_criticality("10.20.4.99") == 85
    assert inventory.lookup_criticality("unknown-host-999") == DEFAULT_UNKNOWN_ASSET_CRITICALITY

    inventory.remove("s3-audit-archive")
    assert inventory.get("s3-audit-archive") is None

    # Invalid criticality and malformed IP/CIDR rejected
    with pytest.raises(ValidationError):
        AssetRecord(
            asset_id="bad-crit",
            kind="host",
            name="Bad",
            environment="lab",
            criticality_score=105,
            owner="secops",
        )
    with pytest.raises(ValidationError):
        AssetRecord(
            asset_id="bad-ip",
            kind="host",
            name="Bad IP",
            environment="lab",
            criticality_score=50,
            owner="secops",
            ip_addresses=("999.999.1.1",),
        )
