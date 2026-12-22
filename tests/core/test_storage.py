"""Async persistence, Alembic migration, and append-only immutability tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import DatabaseError

from core.schemas import (
    AgentFinding,
    EvidenceRecord,
    ObservedFact,
    SecurityEvent,
    compute_sha256,
)
from core.storage import (
    GENESIS_AUDIT_HASH,
    AsyncUnitOfWork,
    DatabaseManager,
    ImmutableRecordError,
    build_database_manager,
)


@pytest.fixture
async def memory_db() -> AsyncIterator[DatabaseManager]:
    """Provide an isolated async in-memory SQLite DatabaseManager."""
    db = build_database_manager("sqlite+aiosqlite:///:memory:")
    await db.create_all()
    try:
        yield db
    finally:
        await db.dispose()


@pytest.mark.unit
async def test_database_healthcheck_and_full_uow_round_trip(memory_db: DatabaseManager) -> None:
    """Verify full async CRUD across all 7 tables and sequential audit hash chaining."""
    assert await memory_db.healthcheck() is True

    inv_uuid = uuid4()
    raw_event_hash = compute_sha256('{"alert":"c2_beacon"}')
    evidence_bytes = b'{"zeek_conn":"10.20.4.15 -> 198.51.100.77:8443"}'
    evidence_digest = compute_sha256(evidence_bytes)

    sec_event = SecurityEvent(
        source_integration="suricata",
        event_type="ids_alert",
        title="Outbound C2 beacon",
        severity="high",
        raw_payload_hash=raw_event_hash,
        occurred_at=datetime.now(UTC),
    )
    evidence = EvidenceRecord(
        digest=evidence_digest,
        investigation_id=inv_uuid,
        content_type="application/json",
        byte_size=len(evidence_bytes),
        source_tool="zeek",
        collected_by="agent:specialist:network_security",
    )
    finding = AgentFinding(
        investigation_id=inv_uuid,
        agent_id="agent:specialist:network_security",
        agent_role="network_security",
        summary="Periodic outbound TLS beacon corroborated",
        observed_facts=(
            ObservedFact(
                statement="Repeated connections to 198.51.100.77:8443",
                evidence_refs=(evidence_digest,),
                source_tool="zeek",
            ),
        ),
        evidence_refs=(evidence_digest,),
        inferred_conclusions=("Likely C2 channel",),
        confidence=0.9,
    )

    async with AsyncUnitOfWork(memory_db) as uow:
        inv = await uow.investigations.create(
            investigation_id=inv_uuid,
            title="C2 Beacon Investigation",
            severity="high",
            source_event_id=str(sec_event.event_id),
        )
        run = await uow.workflows.create_run(
            investigation_id=inv.id,
            workflow_type="investigation",
            current_state="CREATED",
        )
        await uow.workflows.add_checkpoint(
            workflow_run_id=run.id,
            step_index=1,
            state="INVESTIGATING",
            idempotency_key=f"{run.id}:step:1",
            context={"wave": 1},
            state_hash=compute_sha256("wave1"),
        )
        await uow.events.create(sec_event, investigation_id=inv.id)
        await uow.evidence.append(evidence)
        # Idempotent re-append of identical evidence succeeds cleanly
        await uow.evidence.append(evidence)
        await uow.findings.create(finding)
        a1 = await uow.audit.append(
            event_type="INVESTIGATION_CREATED",
            actor="agent:control:supervisor",
            investigation_id=inv.id,
            trace_id="0123456789abcdef0123456789abcdef",
            decision="allow",
            details={"severity": "high"},
        )
        a2 = await uow.audit.append(
            event_type="ACTION_EVALUATED",
            actor="security:trust_engine",
            investigation_id=inv.id,
            trace_id="0123456789abcdef0123456789abcdef",
            decision="require_approval",
            details={"risk_score": 68.5},
        )
        run_id = run.id
        first_hash = a1.entry_hash
        second_prev_hash = a2.prev_hash

    assert second_prev_hash == first_hash

    async with AsyncUnitOfWork(memory_db) as uow:
        loaded_inv = await uow.investigations.get(inv_uuid)
        assert loaded_inv is not None
        assert loaded_inv.title == "C2 Beacon Investigation"

        await uow.investigations.update_status(inv_uuid, "INVESTIGATING")
        incomplete = await uow.workflows.list_incomplete_runs()
        assert len(incomplete) == 1
        assert incomplete[0].current_state == "INVESTIGATING"

        checkpoints = await uow.workflows.list_checkpoints(run_id)
        assert len(checkpoints) == 1
        assert checkpoints[0].step_index == 1

        events = await uow.events.list_for_investigation(inv_uuid)
        assert len(events) == 1
        assert events[0].raw_payload_hash == raw_event_hash

        ev_list = await uow.evidence.list_for_investigation(inv_uuid)
        assert len(ev_list) == 1
        assert ev_list[0].digest == evidence_digest

        findings = await uow.findings.list_for_investigation(inv_uuid)
        assert len(findings) == 1
        assert findings[0].confidence == 0.9

        audits = await uow.audit.list_ordered()
        assert len(audits) == 2
        assert audits[0].prev_hash == GENESIS_AUDIT_HASH
        assert audits[1].prev_hash == audits[0].entry_hash


@pytest.mark.unit
async def test_uow_rolls_back_on_exception(memory_db: DatabaseManager) -> None:
    """Verify failed UnitOfWork transactions leave zero partial rows committed."""
    inv_id = uuid4()

    with pytest.raises(RuntimeError, match="simulated crash"):
        async with AsyncUnitOfWork(memory_db) as uow:
            await uow.investigations.create(investigation_id=inv_id, title="Transient")
            raise RuntimeError("simulated crash")

    async with AsyncUnitOfWork(memory_db) as uow:
        assert await uow.investigations.get(inv_id) is None


@pytest.mark.unit
async def test_orm_enforces_append_only_immutability_on_evidence_and_audit(
    memory_db: DatabaseManager,
) -> None:
    """Verify ORM listeners and repositories forbid updating or deleting evidence/audit rows."""
    inv_id = uuid4()
    digest = compute_sha256(b"immutable payload")
    evidence = EvidenceRecord(
        digest=digest,
        investigation_id=inv_id,
        content_type="text/plain",
        byte_size=17,
        source_tool="wazuh",
        collected_by="agent:specialist:endpoint_security",
    )

    async with AsyncUnitOfWork(memory_db) as uow:
        await uow.investigations.create(investigation_id=inv_id, title="Immutability test")
        await uow.evidence.append(evidence)
        await uow.audit.append(
            event_type="GRANT_MINTED",
            actor="security:trust_engine",
            investigation_id=inv_id,
            trace_id="abcdef0123456789abcdef0123456789",
            decision="allow",
        )

    # Repository rejects conflicting digest overwrite
    conflicting = EvidenceRecord(
        digest=digest,
        investigation_id=inv_id,
        content_type="application/octet-stream",
        byte_size=99,
        source_tool="wazuh",
        collected_by="agent:specialist:endpoint_security",
    )
    with pytest.raises(ImmutableRecordError, match="immutable"):
        async with AsyncUnitOfWork(memory_db) as uow:
            await uow.evidence.append(conflicting)

    # ORM update on evidence_records raises ImmutableRecordError
    with pytest.raises(ImmutableRecordError, match="cannot be updated"):
        async with AsyncUnitOfWork(memory_db) as uow:
            row = await uow.evidence.get(digest)
            assert row is not None
            row.source_tool = "tampered"

    # ORM delete on audit_events raises ImmutableRecordError
    with pytest.raises(ImmutableRecordError, match="cannot be deleted"):
        async with AsyncUnitOfWork(memory_db) as uow:
            latest = await uow.audit.get_latest()
            assert latest is not None
            await uow.session.delete(latest)


@pytest.mark.unit
async def test_alembic_initial_migration_upgrade_triggers_and_downgrade(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 0001_initial_core creates all 7 tables, enforces DB triggers, and downgrades."""
    db_file = tmp_path / "alembic_test.db"
    sync_url = f"sqlite:///{db_file}"
    async_url = f"sqlite+aiosqlite:///{db_file}"
    monkeypatch.setenv("SENTINEL_DATABASE_URL", sync_url)

    alembic_cfg = Config(str(repo_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(repo_root / "core/storage/migrations"))
    alembic_cfg.set_main_option("sqlalchemy.url", sync_url)

    command.upgrade(alembic_cfg, "head")

    db = build_database_manager(async_url)
    try:
        async with db.engine.connect() as conn:
            table_names = set(await conn.run_sync(lambda sc: inspect(sc).get_table_names()))

        expected_tables = {
            "investigations",
            "workflow_runs",
            "workflow_checkpoints",
            "security_events",
            "evidence_records",
            "agent_findings",
            "audit_events",
        }
        assert expected_tables.issubset(table_names)

        # Seed one audit row and verify raw SQL UPDATE and DELETE are rejected by DB triggers
        async with AsyncUnitOfWork(db) as uow:
            await uow.audit.append(
                event_type="POLICY_EVALUATED",
                actor="security:policy_engine",
                trace_id="00112233445566778899aabbccddeeff",
                decision="deny",
            )

        with pytest.raises(DatabaseError, match="immutable"):
            async with db.engine.begin() as conn:
                await conn.execute(text("UPDATE audit_events SET decision = 'allow'"))

        with pytest.raises(DatabaseError, match="immutable"):
            async with db.engine.begin() as conn:
                await conn.execute(text("DELETE FROM audit_events"))
    finally:
        await db.dispose()

    command.downgrade(alembic_cfg, "base")

    db_after = build_database_manager(async_url)
    try:
        async with db_after.engine.connect() as conn:
            remaining = set(await conn.run_sync(lambda sc: inspect(sc).get_table_names()))
        assert not (expected_tables & remaining)
    finally:
        await db_after.dispose()
