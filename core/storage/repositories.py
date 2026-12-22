"""Async Unit-of-Work and repositories with append-only security guarantees."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from types import TracebackType
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.schemas import (
    AgentFinding,
    EvidenceRecord,
    SecurityEvent,
    canonical_json_bytes,
)
from core.storage.db import DatabaseManager
from core.storage.models import (
    AgentFindingORM,
    AuditEventORM,
    EvidenceRecordORM,
    ImmutableRecordError,
    InvestigationORM,
    SecurityEventORM,
    WorkflowCheckpointORM,
    WorkflowRunORM,
)

GENESIS_AUDIT_HASH = "0" * 64


class InvestigationRepository:
    """CRUD repository for top-level security investigations."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        title: str,
        severity: str = "medium",
        status: str = "CREATED",
        source_event_id: str | None = None,
        investigation_id: UUID | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> InvestigationORM:
        record = InvestigationORM(
            id=str(investigation_id or uuid4()),
            title=title,
            severity=severity,
            status=status,
            source_event_id=source_event_id,
            metadata_json=metadata or {},
        )
        self._session.add(record)
        await self._session.flush()
        return record

    async def get(self, investigation_id: str | UUID) -> InvestigationORM | None:
        return await self._session.get(InvestigationORM, str(investigation_id))

    async def list_by_status(self, status: str) -> list[InvestigationORM]:
        stmt = (
            select(InvestigationORM)
            .where(InvestigationORM.status == status)
            .order_by(InvestigationORM.created_at.desc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def update_status(self, investigation_id: str | UUID, status: str) -> InvestigationORM:
        record = await self.get(investigation_id)
        if record is None:
            msg = f"Investigation not found: {investigation_id}"
            raise LookupError(msg)
        record.status = status
        record.updated_at = datetime.now(UTC)
        await self._session.flush()
        return record


class WorkflowRepository:
    """Repository for durable workflow runs and ordered checkpoints."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_run(
        self,
        *,
        investigation_id: str | UUID,
        workflow_type: str,
        current_state: str = "CREATED",
        status: str = "RUNNING",
        run_id: UUID | None = None,
    ) -> WorkflowRunORM:
        run = WorkflowRunORM(
            id=str(run_id or uuid4()),
            investigation_id=str(investigation_id),
            workflow_type=workflow_type,
            current_state=current_state,
            status=status,
        )
        self._session.add(run)
        await self._session.flush()
        return run

    async def get_run(self, run_id: str | UUID) -> WorkflowRunORM | None:
        return await self._session.get(WorkflowRunORM, str(run_id))

    async def list_incomplete_runs(self) -> list[WorkflowRunORM]:
        stmt = (
            select(WorkflowRunORM)
            .where(WorkflowRunORM.status.notin_(("COMPLETED", "FAILED")))
            .order_by(WorkflowRunORM.created_at.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def add_checkpoint(
        self,
        *,
        workflow_run_id: str | UUID,
        step_index: int,
        state: str,
        idempotency_key: str,
        context: dict[str, Any],
        state_hash: str,
        run_status: str | None = None,
    ) -> WorkflowCheckpointORM:
        checkpoint = WorkflowCheckpointORM(
            workflow_run_id=str(workflow_run_id),
            step_index=step_index,
            state=state,
            idempotency_key=idempotency_key,
            context_json=context,
            state_hash=state_hash,
        )
        self._session.add(checkpoint)

        run = await self.get_run(workflow_run_id)
        if run is not None:
            run.current_state = state
            if run_status is not None:
                run.status = run_status
            run.updated_at = datetime.now(UTC)

        await self._session.flush()
        return checkpoint

    async def list_checkpoints(self, workflow_run_id: str | UUID) -> list[WorkflowCheckpointORM]:
        stmt = (
            select(WorkflowCheckpointORM)
            .where(WorkflowCheckpointORM.workflow_run_id == str(workflow_run_id))
            .order_by(WorkflowCheckpointORM.step_index.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


class SecurityEventRepository:
    """Repository for normalized security events."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        event_model: SecurityEvent,
        *,
        investigation_id: str | UUID | None = None,
    ) -> SecurityEventORM:
        row = SecurityEventORM(
            id=str(event_model.event_id),
            investigation_id=str(investigation_id) if investigation_id is not None else None,
            source_integration=event_model.source_integration,
            event_type=event_model.event_type,
            title=event_model.title,
            severity=event_model.severity,
            raw_payload_hash=event_model.raw_payload_hash,
            payload_json=event_model.model_dump(mode="json"),
            occurred_at=event_model.occurred_at,
            ingested_at=event_model.ingested_at,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get(self, event_id: str | UUID) -> SecurityEventORM | None:
        return await self._session.get(SecurityEventORM, str(event_id))

    async def list_for_investigation(
        self,
        investigation_id: str | UUID,
    ) -> list[SecurityEventORM]:
        stmt = (
            select(SecurityEventORM)
            .where(SecurityEventORM.investigation_id == str(investigation_id))
            .order_by(SecurityEventORM.occurred_at.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


class EvidenceRepository:
    """Append-only repository for content-addressed SHA-256 evidence records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(self, evidence: EvidenceRecord) -> EvidenceRecordORM:
        """Persist immutable evidence; reject conflicting updates to an existing digest."""
        existing = await self._session.get(EvidenceRecordORM, evidence.digest)
        if existing is not None:
            if (
                existing.investigation_id == str(evidence.investigation_id)
                and existing.byte_size == evidence.byte_size
                and existing.content_type == evidence.content_type
            ):
                return existing
            msg = f"Cannot overwrite existing immutable evidence digest: {evidence.digest}"
            raise ImmutableRecordError(msg)

        row = EvidenceRecordORM(
            digest=evidence.digest,
            investigation_id=str(evidence.investigation_id),
            content_type=evidence.content_type,
            byte_size=evidence.byte_size,
            source_tool=evidence.source_tool,
            collected_by=evidence.collected_by,
            classification=evidence.classification,
            metadata_json=evidence.metadata,
            collected_at=evidence.collected_at,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get(self, digest: str) -> EvidenceRecordORM | None:
        return await self._session.get(EvidenceRecordORM, digest)

    async def list_for_investigation(
        self,
        investigation_id: str | UUID,
    ) -> list[EvidenceRecordORM]:
        stmt = (
            select(EvidenceRecordORM)
            .where(EvidenceRecordORM.investigation_id == str(investigation_id))
            .order_by(EvidenceRecordORM.collected_at.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


class AgentFindingRepository:
    """Repository for structured §3.2 agent findings."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, finding: AgentFinding) -> AgentFindingORM:
        row = AgentFindingORM(
            id=str(finding.finding_id),
            investigation_id=str(finding.investigation_id),
            agent_id=finding.agent_id,
            agent_role=finding.agent_role,
            summary=finding.summary,
            confidence=finding.confidence,
            truncated=finding.truncated,
            finding_json=finding.model_dump(mode="json"),
            created_at=finding.created_at,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get(self, finding_id: str | UUID) -> AgentFindingORM | None:
        return await self._session.get(AgentFindingORM, str(finding_id))

    async def list_for_investigation(
        self,
        investigation_id: str | UUID,
    ) -> list[AgentFindingORM]:
        stmt = (
            select(AgentFindingORM)
            .where(AgentFindingORM.investigation_id == str(investigation_id))
            .order_by(AgentFindingORM.created_at.asc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


class AuditEventRepository:
    """Append-only repository maintaining SHA-256 hash-chained audit events."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_latest(self) -> AuditEventORM | None:
        stmt = select(AuditEventORM).order_by(AuditEventORM.seq.desc()).limit(1)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def append(
        self,
        *,
        event_type: str,
        actor: str,
        trace_id: str,
        decision: str,
        details: dict[str, Any] | None = None,
        investigation_id: str | UUID | None = None,
        event_id: UUID | None = None,
        created_at: datetime | None = None,
    ) -> AuditEventORM:
        """Append a new tamper-evident hash-chained audit record."""
        latest = await self.get_latest()
        prev_hash = latest.entry_hash if latest is not None else GENESIS_AUDIT_HASH
        ts = created_at or datetime.now(UTC)
        eid = str(event_id or uuid4())
        inv_str = str(investigation_id) if investigation_id is not None else None
        payload = details or {}

        canonical_body = canonical_json_bytes(
            {
                "actor": actor,
                "created_at": ts.isoformat(),
                "decision": decision,
                "details": payload,
                "event_id": eid,
                "event_type": event_type,
                "investigation_id": inv_str,
                "trace_id": trace_id,
            }
        )
        entry_hash = hashlib.sha256(
            f"{prev_hash}:".encode("ascii") + canonical_body
        ).hexdigest()

        row = AuditEventORM(
            event_id=eid,
            event_type=event_type,
            actor=actor,
            investigation_id=inv_str,
            trace_id=trace_id,
            decision=decision,
            details_json=payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=ts,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_ordered(self) -> list[AuditEventORM]:
        stmt = select(AuditEventORM).order_by(AuditEventORM.seq.asc())
        result = await self._session.execute(stmt)
        return list(result.scalars().all())


class AsyncUnitOfWork:
    """Async transactional boundary exposing all core storage repositories."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db
        self._session: AsyncSession | None = None
        self.investigations: InvestigationRepository
        self.workflows: WorkflowRepository
        self.events: SecurityEventRepository
        self.evidence: EvidenceRepository
        self.findings: AgentFindingRepository
        self.audit: AuditEventRepository

    @property
    def session(self) -> AsyncSession:
        if self._session is None:
            msg = "AsyncUnitOfWork must be entered via 'async with'"
            raise RuntimeError(msg)
        return self._session

    async def __aenter__(self) -> AsyncUnitOfWork:
        self._session = self._db.session_factory()
        self.investigations = InvestigationRepository(self._session)
        self.workflows = WorkflowRepository(self._session)
        self.events = SecurityEventRepository(self._session)
        self.evidence = EvidenceRepository(self._session)
        self.findings = AgentFindingRepository(self._session)
        self.audit = AuditEventRepository(self._session)
        return self

    async def commit(self) -> None:
        await self.session.commit()

    async def rollback(self) -> None:
        await self.session.rollback()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        try:
            if exc_type is not None:
                await self.rollback()
            else:
                await self.commit()
        finally:
            await self.session.close()
            self._session = None
