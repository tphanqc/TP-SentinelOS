"""Initial core TP-SentinelOS tables and immutable append-only triggers.

Revision ID: 0001_initial_core
Revises:
Create Date: 2026-12-21 16:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_core"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _install_immutability_triggers() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        for table in ("evidence_records", "audit_events"):
            op.execute(
                f"""
                CREATE TRIGGER prevent_{table}_update
                BEFORE UPDATE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is immutable and cannot be updated');
                END;
                """
            )
            op.execute(
                f"""
                CREATE TRIGGER prevent_{table}_delete
                BEFORE DELETE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is immutable and cannot be deleted');
                END;
                """
            )
    elif dialect == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION sentinel_reject_immutable_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION '% is immutable and cannot be modified or deleted', TG_TABLE_NAME;
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        for table in ("evidence_records", "audit_events"):
            op.execute(
                f"""
                CREATE TRIGGER prevent_{table}_mutation
                BEFORE UPDATE OR DELETE ON {table}
                FOR EACH ROW EXECUTE FUNCTION sentinel_reject_immutable_mutation();
                """
            )


def _drop_immutability_triggers() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        for table in ("evidence_records", "audit_events"):
            op.execute(f"DROP TRIGGER IF EXISTS prevent_{table}_update;")
            op.execute(f"DROP TRIGGER IF EXISTS prevent_{table}_delete;")
    elif dialect == "postgresql":
        for table in ("evidence_records", "audit_events"):
            op.execute(f"DROP TRIGGER IF EXISTS prevent_{table}_mutation ON {table};")
        op.execute("DROP FUNCTION IF EXISTS sentinel_reject_immutable_mutation();")


def upgrade() -> None:
    op.create_table(
        "investigations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("source_event_id", sa.String(length=36), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_investigations_status", "investigations", ["status"])
    op.create_index("ix_investigations_severity", "investigations", ["severity"])
    op.create_index("ix_investigations_source_event_id", "investigations", ["source_event_id"])

    op.create_table(
        "workflow_runs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("workflow_type", sa.String(length=64), nullable=False),
        sa.Column("current_state", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_workflow_runs_investigation_id", "workflow_runs", ["investigation_id"])
    op.create_index("ix_workflow_runs_current_state", "workflow_runs", ["current_state"])
    op.create_index("ix_workflow_runs_status", "workflow_runs", ["status"])

    op.create_table(
        "workflow_checkpoints",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "workflow_run_id",
            sa.String(length=36),
            sa.ForeignKey("workflow_runs.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False, unique=True),
        sa.Column("context_json", sa.JSON(), nullable=False),
        sa.Column("state_hash", sa.String(length=71), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("workflow_run_id", "step_index", name="uq_checkpoint_run_step"),
    )
    op.create_index(
        "ix_workflow_checkpoints_workflow_run_id",
        "workflow_checkpoints",
        ["workflow_run_id"],
    )

    op.create_table(
        "security_events",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("source_integration", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("raw_payload_hash", sa.String(length=71), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_events_investigation_id", "security_events", ["investigation_id"])
    op.create_index(
        "ix_security_events_source_integration",
        "security_events",
        ["source_integration"],
    )
    op.create_index("ix_security_events_severity", "security_events", ["severity"])
    op.create_index("ix_security_events_raw_payload_hash", "security_events", ["raw_payload_hash"])

    op.create_table(
        "evidence_records",
        sa.Column("digest", sa.String(length=71), primary_key=True),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("source_tool", sa.String(length=128), nullable=False),
        sa.Column("collected_by", sa.String(length=128), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_evidence_records_investigation_id",
        "evidence_records",
        ["investigation_id"],
    )

    op.create_table(
        "agent_findings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("agent_role", sa.String(length=128), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("finding_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_agent_findings_investigation_id", "agent_findings", ["investigation_id"])
    op.create_index("ix_agent_findings_agent_id", "agent_findings", ["agent_id"])

    op.create_table(
        "audit_events",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("event_id", sa.String(length=36), nullable=False, unique=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=True),
        sa.Column("trace_id", sa.String(length=64), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_events_event_type", "audit_events", ["event_type"])
    op.create_index("ix_audit_events_actor", "audit_events", ["actor"])
    op.create_index("ix_audit_events_investigation_id", "audit_events", ["investigation_id"])
    op.create_index(
        "ix_audit_events_inv_created",
        "audit_events",
        ["investigation_id", "created_at"],
    )

    _install_immutability_triggers()


def downgrade() -> None:
    _drop_immutability_triggers()
    op.drop_table("audit_events")
    op.drop_table("agent_findings")
    op.drop_table("evidence_records")
    op.drop_table("security_events")
    op.drop_table("workflow_checkpoints")
    op.drop_table("workflow_runs")
    op.drop_table("investigations")
