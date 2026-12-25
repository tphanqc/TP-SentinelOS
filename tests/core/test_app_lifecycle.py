"""Async tests for SentinelCore lifecycle, workflow startup recovery, and FastAPI health APIs."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr

from core.configuration import load_settings
from core.event_bus import DeliveryContext, Subjects
from core.orchestration import StepOutcome, WorkflowRunSnapshot, WorkflowState
from core.runtime import SentinelCore, create_app
from core.storage import AsyncUnitOfWork, build_database_manager


@pytest.mark.unit
async def test_app_lifespan_startup_health_endpoints_subscriptions_and_shutdown() -> None:
    """Verify clean FastAPI lifespan startup, /health/live, /health/ready, /version, and stop."""
    settings = load_settings(
        env="test",
        database_url=SecretStr("sqlite+aiosqlite:///:memory:"),
        in_memory_event_bus=True,
    )
    core = SentinelCore(settings=settings, auto_create_tables=True)

    received_alerts: list[str] = []

    async def on_alert(ctx: DeliveryContext) -> None:
        received_alerts.append(str(ctx.message.payload.get("alert_id")))
        await ctx.ack()

    core.register_subscription(Subjects.ALERTS_INGESTED, on_alert, durable_name="test-alerts")
    app = create_app(core=core)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Before lifespan starts, readiness is 503 degraded
        pre_ready = await client.get("/health/ready")
        assert pre_ready.status_code == 503
        assert pre_ready.json()["status"] == "degraded"

        async with app.router.lifespan_context(app):
            assert core.is_started is True

            live = await client.get("/health/live")
            assert live.status_code == 200
            assert live.json()["status"] == "alive"
            assert live.json()["started"] is True

            ready = await client.get("/health/ready")
            assert ready.status_code == 200
            body = ready.json()
            assert body["status"] == "ready"
            assert body["dependencies"]["database"]["healthy"] is True
            assert body["dependencies"]["event_bus"]["healthy"] is True

            ver = await client.get("/version")
            assert ver.status_code == 200
            vbody = ver.json()
            assert vbody["service"] == "tp-sentinelos"
            assert vbody["version"] == "0.1.0"
            assert vbody["fail_closed"] is True
            assert "database_url" not in vbody

            # Startup subscription is active and receives published events
            await core.event_bus.publish(Subjects.ALERTS_INGESTED, {"alert_id": "al-1"})
            assert received_alerts == ["al-1"]

        # After lifespan exit, SentinelCore is gracefully stopped
        assert core.is_started is False
        assert getattr(core.event_bus, "is_connected", False) is False


@pytest.mark.unit
async def test_readiness_degrades_to_503_when_dependency_is_unreachable() -> None:
    """Verify /health/ready returns 503 while /health/live stays 200 on dependency outage."""
    settings = load_settings(
        env="test",
        database_url=SecretStr("sqlite+aiosqlite:///:memory:"),
        in_memory_event_bus=True,
    )
    core = SentinelCore(settings=settings, auto_create_tables=True)
    opa_up = True

    async def probe_opa() -> bool:
        if not opa_up:
            raise ConnectionError("OPA connection refused")
        return True

    core.register_health_probe("opa", probe_opa)
    app = create_app(core=core)

    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://testserver") as client,
    ):
        ok_resp = await client.get("/health/ready")
        assert ok_resp.status_code == 200
        assert ok_resp.json()["dependencies"]["opa"]["healthy"] is True

        # Simulate OPA outage -> readiness returns 503 degraded, liveness remains 200
        opa_up = False
        degraded_resp = await client.get("/health/ready")
        assert degraded_resp.status_code == 503
        degraded_json = degraded_resp.json()
        assert degraded_json["status"] == "degraded"
        assert degraded_json["dependencies"]["opa"]["healthy"] is False
        assert "ConnectionError" in degraded_json["dependencies"]["opa"]["detail"]

        live_resp = await client.get("/health/live")
        assert live_resp.status_code == 200

        # Simulate EventBus disconnect -> readiness flags event_bus unhealthy
        opa_up = True
        await core.event_bus.close()
        bus_down = await client.get("/health/ready")
        assert bus_down.status_code == 503
        assert bus_down.json()["dependencies"]["event_bus"]["healthy"] is False


@pytest.mark.unit
async def test_startup_recovers_incomplete_workflows_across_restarts(tmp_path: Path) -> None:
    """Verify SentinelCore.start() automatically resumes interrupted durable workflows."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'lifecycle_recovery.db'}"
    inv_id = uuid4()

    # Pre-seed an interrupted workflow in RISK_ASSESSING state
    seed_db = build_database_manager(db_url)
    await seed_db.create_all()
    try:
        async with AsyncUnitOfWork(seed_db) as uow:
            await uow.investigations.create(
                investigation_id=inv_id,
                title="Interrupted alert investigation",
                severity="low",
            )
        seed_core = SentinelCore(
            settings=load_settings(
                env="test",
                database_url=SecretStr(db_url),
                in_memory_event_bus=True,
            ),
            db=seed_db,
            recover_workflows_on_startup=False,
        )
        run = await seed_core.workflow_engine.start_workflow(investigation_id=inv_id)
        await seed_core.checkpoint_store.save_checkpoint(
            workflow_run_id=run.workflow_run_id,
            step_index=1,
            state=WorkflowState.RISK_ASSESSING,
            idempotency_key=f"{run.workflow_run_id}:step:1:RISK_ASSESSING",
            context={"triaged": True},
        )
        run_id = run.workflow_run_id
    finally:
        await seed_db.dispose()

    # Boot fresh SentinelCore instance with recovery enabled
    boot_core = SentinelCore(
        settings=load_settings(
            env="test",
            database_url=SecretStr(db_url),
            in_memory_event_bus=True,
        ),
        recover_workflows_on_startup=True,
    )

    async def complete_benign(_snap: WorkflowRunSnapshot) -> StepOutcome:
        return StepOutcome(WorkflowState.COMPLETED, {"verdict": "benign"})

    boot_core.workflow_engine.register_handler(WorkflowState.RISK_ASSESSING, complete_benign)

    app = create_app(core=boot_core)
    async with app.router.lifespan_context(app):
        assert boot_core.recovered_workflows_count == 1
        snap = await boot_core.checkpoint_store.get_run_snapshot(run_id)
        assert snap is not None
        assert snap.current_state == WorkflowState.COMPLETED
        assert snap.context["verdict"] == "benign"
