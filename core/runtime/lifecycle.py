"""SentinelCore runtime container and async startup/shutdown lifecycle manager."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from core.agent_registry import AgentRegistry
from core.configuration import (
    SentinelSettings,
    TelemetryRuntime,
    configure_logging,
    configure_telemetry,
    get_logger,
    load_settings,
)
from core.event_bus import (
    EventBus,
    InMemoryEventBus,
    MessageHandler,
    NatsJetStreamEventBus,
    SubscriptionHandle,
)
from core.models import ModelRouter
from core.orchestration import CheckpointStore, DurableWorkflowEngine
from core.storage import AssetInventory, DatabaseManager, EvidenceStore, build_database_manager

HealthProbe = Callable[[], Awaitable[bool]]


class DependencyHealth(BaseModel):
    """Health probe result for an individual backing service."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    healthy: bool
    detail: str = "ok"


class ReadinessReport(BaseModel):
    """Aggregated readiness report across all platform dependencies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ready: bool
    started: bool
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    dependencies: dict[str, DependencyHealth] = Field(default_factory=dict)


class SentinelCore:
    """Central runtime wiring configuration, storage, EventBus, ModelRouter, and workflows."""

    def __init__(
        self,
        settings: SentinelSettings | None = None,
        *,
        db: DatabaseManager | None = None,
        event_bus: EventBus | None = None,
        model_router: ModelRouter | None = None,
        agent_registry: AgentRegistry | None = None,
        evidence_store: EvidenceStore | None = None,
        asset_inventory: AssetInventory | None = None,
        telemetry: TelemetryRuntime | None = None,
        auto_create_tables: bool = False,
        recover_workflows_on_startup: bool = True,
    ) -> None:
        self.settings = settings or load_settings()
        self.db = db or build_database_manager(self.settings.database_url.get_secret_value())
        if event_bus is not None:
            self.event_bus: EventBus = event_bus
        elif self.settings.in_memory_event_bus or self.settings.env == "test":
            self.event_bus = InMemoryEventBus()
        else:
            self.event_bus = NatsJetStreamEventBus(nats_url=self.settings.nats_url)

        self.model_router = model_router or ModelRouter()
        self.agent_registry = agent_registry or AgentRegistry()
        self.evidence_store = evidence_store or EvidenceStore()
        self.asset_inventory = asset_inventory or AssetInventory()
        self.checkpoint_store = CheckpointStore(self.db)
        self.workflow_engine = DurableWorkflowEngine(
            self.checkpoint_store,
            event_bus=self.event_bus,
        )
        self.telemetry = telemetry or configure_telemetry(self.settings)

        self._auto_create_tables = auto_create_tables
        self._recover_workflows_on_startup = recover_workflows_on_startup
        self._startup_subscriptions: list[tuple[str, MessageHandler, str | None]] = []
        self._active_subscriptions: list[SubscriptionHandle] = []
        self._health_probes: dict[str, HealthProbe] = {}

        self._started = False
        self._started_at: datetime | None = None
        self._recovered_workflows_count = 0
        self._logger = get_logger("core.runtime.lifecycle")

    @property
    def is_started(self) -> bool:
        return self._started

    @property
    def started_at(self) -> datetime | None:
        return self._started_at

    @property
    def recovered_workflows_count(self) -> int:
        return self._recovered_workflows_count

    def register_subscription(
        self,
        subject_pattern: str,
        handler: MessageHandler,
        *,
        durable_name: str | None = None,
    ) -> None:
        """Queue an event bus subscription to be activated cleanly on `start()`."""
        self._startup_subscriptions.append((subject_pattern, handler, durable_name))

    def register_health_probe(self, name: str, probe: HealthProbe) -> None:
        """Register an async dependency readiness probe (e.g., OPA, Redis)."""
        self._health_probes[name] = probe

    async def start(self) -> None:
        """Initialize logging, DB, EventBus subscriptions, and incomplete workflow recovery."""
        if self._started:
            return

        configure_logging(self.settings.log_level)
        if self._auto_create_tables:
            await self.db.create_all()

        await self.event_bus.connect()
        for pattern, handler, durable in self._startup_subscriptions:
            sub = await self.event_bus.subscribe(pattern, handler, durable_name=durable)
            self._active_subscriptions.append(sub)

        if self._recover_workflows_on_startup:
            resumed = await self.workflow_engine.resume_incomplete_workflows()
            self._recovered_workflows_count = len(resumed)

        self._started = True
        self._started_at = datetime.now(UTC)
        self._logger.info(
            "SentinelCore started",
            extra={
                "env": self.settings.env,
                "recovered_workflows": self._recovered_workflows_count,
            },
        )

    async def stop(self) -> None:
        """Gracefully drain subscriptions, close EventBus, dispose DB pools, and flush OTel."""
        if not self._started and not self._active_subscriptions:
            return

        self._started = False
        for sub in list(self._active_subscriptions):
            await sub.unsubscribe()
        self._active_subscriptions.clear()

        await self.event_bus.close()
        await self.db.dispose()
        self.telemetry.shutdown()
        self._logger.info("SentinelCore stopped cleanly")

    async def check_readiness(self) -> ReadinessReport:
        """Probe database, event bus, and any registered dependency health checks."""
        deps: dict[str, DependencyHealth] = {}

        # 1. Database connectivity
        try:
            db_ok = await self.db.healthcheck()
            deps["database"] = DependencyHealth(
                name="database",
                healthy=db_ok,
                detail="ok" if db_ok else "healthcheck returned false",
            )
        except Exception as exc:
            deps["database"] = DependencyHealth(
                name="database",
                healthy=False,
                detail=f"{type(exc).__name__}: {exc}",
            )

        # 2. Event bus connectivity
        bus_ok = getattr(self.event_bus, "is_connected", self._started)
        deps["event_bus"] = DependencyHealth(
            name="event_bus",
            healthy=bool(bus_ok),
            detail="ok" if bus_ok else "event bus disconnected",
        )

        # 3. Custom registered probes (e.g., OPA, Redis)
        for name, probe in self._health_probes.items():
            try:
                ok = await probe()
                deps[name] = DependencyHealth(
                    name=name,
                    healthy=bool(ok),
                    detail="ok" if ok else "probe reported unhealthy",
                )
            except Exception as exc:
                deps[name] = DependencyHealth(
                    name=name,
                    healthy=False,
                    detail=f"{type(exc).__name__}: {exc}",
                )

        all_healthy = self._started and all(d.healthy for d in deps.values())
        return ReadinessReport(
            ready=all_healthy,
            started=self._started,
            dependencies=deps,
        )
