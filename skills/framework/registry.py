"""Versioned Skill Registry supporting SemVer compatibility, upgrades, downgrades, and audit.

Satisfies all §5.3 Skill Registry requirements:
- Versioning & SemVer dependency management
- Ed25519 digital signatures & SHA-256 package provenance
- Strict permission declarations & static AST security scanning
- Platform & sibling-skill compatibility validation
- Automated install-time sandboxed test-suite gating (`evaluation.required`)
- Atomic installation, safe upgrade/downgrade switching, clean removal, and AuditLedger trail
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from core.configuration.settings import EnvironmentProfile
from core.schemas.actions import ActionMode
from core.schemas.evidence import ensure_utc_datetime
from security.audit.ledger import AuditEventType, AuditLedger
from skills.framework.installer import (
    SkillEvaluationFailedError,
    SkillEvaluationReport,
    SkillPackageInstaller,
    SkillSecurityRejectedError,
)
from skills.framework.manifest import (
    SemVer,
    SkillCategory,
    SkillManifest,
    check_dependency_compatibility,
    load_skill_manifest,
)
from skills.framework.scanner import SkillScanReport, SkillStaticScanner
from skills.framework.signing import (
    MANIFEST_FILENAME,
    ProvenanceVerificationResult,
    TrustedPublisherKeyring,
)


class SkillRegistryError(RuntimeError):
    """Base error raised for SkillRegistry lifecycle and state violations."""


class SkillCompatibilityError(SkillRegistryError):
    """Raised on platform version mismatch, dependency conflict, or active-dependent removal."""


class SkillNotFoundError(SkillRegistryError):
    """Raised when a requested skill name or version is not registered."""


class InstalledSkillRecord(BaseModel):
    """Immutable metadata record for an installed version of a security skill."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    manifest: SkillManifest
    install_path: Path
    provenance: ProvenanceVerificationResult
    scan_report: SkillScanReport
    evaluation_report: SkillEvaluationReport
    installed_at: datetime
    active: bool = True


class SkillRegistry:
    """Manages versioned security skill installation, upgrades, downgrades, and discovery."""

    def __init__(
        self,
        *,
        keyring: TrustedPublisherKeyring,
        env: EnvironmentProfile = "prod",
        platform_version: str = "0.1.0",
        install_root: Path | None = None,
        audit_ledger: AuditLedger | None = None,
        require_signature: bool | None = None,
        scanner: SkillStaticScanner | None = None,
        python_executable: str | None = None,
    ) -> None:
        SemVer.parse(platform_version)
        self._platform_version = platform_version
        self._env = env
        self._audit_ledger = audit_ledger
        self._installer = SkillPackageInstaller(
            keyring=keyring,
            env=env,
            install_root=install_root,
            require_signature=require_signature,
            scanner=scanner,
            python_executable=python_executable,
        )
        self._versions: dict[str, dict[str, InstalledSkillRecord]] = {}
        self._active_version: dict[str, str] = {}
        self._lock = asyncio.Lock()

    @property
    def platform_version(self) -> str:
        """Return the current TP-SentinelOS platform SemVer used for compatibility checks."""
        return self._platform_version

    def _active_versions_map(self, *, exclude: str | None = None) -> dict[str, str]:
        return {
            name: ver
            for name, ver in self._active_version.items()
            if name != exclude
        }

    def _find_dependent_conflicts(
        self,
        target_name: str,
        proposed_version: str | None,
    ) -> list[str]:
        """Verify all currently active sibling skills remain compatible with `proposed_version`."""
        conflicts: list[str] = []
        parsed_new = SemVer.parse(proposed_version) if proposed_version is not None else None
        for skill_name, active_ver in sorted(self._active_version.items()):
            if skill_name == target_name:
                continue
            record = self._versions[skill_name][active_ver]
            for dep in record.manifest.dependencies.skills:
                if dep.name != target_name:
                    continue
                if parsed_new is None:
                    conflicts.append(
                        f"Active skill '{skill_name}@{active_ver}' depends on "
                        f"'{target_name}' ({dep.version})"
                    )
                elif not parsed_new.satisfies(dep.version):
                    conflicts.append(
                        f"Active skill '{skill_name}@{active_ver}' requires "
                        f"'{target_name}' ({dep.version}), incompatible with {proposed_version}"
                    )
        return conflicts

    async def _audit(
        self,
        *,
        event_type: AuditEventType,
        actor: str,
        trace_id: str,
        decision: str,
        details: dict[str, object],
    ) -> None:
        if self._audit_ledger is None:
            return
        await self._audit_ledger.append(
            event_type=event_type,
            actor=actor,
            trace_id=trace_id,
            decision=decision,
            details=details,
        )

    def _load_manifest_sync(self, source_dir: Path) -> SkillManifest:
        manifest_path = source_dir / MANIFEST_FILENAME
        if not manifest_path.exists():
            msg = f"Skill package missing {MANIFEST_FILENAME}: {source_dir}"
            raise SkillSecurityRejectedError(msg)
        return load_skill_manifest(manifest_path)

    async def install(
        self,
        source_dir: Path,
        *,
        activate: bool = True,
        actor: str = "system:skill_registry",
        trace_id: str = "unknown",
        now: datetime | None = None,
    ) -> InstalledSkillRecord:
        """Atomically verify, evaluate, and install a versioned security skill package."""
        async with self._lock:
            try:
                manifest = await asyncio.to_thread(self._load_manifest_sync, source_dir)
            except Exception as exc:
                await self._audit(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=actor,
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "skill.install",
                        "source_dir": str(source_dir),
                        "reason": str(exc),
                    },
                )
                raise

            existing_versions = self._versions.get(manifest.name, {})
            if manifest.version in existing_versions:
                msg = f"Skill '{manifest.name}@{manifest.version}' is already installed"
                await self._audit(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=actor,
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "skill.install",
                        "skill": manifest.name,
                        "version": manifest.version,
                        "reason": msg,
                    },
                )
                raise SkillCompatibilityError(msg)

            # Check platform & sibling dependency compatibility
            compat_errors = check_dependency_compatibility(
                manifest,
                platform_version=self._platform_version,
                installed_skills=self._active_versions_map(exclude=manifest.name),
            )
            if activate:
                compat_errors.extend(
                    self._find_dependent_conflicts(manifest.name, manifest.version)
                )
            if compat_errors:
                reason = "; ".join(compat_errors)
                await self._audit(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=actor,
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "skill.install",
                        "skill": manifest.name,
                        "version": manifest.version,
                        "reason": reason,
                    },
                )
                raise SkillCompatibilityError(reason)

            # Verify provenance, static AST scan, sandboxed evaluation gate, and atomic stage
            try:
                artifact = await self._installer.install_package(source_dir)
            except (SkillSecurityRejectedError, SkillEvaluationFailedError) as exc:
                event_type = (
                    AuditEventType.POLICY_VIOLATION_ATTEMPT
                    if isinstance(exc, SkillSecurityRejectedError)
                    else AuditEventType.ACTION_DENIED
                )
                await self._audit(
                    event_type=event_type,
                    actor=actor,
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "skill.install",
                        "skill": manifest.name,
                        "version": manifest.version,
                        "reason": str(exc),
                    },
                )
                raise

            ts = ensure_utc_datetime(now or datetime.now(UTC))
            should_activate = activate or manifest.name not in self._active_version
            bucket = self._versions.setdefault(manifest.name, {})

            if should_activate and manifest.name in self._active_version:
                prev_ver = self._active_version[manifest.name]
                bucket[prev_ver] = bucket[prev_ver].model_copy(update={"active": False})

            record = InstalledSkillRecord(
                manifest=artifact.manifest,
                install_path=artifact.install_path,
                provenance=artifact.provenance,
                scan_report=artifact.scan_report,
                evaluation_report=artifact.evaluation_report,
                installed_at=ts,
                active=should_activate,
            )
            bucket[manifest.version] = record
            if should_activate:
                self._active_version[manifest.name] = manifest.version

            await self._audit(
                event_type=AuditEventType.EXECUTION_COMPLETED,
                actor=actor,
                trace_id=trace_id,
                decision="allow",
                details={
                    "action": "skill.install",
                    "skill": manifest.name,
                    "version": manifest.version,
                    "active": should_activate,
                    "signed": artifact.provenance.signed,
                    "publisher_key_id": artifact.provenance.key_id,
                    "tests_run": artifact.evaluation_report.tests_run,
                },
            )
            return record

    async def switch_version(
        self,
        name: str,
        version: str,
        *,
        actor: str = "system:skill_registry",
        trace_id: str = "unknown",
    ) -> InstalledSkillRecord:
        """Atomically upgrade or downgrade the active version of an installed skill."""
        async with self._lock:
            bucket = self._versions.get(name)
            if not bucket or version not in bucket:
                msg = f"Skill version '{name}@{version}' is not installed"
                raise SkillNotFoundError(msg)

            target = bucket[version]
            compat_errors = check_dependency_compatibility(
                target.manifest,
                platform_version=self._platform_version,
                installed_skills=self._active_versions_map(exclude=name),
            )
            compat_errors.extend(self._find_dependent_conflicts(name, version))
            if compat_errors:
                reason = "; ".join(compat_errors)
                await self._audit(
                    event_type=AuditEventType.ACTION_DENIED,
                    actor=actor,
                    trace_id=trace_id,
                    decision="deny",
                    details={
                        "action": "skill.switch_version",
                        "skill": name,
                        "target_version": version,
                        "reason": reason,
                    },
                )
                raise SkillCompatibilityError(reason)

            prev_ver = self._active_version.get(name)
            if prev_ver is not None and prev_ver in bucket:
                bucket[prev_ver] = bucket[prev_ver].model_copy(update={"active": False})

            activated = target.model_copy(update={"active": True})
            bucket[version] = activated
            self._active_version[name] = version

            await self._audit(
                event_type=AuditEventType.EXECUTION_COMPLETED,
                actor=actor,
                trace_id=trace_id,
                decision="allow",
                details={
                    "action": "skill.switch_version",
                    "skill": name,
                    "previous_version": prev_ver,
                    "active_version": version,
                },
            )
            return activated

    async def uninstall(
        self,
        name: str,
        *,
        version: str | None = None,
        force: bool = False,
        actor: str = "system:skill_registry",
        trace_id: str = "unknown",
    ) -> None:
        """Cleanly uninstall a specific version or all versions of a skill."""
        async with self._lock:
            bucket = self._versions.get(name)
            if not bucket:
                msg = f"Skill '{name}' is not installed"
                raise SkillNotFoundError(msg)

            if version is not None and version not in bucket:
                msg = f"Skill version '{name}@{version}' is not installed"
                raise SkillNotFoundError(msg)

            versions_to_remove = [version] if version is not None else sorted(bucket.keys())
            remaining_versions = sorted(
                (v for v in bucket if v not in versions_to_remove),
                key=SemVer.parse,
            )

            # Determine fallback active version if active version is being removed
            fallback_version: str | None = None
            removing_active = self._active_version.get(name) in versions_to_remove
            if removing_active and remaining_versions:
                fallback_version = remaining_versions[-1]

            if not force and (not remaining_versions or removing_active):
                conflicts = self._find_dependent_conflicts(name, fallback_version)
                if conflicts:
                    reason = "; ".join(conflicts)
                    await self._audit(
                        event_type=AuditEventType.ACTION_DENIED,
                        actor=actor,
                        trace_id=trace_id,
                        decision="deny",
                        details={
                            "action": "skill.uninstall",
                            "skill": name,
                            "versions": versions_to_remove,
                            "reason": reason,
                        },
                    )
                    raise SkillCompatibilityError(reason)

            for ver in versions_to_remove:
                removed_rec = bucket.pop(ver)
                await self._installer.remove_installed_path(removed_rec.install_path)

            if not bucket:
                self._versions.pop(name, None)
                self._active_version.pop(name, None)
            elif removing_active and fallback_version is not None:
                bucket[fallback_version] = bucket[fallback_version].model_copy(
                    update={"active": True}
                )
                self._active_version[name] = fallback_version

            await self._audit(
                event_type=AuditEventType.EXECUTION_COMPLETED,
                actor=actor,
                trace_id=trace_id,
                decision="allow",
                details={
                    "action": "skill.uninstall",
                    "skill": name,
                    "removed_versions": versions_to_remove,
                    "fallback_active_version": self._active_version.get(name),
                },
            )

    def get(self, name: str, version: str | None = None) -> InstalledSkillRecord | None:
        """Return the active (or specifically requested) `InstalledSkillRecord`."""
        bucket = self._versions.get(name)
        if not bucket:
            return None
        target_ver = version if version is not None else self._active_version.get(name)
        if target_ver is None:
            return None
        return bucket.get(target_ver)

    def list_versions(self, name: str) -> list[str]:
        """Return all installed versions of `name`, sorted by ascending SemVer."""
        bucket = self._versions.get(name)
        if not bucket:
            return []
        return sorted(bucket.keys(), key=SemVer.parse)

    def list_active(self) -> list[InstalledSkillRecord]:
        """Return all currently active installed skills sorted by skill name."""
        return [
            self._versions[name][ver]
            for name, ver in sorted(self._active_version.items())
        ]

    def discover(
        self,
        *,
        category: SkillCategory | None = None,
        permission: str | None = None,
        mode: ActionMode | None = None,
    ) -> list[InstalledSkillRecord]:
        """Discover active skills optionally filtered by category, permission, or execution mode."""
        results: list[InstalledSkillRecord] = []
        perm_norm = permission.strip().lower() if permission is not None else None
        for record in self.list_active():
            if category is not None and record.manifest.category != category:
                continue
            if mode is not None and record.manifest.execution.mode != mode:
                continue
            if perm_norm is not None and perm_norm not in record.manifest.permissions:
                continue
            results.append(record)
        return results
