"""Validate proposed PyPI versions against registry and advisory evidence."""

from packaging.version import InvalidVersion, Version

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    CandidateFix,
    DependencyRecord,
    ValidationState,
)
from riskoutpost.domain.ports import CandidateVersionValidator, PackageRegistry
from riskoutpost.intelligence.pypi import PyPIError


def _range_state(item: AdvisoryRange, target: Version) -> tuple[bool, bool, bool]:
    """Return affected, fixed, and whether the range covers the target."""
    if item.type != "ECOSYSTEM":
        raise ValueError("Unsupported advisory range type")
    active = False
    affected = False
    fixed = False
    known = True
    previous: Version | None = None
    for index, event in enumerate(item.events):
        unbounded = event.kind == "introduced" and event.version == "0"
        if unbounded and index != 0:
            raise ValueError("Unbounded introduction must be first")
        boundary = Version("0") if unbounded else Version(event.version)
        if previous is not None and boundary <= previous:
            raise ValueError("Advisory boundaries are not strictly ordered")
        previous = boundary
        if event.kind == "introduced":
            if active:
                raise ValueError("Repeated introduced boundary")
            active = True
            if unbounded or target >= boundary:
                affected = True
                fixed = False
        else:
            if not active:
                raise ValueError("Closing boundary without introduction")
            active = False
            if event.kind == "fixed":
                if target >= boundary:
                    affected = False
                    fixed = True
            elif event.kind == "last_affected":
                if target > boundary:
                    affected = False
                    fixed = False
            else:
                if target >= boundary:
                    affected = False
                    fixed = False
                    known = False
    return affected, fixed, known


def advisory_version_status(
    advisory: AdvisoryEvidence, target: Version
) -> tuple[ValidationState, str | None]:
    """Assess a target version against structured advisory ranges."""
    try:
        explicit = [Version(value) for value in advisory.affected_versions]
        ranges = []
        for item in advisory.affected_ranges:
            if not isinstance(item, AdvisoryRange):
                raise ValueError("Unstructured advisory range")
            ranges.append(_range_state(item, target))
        if target in explicit or any(affected for affected, _, _ in ranges):
            return ValidationState.INVALID, "VERSION_AFFECTED"
        if ranges and all(known for _, _, known in ranges) and any(fixed for _, fixed, _ in ranges):
            return ValidationState.VALID, None
        return ValidationState.UNKNOWN, "FIXED_RANGE_UNKNOWN"
    except (InvalidVersion, ValueError):
        return ValidationState.UNKNOWN, "ADVISORY_RANGE_UNSUPPORTED"


class PyPICandidateVersionValidator(CandidateVersionValidator):
    """Check PEP 440 versions using injected registry and advisory evidence."""

    def __init__(self, registry: PackageRegistry) -> None:
        self._registry = registry

    def validate(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence, target_version: str
    ) -> CandidateFix:
        """Return independent registry and advisory states with stable reason codes."""
        reasons: list[str] = []
        registry_status = ValidationState.UNKNOWN
        advisory_status = ValidationState.UNKNOWN
        registry_evidence = None
        if not target_version.strip():
            raise ValueError("Target version must not be empty")
        if dependency.ecosystem != "PyPI":
            return CandidateFix(
                target_version=target_version, reason_codes=["UNSUPPORTED_ECOSYSTEM"]
            )
        try:
            target = Version(target_version)
        except InvalidVersion:
            return CandidateFix(
                target_version=target_version,
                registry_status=ValidationState.INVALID,
                advisory_status=ValidationState.INVALID,
                reason_codes=["INVALID_TARGET_VERSION"],
            )
        try:
            evidence = self._registry.check_version(dependency, target_version)
            registry_evidence = evidence.provenance
            if evidence.exists:
                registry_status = ValidationState.VALID
            else:
                registry_status = ValidationState.INVALID
                reasons.append("VERSION_NOT_FOUND")
        except (PyPIError, TimeoutError, OSError):
            reasons.append("REGISTRY_UNAVAILABLE")
        try:
            installed = Version(dependency.version)
        except InvalidVersion:
            reasons.append("INVALID_INSTALLED_VERSION")
            return CandidateFix(
                target_version=target_version,
                registry_status=registry_status,
                advisory_status=advisory_status,
                registry_evidence=registry_evidence,
                reason_codes=reasons,
            )
        if target <= installed:
            advisory_status = ValidationState.INVALID
            reasons.append("NOT_NEWER")
        else:
            advisory_status, reason = advisory_version_status(advisory, target)
            if reason is not None:
                reasons.append(reason)
        return CandidateFix(
            target_version=target_version,
            registry_status=registry_status,
            advisory_status=advisory_status,
            registry_evidence=registry_evidence,
            advisory_evidence=advisory.provenance,
            reason_codes=reasons,
        )
