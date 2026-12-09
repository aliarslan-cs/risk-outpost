"""Deterministic gate policy over validated, independently gathered evidence."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from enum import StrEnum

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import Field

from riskoutpost.analysis.python_version_validation import _range_state, advisory_version_status
from riskoutpost.domain.models import (
    AdvisoryRange,
    DecisionReason,
    DependencyRecord,
    DomainModel,
    EvidenceSourceState,
    Finding,
    GateDecision,
    GateStatus,
    RiskAcceptance,
    RunMetadata,
    ValidationState,
)
from riskoutpost.settings import PolicyAction


class RegressionState(StrEnum):
    """Distinguish omitted, passed, failed and inconclusive regression checks."""

    NOT_REQUIRED = "not_required"
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"


class PolicyParameters(DomainModel):
    """Configure deterministic policy decisions without environment access."""

    epss_threshold: float = Field(ge=0, le=1)
    strict_unknown_evidence: bool = False
    major_version_policy: PolicyAction = PolicyAction.WARN
    test_failure_policy: PolicyAction = PolicyAction.BLOCK


class PolicyFinding(DomainModel):
    """Attach independently established remediation facts to a finding."""

    finding: Finding
    verified_fix_available: bool | None = Field(default=None, strict=True)
    remediation_accepted: bool = Field(default=False, strict=True)
    relies_on_candidate: bool = Field(default=False, strict=True)
    major_version_change: bool = Field(default=False, strict=True)
    regression: RegressionState = RegressionState.NOT_REQUIRED


def evaluate_gate(
    run: RunMetadata,
    findings: list[PolicyFinding],
    parameters: PolicyParameters,
    *,
    evidence_complete: bool,
    risk_acceptances: Sequence[RiskAcceptance] = (),
    dependency_roots: Mapping[str, Sequence[DependencyRecord]] | None = None,
) -> GateDecision:
    """Evaluate validated facts; callers must track required evidence independently."""
    status = GateStatus.PASS
    reasons: list[DecisionReason] = []
    if len({(item.finding_id, item.package) for item in risk_acceptances}) != len(risk_acceptances):
        raise ValueError("Duplicate risk acceptance selector")
    acceptances = {item.finding_id: item for item in risk_acceptances if item.finding_id}
    packages = {item.package: item for item in risk_acceptances if item.package}
    if any(item.expires < datetime.now(UTC).date() for item in risk_acceptances):
        raise ValueError("Expired risk acceptance")
    accepted: list[RiskAcceptance] = []
    complete = evidence_complete and all(
        source.state is EvidenceSourceState.AVAILABLE for source in run.evidence_sources
    )

    def report(code: str, message: str, action: GateStatus) -> None:
        """Record a reason and retain the strongest gate status."""
        nonlocal status
        reasons.append(DecisionReason(code=code, message=message))
        if action is GateStatus.BLOCK or status is GateStatus.PASS:
            status = action

    def unknown(code: str, message: str) -> None:
        """Apply the configured action for incomplete evidence."""
        nonlocal complete
        complete = False
        report(
            code,
            message,
            GateStatus.BLOCK if parameters.strict_unknown_evidence else GateStatus.WARN,
        )

    if not complete:
        inventory_error = next(
            (
                source.error
                for source in run.evidence_sources
                if source.provider == "inventory"
                and source.state is EvidenceSourceState.UNAVAILABLE
            ),
            None,
        )
        message = "Required evidence is incomplete or unavailable."
        if inventory_error:
            message += f" Inventory: {inventory_error}"
        unknown("EVIDENCE_INCOMPLETE", message)

    for item in findings:
        finding = item.finding
        matching: list[RiskAcceptance] = []
        exact = acceptances.get(finding.finding_id)
        if exact is not None:
            matching = [exact]
        elif packages:
            roots = (
                dependency_roots.get(canonicalize_name(finding.dependency.name), [])
                if dependency_roots is not None
                else ([finding.dependency] if finding.dependency.is_direct else [])
            )
            for root in roots:
                key = f"{canonicalize_name(root.name)}:{Version(root.version)}"
                acceptance = packages.get(key) if root.ecosystem == "PyPI" else None
                if acceptance is None:
                    matching = []
                    break
                matching.append(acceptance)
        active_acceptance = bool(matching)
        label = finding.finding_id
        for acceptance in matching:
            if acceptance not in accepted:
                accepted.append(acceptance)
        if active_acceptance:
            reasons.append(
                DecisionReason(
                    code="RISK_ACCEPTANCE_RECORDED",
                    message=f"{label}: accepted risk; this finding does not block the gate.",
                )
            )
        fixed, limitation = documented_fixes(finding)
        if fixed:
            report(
                "FIX_AVAILABLE",
                f"{label}: vulnerability has a documented fix: {', '.join(fixed)}.",
                GateStatus.WARN if active_acceptance else GateStatus.BLOCK,
            )
        else:
            report(
                "NO_KNOWN_FIX",
                f"{label}: vulnerability detected; "
                + (limitation or "no applicable fix is documented."),
                GateStatus.WARN,
            )
    return GateDecision(
        status=status,
        reasons=reasons,
        findings=[item.finding for item in findings],
        accepted_risks=accepted,
        run=run,
        evidence_complete=complete,
    )


def documented_fixes(finding: Finding) -> tuple[list[str], str | None]:
    """Return newer documented fixes or explain why they cannot be interpreted."""
    if not finding.advisory.fixed_versions:
        return [], None
    try:
        current = Version(finding.dependency.version)
        affected = {Version(version) for version in finding.advisory.affected_versions}
        candidates = sorted({Version(version) for version in finding.advisory.fixed_versions})
        ranges = finding.advisory.affected_ranges
        if any(not isinstance(item, AdvisoryRange) or item.type != "ECOSYSTEM" for item in ranges):
            return [], "the advisory's version ranges cannot be interpreted."
        result = []
        for candidate in candidates:
            if candidate <= current or candidate in affected:
                continue
            states = [
                _range_state(item, candidate) for item in ranges if isinstance(item, AdvisoryRange)
            ]
            if any(is_affected or not known for is_affected, _, known in states):
                continue
            result.append(str(candidate))
        return result, None
    except (InvalidVersion, ValueError):
        return [], "the advisory's fix versions or ranges cannot be interpreted."


def proposed_fix_version(findings: Sequence[Finding]) -> tuple[str | None, bool]:
    """Choose the latest supported fix boundary and report full coverage."""
    fixable = [
        (finding, versions) for finding in findings if (versions := documented_fixes(finding)[0])
    ]
    candidates = sorted(
        {Version(version) for _, versions in fixable for version in versions}, reverse=True
    )
    for candidate in candidates:
        # A boundary must be outside every fixable advisory's affected ranges.
        if all(
            (
                advisory_version_status(finding.advisory, candidate)[0] is ValidationState.VALID
                if finding.advisory.affected_ranges
                else str(candidate) in versions
            )
            for finding, versions in fixable
        ):
            return str(candidate), len(fixable) == len(findings)
    return None, False
