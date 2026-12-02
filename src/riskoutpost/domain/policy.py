"""Deterministic gate policy over validated, independently gathered evidence."""

from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import Field

from riskoutpost.domain.models import (
    DecisionReason,
    DomainModel,
    EvidenceSourceState,
    Finding,
    GateDecision,
    GateStatus,
    ReachabilityState,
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
    reachability_incomplete_only: bool = False,
) -> GateDecision:
    """Evaluate validated facts; callers must track required evidence independently."""
    status = GateStatus.PASS
    reasons: list[DecisionReason] = []
    acceptances = {item.finding_id: item for item in risk_acceptances}
    if len(acceptances) != len(risk_acceptances):
        raise ValueError("Duplicate risk acceptance for a finding")
    if any(item.expires < datetime.now(UTC).date() for item in risk_acceptances):
        raise ValueError("Expired risk acceptance")
    active_acceptance: RiskAcceptance | None = None
    accepted: list[RiskAcceptance] = []
    complete = evidence_complete and all(
        source.state is EvidenceSourceState.AVAILABLE for source in run.evidence_sources
    )
    if reachability_incomplete_only and any(
        source.provider != "reachability" and source.state is not EvidenceSourceState.AVAILABLE
        for source in run.evidence_sources
    ):
        raise ValueError("Non-reachability evidence is also incomplete")

    def report(code: str, message: str, action: GateStatus) -> None:
        nonlocal status
        # Exceptions only downgrade finding-specific vulnerability decisions, not failures.
        if active_acceptance and code in {
            "REACHABLE_VULNERABILITY",
            "REACHABLE_KEV",
            "REACHABLE_HIGH_EPSS",
            "REACHABLE_FIX_AVAILABLE",
            "REACHABILITY_UNKNOWN",
            "NOT_REACHABLE_IN_SCOPE",
        }:
            action = GateStatus.WARN
            if active_acceptance not in accepted:
                accepted.append(active_acceptance)
                reasons.append(
                    DecisionReason(
                        code="RISK_ACCEPTED",
                        message=(
                            f"{active_acceptance.finding_id}: accepted until "
                            f"{active_acceptance.expires.isoformat()}: {active_acceptance.reason}"
                        ),
                    )
                )
        reasons.append(DecisionReason(code=code, message=message))
        if action is GateStatus.BLOCK or status is GateStatus.PASS:
            status = action

    def unknown(code: str, message: str) -> None:
        nonlocal complete
        complete = False
        report(
            code,
            message,
            GateStatus.BLOCK if parameters.strict_unknown_evidence else GateStatus.WARN,
        )

    if not complete:
        if reachability_incomplete_only:
            report(
                "EVIDENCE_INCOMPLETE",
                "Reachability evidence is incomplete or unavailable.",
                GateStatus.WARN,
            )
        else:
            inventory_error = next(
                (
                    source.error for source in run.evidence_sources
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
        active_acceptance = acceptances.get(finding.finding_id)
        if finding.reachability.commit_sha != run.commit_sha:
            raise ValueError("Finding reachability commit differs from run commit")
        label = finding.finding_id
        reachability = finding.reachability.state
        if reachability is ReachabilityState.UNKNOWN:
            complete = False
            report(
                "REACHABILITY_UNKNOWN",
                f"{label}: vulnerability detected; cannot determine reachability. "
                f"Reason: {finding.reachability.unknown_reason}",
                GateStatus.WARN,
            )
        elif reachability is ReachabilityState.NOT_FOUND_IN_SCOPE:
            report("NOT_REACHABLE_IN_SCOPE", f"{label}: no path found in scope.", GateStatus.WARN)
        else:
            report(
                "REACHABLE_VULNERABILITY",
                f"{label}: a vulnerable location is reachable.",
                GateStatus.BLOCK,
            )
            if finding.kev is not None and finding.kev.listed:
                report("REACHABLE_KEV", f"{label}: reachable and listed in KEV.", GateStatus.BLOCK)
            if finding.epss is not None and finding.epss.score > parameters.epss_threshold:
                report(
                    "REACHABLE_HIGH_EPSS",
                    f"{label}: reachable and above EPSS threshold.",
                    GateStatus.BLOCK,
                )
            if item.verified_fix_available is None:
                unknown("FIX_AVAILABILITY_UNKNOWN", f"{label}: fix availability is unknown.")
            elif item.verified_fix_available and not item.remediation_accepted:
                report(
                    "REACHABLE_FIX_AVAILABLE",
                    f"{label}: verified fix is not accepted.",
                    GateStatus.BLOCK,
                )
        if finding.kev is None:
            unknown("KEV_UNKNOWN", f"{label}: KEV evidence is missing.")
        if finding.epss is None:
            unknown("EPSS_UNKNOWN", f"{label}: EPSS evidence is missing.")
        candidate = finding.candidate_fix
        if item.relies_on_candidate:
            if candidate is not None and ValidationState.INVALID in (
                candidate.registry_status,
                candidate.advisory_status,
            ):
                report(
                    "CANDIDATE_INVALID",
                    f"{label}: relied-on candidate is invalid.",
                    GateStatus.BLOCK,
                )
            elif candidate is None or ValidationState.UNKNOWN in (
                candidate.registry_status,
                candidate.advisory_status,
            ):
                unknown("CANDIDATE_UNKNOWN", f"{label}: candidate validation is incomplete.")
        elif candidate is not None and ValidationState.INVALID in (
            candidate.registry_status,
            candidate.advisory_status,
        ):
            report("CANDIDATE_INVALID", f"{label}: candidate is invalid.", GateStatus.WARN)
        if item.remediation_accepted and (
            candidate is None
            or candidate.registry_status is not ValidationState.VALID
            or candidate.advisory_status is not ValidationState.VALID
        ):
            raise ValueError("Accepted remediation requires a validated candidate")
        if item.major_version_change:
            action = (
                GateStatus.BLOCK
                if parameters.major_version_policy is PolicyAction.BLOCK
                else GateStatus.WARN
            )
            report("MAJOR_VERSION_CHANGE", f"{label}: major version change.", action)
        if item.regression is RegressionState.FAILED:
            action = (
                GateStatus.BLOCK
                if parameters.test_failure_policy is PolicyAction.BLOCK
                else GateStatus.WARN
            )
            report("REGRESSION_FAILED", f"{label}: regression tests failed.", action)
        elif item.regression is RegressionState.UNKNOWN:
            unknown("REGRESSION_UNKNOWN", f"{label}: regression result is unknown.")
    return GateDecision(
        status=status,
        reasons=reasons,
        findings=[item.finding for item in findings],
        accepted_risks=accepted,
        run=run,
        evidence_complete=complete,
    )
