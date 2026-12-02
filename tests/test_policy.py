"""Verify deterministic gate decisions independently of agent output."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CallSite,
    CandidateFix,
    DependencyRecord,
    EpssEvidence,
    EvidenceProvenance,
    EvidenceSourceState,
    EvidenceSourceStatus,
    Finding,
    GateStatus,
    KevEvidence,
    ReachabilityEvidence,
    ReachabilityState,
    RiskAcceptance,
    RunMetadata,
    ValidationState,
)
from riskoutpost.domain.policy import (
    PolicyFinding,
    PolicyParameters,
    RegressionState,
    evaluate_gate,
)
from riskoutpost.settings import PolicyAction

PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=datetime(2026, 1, 1, tzinfo=UTC))
RUN = RunMetadata(
    run_id=uuid4(),
    repository="example",
    commit_sha="a" * 40,
    started_at=datetime(2026, 1, 1, tzinfo=UTC),
    policy_version="1",
    analyzer_version="1",
)
PARAMETERS = PolicyParameters(epss_threshold=0.1)


def finding(
    state: ReachabilityState = ReachabilityState.REACHABLE,
    *,
    kev: bool = False,
    epss: float = 0.1,
) -> Finding:
    return Finding(
        finding_id="one",
        dependency=DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True),
        advisory=AdvisoryEvidence(
            advisory_id="TEST", affected_versions=["1"], provenance=PROVENANCE
        ),
        kev=KevEvidence(listed=kev, provenance=PROVENANCE),
        epss=EpssEvidence(score=epss, provenance=PROVENANCE),
        reachability=ReachabilityEvidence(
            state=state,
            analysis_scope="fixture",
            analyzer="fixture",
            analyzer_version="1",
            commit_sha=RUN.commit_sha,
            call_sites=[CallSite(path="app.py")] if state is ReachabilityState.REACHABLE else [],
            unknown_reason="incomplete" if state is ReachabilityState.UNKNOWN else None,
        ),
    )


@pytest.mark.parametrize(("kev", "epss"), [(True, 0), (False, 0.1001)])
def test_reachable_kev_or_above_threshold_blocks(kev: bool, epss: float) -> None:
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(kev=kev, epss=epss), verified_fix_available=False)],
        PARAMETERS,
        evidence_complete=True,
    )
    assert result.status is GateStatus.BLOCK
    assert result.evidence_complete


def test_threshold_and_non_reachable_cases() -> None:
    """Any reachable vulnerability blocks, even below the EPSS threshold."""
    below = PolicyFinding(finding=finding(), verified_fix_available=False)
    safe = PolicyFinding(finding=finding(ReachabilityState.NOT_FOUND_IN_SCOPE))
    result = evaluate_gate(RUN, [below], PARAMETERS, evidence_complete=True)
    assert result.status is GateStatus.BLOCK
    assert "REACHABLE_VULNERABILITY" in {reason.code for reason in result.reasons}
    assert evaluate_gate(RUN, [safe], PARAMETERS, evidence_complete=True).status is GateStatus.WARN


@pytest.mark.parametrize("strict", [False, True])
def test_unknown_reachability_warns_even_when_other_unknowns_are_strict(strict: bool) -> None:
    """Unknown vulnerability reachability is a warning under either policy."""
    parameters = PARAMETERS.model_copy(update={"strict_unknown_evidence": strict})
    item = PolicyFinding(finding=finding(ReachabilityState.UNKNOWN))
    result = evaluate_gate(RUN, [item], parameters, evidence_complete=True)
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete
    message = next(
        reason.message for reason in result.reasons if reason.code == "REACHABILITY_UNKNOWN"
    )
    assert "vulnerability detected" in message
    assert "cannot determine reachability" in message
    assert "incomplete" in message


def test_missing_sources_and_fix_evidence_are_incomplete() -> None:
    """Missing signals remain incomplete even when a reachable finding blocks."""
    incomplete = finding().model_copy(update={"kev": None})
    result = evaluate_gate(
        RUN, [PolicyFinding(finding=incomplete)], PARAMETERS, evidence_complete=False
    )
    assert result.status is GateStatus.BLOCK
    assert not result.evidence_complete
    assert {"EVIDENCE_INCOMPLETE", "KEV_UNKNOWN", "FIX_AVAILABILITY_UNKNOWN"} <= {
        reason.code for reason in result.reasons
    }


def test_invalid_candidate_blocks_even_if_other_validation_unknown() -> None:
    candidate = CandidateFix(target_version="2", registry_status=ValidationState.INVALID)
    item = PolicyFinding(
        finding=finding().model_copy(update={"candidate_fix": candidate}),
        verified_fix_available=False,
        relies_on_candidate=True,
    )
    result = evaluate_gate(RUN, [item], PARAMETERS, evidence_complete=True)
    assert result.status is GateStatus.BLOCK
    assert "CANDIDATE_INVALID" in {reason.code for reason in result.reasons}


def test_regression_and_major_version_actions_are_configurable() -> None:
    item = PolicyFinding(
        finding=finding(),
        verified_fix_available=False,
        major_version_change=True,
        regression=RegressionState.FAILED,
    )
    parameters = PARAMETERS.model_copy(
        update={
            "major_version_policy": PolicyAction.BLOCK,
            "test_failure_policy": PolicyAction.WARN,
        }
    )
    result = evaluate_gate(RUN, [item], parameters, evidence_complete=True)
    assert result.status is GateStatus.BLOCK
    assert {"MAJOR_VERSION_CHANGE", "REGRESSION_FAILED"} <= {
        reason.code for reason in result.reasons
    }


def test_verified_fix_blocks_without_accepted_remediation() -> None:
    item = PolicyFinding(finding=finding(), verified_fix_available=True)
    assert evaluate_gate(RUN, [item], PARAMETERS, evidence_complete=True).status is GateStatus.BLOCK
    with pytest.raises(ValueError, match="validated candidate"):
        evaluate_gate(
            RUN,
            [item.model_copy(update={"remediation_accepted": True})],
            PARAMETERS,
            evidence_complete=True,
        )


def test_accepted_validated_remediation_does_not_hide_reachable_vulnerability() -> None:
    """A proposal is not an applied fix and cannot clear a reachable finding."""
    candidate = CandidateFix(
        target_version="2",
        registry_status=ValidationState.VALID,
        advisory_status=ValidationState.VALID,
        registry_evidence=PROVENANCE,
        advisory_evidence=PROVENANCE,
    )
    item = PolicyFinding(
        finding=finding().model_copy(update={"candidate_fix": candidate}),
        verified_fix_available=True,
        remediation_accepted=True,
    )
    result = evaluate_gate(RUN, [item], PARAMETERS, evidence_complete=True)
    assert result.status is GateStatus.BLOCK
    assert "REACHABLE_FIX_AVAILABLE" not in {reason.code for reason in result.reasons}
    assert "REACHABLE_VULNERABILITY" in {reason.code for reason in result.reasons}


def test_source_status_overrides_claimed_completeness() -> None:
    source = EvidenceSourceStatus(provider="OSV", state=EvidenceSourceState.NOT_REQUESTED)
    run = RUN.model_copy(update={"evidence_sources": [source]})
    result = evaluate_gate(run, [], PARAMETERS, evidence_complete=True)
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete


def test_mismatched_commit_is_rejected() -> None:
    run = RUN.model_copy(update={"commit_sha": "b" * 40})
    with pytest.raises(ValueError, match="commit"):
        evaluate_gate(run, [PolicyFinding(finding=finding())], PARAMETERS, evidence_complete=True)


def test_risk_acceptance_is_scoped_and_keeps_finding_evidence() -> None:
    """Only the named finding is downgraded and its acceptance is reported."""
    acceptance = RiskAcceptance(
        finding_id="one",
        reason="Temporary mitigation",
        expires=(datetime.now(UTC) + timedelta(days=1)).date(),
    )
    one = PolicyFinding(finding=finding(), verified_fix_available=False)
    two = PolicyFinding(
        finding=finding(kev=True).model_copy(update={"finding_id": "two"}),
        verified_fix_available=False,
    )
    accepted = evaluate_gate(
        RUN, [one], PARAMETERS, evidence_complete=True, risk_acceptances=[acceptance]
    )
    assert accepted.status is GateStatus.WARN
    assert accepted.accepted_risks == [acceptance]
    assert accepted.findings == [one.finding]
    assert "REACHABLE_VULNERABILITY" in {reason.code for reason in accepted.reasons}
    both = evaluate_gate(
        RUN, [one, two], PARAMETERS, evidence_complete=True, risk_acceptances=[acceptance]
    )
    assert both.status is GateStatus.BLOCK
    assert len(both.findings) == 2
    unmatched = evaluate_gate(
        RUN, [two], PARAMETERS, evidence_complete=True, risk_acceptances=[acceptance]
    )
    assert unmatched.status is GateStatus.BLOCK
    assert unmatched.accepted_risks == []


def test_risk_acceptance_does_not_override_invalid_candidate_or_source_failure() -> None:
    """Exceptions cannot suppress invalid fixes or global incomplete-evidence failures."""
    acceptance = RiskAcceptance(
        finding_id="one",
        reason="Mitigation",
        expires=(datetime.now(UTC) + timedelta(days=1)).date(),
    )
    candidate = CandidateFix(target_version="2", registry_status=ValidationState.INVALID)
    item = PolicyFinding(
        finding=finding(kev=True).model_copy(update={"candidate_fix": candidate}),
        verified_fix_available=False,
        relies_on_candidate=True,
    )
    result = evaluate_gate(
        RUN, [item], PARAMETERS, evidence_complete=True, risk_acceptances=[acceptance]
    )
    assert result.status is GateStatus.BLOCK
    assert "CANDIDATE_INVALID" in {reason.code for reason in result.reasons}
    strict = PARAMETERS.model_copy(update={"strict_unknown_evidence": True})
    result = evaluate_gate(
        RUN, [item], strict, evidence_complete=False, risk_acceptances=[acceptance]
    )
    assert result.status is GateStatus.BLOCK
    assert "EVIDENCE_INCOMPLETE" in {reason.code for reason in result.reasons}


def test_expired_acceptance_is_rejected_at_policy_boundary() -> None:
    """Direct callers cannot bypass expiry validation."""
    expired = RiskAcceptance(
        finding_id="one", reason="old", expires=(datetime.now(UTC) - timedelta(days=1)).date()
    )
    with pytest.raises(ValueError, match="Expired"):
        evaluate_gate(RUN, [], PARAMETERS, evidence_complete=True, risk_acceptances=[expired])
