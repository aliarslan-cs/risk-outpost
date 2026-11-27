"""Validation tests for RiskOutpost domain contracts."""

from datetime import UTC, date, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CandidateFix,
    CvssEvidence,
    DependencyRecord,
    DependencyScope,
    EpssEvidence,
    EvidenceProvenance,
    EvidenceSourceState,
    EvidenceSourceStatus,
    GateDecision,
    GateStatus,
    KevEvidence,
    ReachabilityEvidence,
    ReachabilityState,
    RunMetadata,
    ValidationState,
)

TIMESTAMP = datetime(2026, 1, 1, tzinfo=UTC)
COMMIT_SHA = "a" * 40


def make_provenance(provider: str = "OSV.dev") -> EvidenceProvenance:
    """Build a minimal provenance record for model tests."""
    return EvidenceProvenance(provider=provider, retrieved_at=TIMESTAMP)


def make_run_metadata(
    evidence_sources: list[EvidenceSourceStatus] | None = None,
) -> RunMetadata:
    """Build a minimal analysis-run record for decision tests."""
    return RunMetadata(
        run_id=uuid4(),
        repository="example/repository",
        commit_sha=COMMIT_SHA,
        started_at=TIMESTAMP,
        policy_version="1",
        analyzer_version="1",
        evidence_sources=evidence_sources or [],
    )


def test_dependency_record_requires_normalized_values() -> None:
    """Accept an explicit dependency record and reject blank package names."""
    dependency = DependencyRecord(
        name="requests",
        ecosystem="PyPI",
        version="2.31.0",
        scope=DependencyScope.RUNTIME,
        is_direct=True,
    )

    assert dependency.name == "requests"
    assert dependency.scope is DependencyScope.RUNTIME
    with pytest.raises(ValidationError):
        DependencyRecord(name=" ", ecosystem="PyPI", version="1", is_direct=True)
    with pytest.raises(ValidationError):
        DependencyRecord(
            name="requests",
            ecosystem="PyPI",
            version="1",
            is_direct=True,
            undeclared="rejected",
        )


def test_advisory_requires_affected_range_and_provenance() -> None:
    """Reject advisory evidence that cannot be traced to a source."""
    with pytest.raises(ValidationError):
        AdvisoryEvidence(advisory_id="CVE-2026-0001", affected_ranges=["<2.0"])

    advisory = AdvisoryEvidence(
        advisory_id="CVE-2026-0001",
        affected_ranges=["<2.0"],
        fixed_versions=["2.0"],
        provenance=make_provenance(),
    )
    assert advisory.provenance.provider == "OSV.dev"


def test_risk_evidence_validates_scores_and_kev_date() -> None:
    """Constrain normalized risk scores and preserve the KEV date-only field."""
    with pytest.raises(ValidationError):
        CvssEvidence(score=10.1, provenance=make_provenance())
    with pytest.raises(ValidationError):
        EpssEvidence(score=-0.1, provenance=make_provenance())

    kev = KevEvidence(
        listed=True,
        date_added=date(2026, 1, 1),
        provenance=make_provenance("CISA KEV"),
    )
    assert kev.date_added == date(2026, 1, 1)


def test_evidence_source_status_requires_explicit_failure_details() -> None:
    """Represent unavailable intelligence explicitly with an error."""
    unavailable = EvidenceSourceStatus(
        provider="NVD",
        state=EvidenceSourceState.UNAVAILABLE,
        error="request timed out",
    )
    assert unavailable.state is EvidenceSourceState.UNAVAILABLE

    with pytest.raises(ValidationError):
        EvidenceSourceStatus(provider="NVD", state=EvidenceSourceState.UNAVAILABLE)


def test_reachability_requires_call_site_or_unknown_reason() -> None:
    """Prevent unsupported analyzer conclusions from appearing definitive."""
    with pytest.raises(ValidationError):
        ReachabilityEvidence(
            state=ReachabilityState.REACHABLE,
            analysis_scope="production Python modules",
            analyzer="ast",
            analyzer_version="1",
            commit_sha=COMMIT_SHA,
        )

    unknown = ReachabilityEvidence(
        state=ReachabilityState.UNKNOWN,
        analysis_scope="production Python modules",
        analyzer="ast",
        analyzer_version="1",
        commit_sha=COMMIT_SHA,
        unknown_reason="dynamic import is not supported",
    )
    assert unknown.state is ReachabilityState.UNKNOWN
    reachable = ReachabilityEvidence(
        state=ReachabilityState.REACHABLE,
        analysis_scope="production Python modules",
        analyzer="ast",
        analyzer_version="1",
        commit_sha=COMMIT_SHA,
        call_sites=[{"path": "src/app.py", "line": 10, "symbol": "requests.get"}],
    )
    assert reachable.call_sites[0].line == 10


def test_valid_candidate_checks_require_provenance() -> None:
    """Require source evidence before marking candidate validation successful."""
    with pytest.raises(ValidationError):
        CandidateFix(
            target_version="2.0",
            registry_status=ValidationState.VALID,
        )
    candidate = CandidateFix(
        target_version="2.0",
        registry_status=ValidationState.VALID,
        advisory_status=ValidationState.VALID,
        registry_evidence=make_provenance("PyPI"),
        advisory_evidence=make_provenance(),
    )
    assert candidate.target_version == "2.0"


def test_gate_decision_requires_reasons_for_warnings_and_blocks() -> None:
    """Ensure every non-passing gate result is explainable."""
    with pytest.raises(ValidationError):
        GateDecision(
            status=GateStatus.BLOCK,
            run=make_run_metadata(),
            evidence_complete=True,
        )


def test_incomplete_evidence_cannot_be_reported_as_complete() -> None:
    """Keep upstream failures visible in the final decision contract."""
    failed_source = EvidenceSourceStatus(
        provider="EPSS",
        state=EvidenceSourceState.UNAVAILABLE,
        error="service unavailable",
    )

    with pytest.raises(ValidationError):
        GateDecision(
            status=GateStatus.WARN,
            reasons=[{"code": "EVIDENCE_UNAVAILABLE", "message": "EPSS unavailable"}],
            run=make_run_metadata([failed_source]),
            evidence_complete=True,
        )
