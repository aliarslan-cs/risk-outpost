"""Exercise CI orchestration with deterministic, offline evidence."""

from datetime import UTC, datetime

import pytest

from riskoutpost.ci import CIEvaluationError, evaluate_ci
from riskoutpost.crewai_ci import CrewAICIEvidenceWorkflow
from riskoutpost.crewai_workflow import (
    Explanation,
    InvestigationResult,
    RequiredToolCall,
    ToolEvidence,
)
from riskoutpost.domain.ci import (
    AdvisoryLookup,
    CIEvidence,
    FindingSignals,
    GateRecommendation,
    ProposedCandidate,
    SuggestedCandidate,
)
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CallSite,
    CandidateFix,
    CvssEvidence,
    DependencyRecord,
    EpssEvidence,
    EvidenceProvenance,
    GateDecision,
    GateStatus,
    KevEvidence,
    ReachabilityEvidence,
    ReachabilityState,
    ValidationState,
)
from riskoutpost.domain.policy import PolicyParameters
from riskoutpost.intelligence.epss import EPSSResult
from riskoutpost.intelligence.kev import KEVResult
from riskoutpost.intelligence.nvd import NVDMetric, NVDResult

COMMIT = "a" * 40
NOW = datetime(2026, 1, 1, tzinfo=UTC)
PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=NOW)
DEPENDENCY = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
ADVISORY = AdvisoryEvidence(
    advisory_id="CVE-2025-1234", affected_versions=["1"], provenance=PROVENANCE
)
TIMES = dict.fromkeys(("inventory", "OSV", "reachability", "NVD", "EPSS", "KEV"), NOW)


class FakeWorkflow:
    def __init__(self, evidence: CIEvidence) -> None:
        self.evidence = evidence

    def collect(self, repository: str, commit_sha: str) -> CIEvidence:
        return self.evidence


class InvalidValidator:
    def validate(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence, target_version: str
    ) -> CandidateFix:
        return CandidateFix(target_version=target_version, registry_status=ValidationState.INVALID)


def run(evidence: CIEvidence, proposed: tuple[ProposedCandidate, ...] = ()) -> GateDecision:
    return evaluate_ci(
        repository="example",
        commit_sha=COMMIT,
        workflow=FakeWorkflow(evidence),
        validators={"PyPI": InvalidValidator()},
        parameters=PolicyParameters(epss_threshold=0.1),
        policy_version="1",
        analyzer_version="1",
        proposed=proposed,
    ).decision


def evidence(
    state: ReachabilityState = ReachabilityState.REACHABLE,
    *,
    kev: bool = False,
    epss: float = 0.01,
) -> CIEvidence:
    return CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[ADVISORY])],
        signals=[
            FindingSignals(
                dependency=DEPENDENCY,
                advisory_id=ADVISORY.advisory_id,
                reachability=ReachabilityEvidence(
                    state=state,
                    analysis_scope="fixture",
                    analyzer="fixture",
                    analyzer_version="1",
                    commit_sha=COMMIT,
                    call_sites=[CallSite(path="app.py")]
                    if state is ReachabilityState.REACHABLE
                    else [],
                    unknown_reason="incomplete" if state is ReachabilityState.UNKNOWN else None,
                ),
                cvss=CvssEvidence(score=5, provenance=PROVENANCE),
                epss=EpssEvidence(score=epss, provenance=PROVENANCE),
                kev=KevEvidence(listed=kev, provenance=PROVENANCE),
            )
        ],
        source_observed_at=TIMES,
    )


def test_clean_inventory_passes() -> None:
    clean = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
    )
    result = run(clean)
    assert result.status is GateStatus.PASS
    assert result.evidence_complete


@pytest.mark.parametrize(("kev", "epss"), [(True, 0.01), (False, 0.11)])
def test_reachable_exploitation_evidence_blocks(kev: bool, epss: float) -> None:
    assert run(evidence(kev=kev, epss=epss)).status is GateStatus.BLOCK


def test_non_reachable_warns_without_losing_completeness() -> None:
    result = run(evidence(ReachabilityState.NOT_FOUND_IN_SCOPE))
    assert result.status is GateStatus.WARN
    assert result.evidence_complete


@pytest.mark.parametrize("missing", ["inventory", "OSV", "reachability", "KEV", "timestamp"])
def test_omitted_failed_or_inconclusive_evidence_is_incomplete(missing: str) -> None:
    data = evidence()
    if missing == "inventory":
        data = CIEvidence(commit_sha=COMMIT, dependencies=None)
    elif missing == "OSV":
        data.advisory_lookups[0].advisories = None
        data.signals = []
    elif missing == "reachability":
        data.signals[0].reachability = None
    elif missing == "KEV":
        data.source_errors["KEV"] = "One of multiple lookups failed"
    else:
        del data.source_observed_at["OSV"]
    result = run(data)
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete


def test_unknown_reachability_is_incomplete() -> None:
    result = run(evidence(ReachabilityState.UNKNOWN))
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete


def test_relied_on_invalid_candidate_blocks() -> None:
    proposal = ProposedCandidate(
        dependency=DEPENDENCY,
        advisory_id=ADVISORY.advisory_id,
        target_version="2",
        remediation_accepted=True,
    )
    result = run(evidence(), proposed=(proposal,))
    assert result.status is GateStatus.BLOCK
    assert "CANDIDATE_INVALID" in {reason.code for reason in result.reasons}


def test_mismatched_commit_and_ambiguous_evidence_are_rejected() -> None:
    with pytest.raises(CIEvaluationError, match="different commit"):
        run(evidence().model_copy(update={"commit_sha": "b" * 40}))
    data = evidence()
    data.advisory_lookups.append(data.advisory_lookups[0])
    with pytest.raises(CIEvaluationError, match="Advisory lookups"):
        run(data)
    data = evidence()
    data.advisory_lookups[0].dependency = DEPENDENCY.model_copy(update={"is_direct": False})
    with pytest.raises(CIEvaluationError, match="dependency details"):
        run(data)


def test_adapter_tracks_missing_calls_instead_of_trusting_explanation() -> None:
    def record(name: str, arguments: dict, output: dict) -> ToolEvidence:
        return ToolEvidence(
            request=RequiredToolCall(name=name, arguments=arguments),
            status="available",
            output=output,
            observed_at=NOW,
        )

    dep = DEPENDENCY.model_dump(mode="json")
    investigation = InvestigationResult(
        mode="ci",
        explanation=Explanation(explanation="Everything is safe"),
        evidence=[
            record("inventory_dependencies", {}, {"dependencies": [dep]}),
            record(
                "query_osv", {"dependency": dep}, {"advisories": [ADVISORY.model_dump(mode="json")]}
            ),
        ],
    )
    result = run(CrewAICIEvidenceWorkflow._convert(COMMIT, investigation))
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete
    assert {source.provider for source in result.run.evidence_sources if source.error} >= {
        "reachability",
        "NVD",
        "EPSS",
        "KEV",
    }


@pytest.mark.parametrize("recommendation", [GateStatus.WARN, GateStatus.BLOCK])
def test_coordinator_can_raise_a_clean_gate_decision(recommendation: GateStatus) -> None:
    """Let the coordinator make a stricter decision while preserving its rationale."""
    clean = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        recommendation=GateRecommendation(status=recommendation, rationale="Risk warrants review."),
    )
    result = evaluate_ci(
        repository="example",
        commit_sha=COMMIT,
        workflow=FakeWorkflow(clean),
        validators={},
        parameters=PolicyParameters(epss_threshold=0.1),
        policy_version="1",
        analyzer_version="1",
    )
    assert result.decision.status is recommendation
    assert result.guardrail_status is GateStatus.PASS
    assert result.recommendation is not None
    assert result.recommendation.rationale == "Risk warrants review."


@pytest.mark.parametrize("problem", ["missing", "kev", "invalid_candidate"])
def test_coordinator_cannot_override_safety_guardrails(problem: str) -> None:
    """Prevent optimistic recommendations from bypassing evidence or candidate checks."""
    data = evidence(kev=problem == "kev")
    data.recommendation = GateRecommendation(status=GateStatus.PASS, rationale="Looks safe.")
    if problem == "missing":
        data.source_errors["OSV"] = "One lookup failed."
    if problem == "invalid_candidate":
        data.recommendation.candidates = [
            SuggestedCandidate(
                dependency=DEPENDENCY, advisory_id=ADVISORY.advisory_id, target_version="2"
            )
        ]
    result = run(data)
    assert result.status is (GateStatus.WARN if problem == "missing" else GateStatus.BLOCK)
    assert "RECOMMENDATION_OVERRIDDEN" in {reason.code for reason in result.reasons}


def test_suggested_candidate_conflicting_with_caller_is_rejected() -> None:
    """Reject ambiguous versions rather than silently discarding either proposal."""
    data = evidence()
    data.recommendation = GateRecommendation(
        status=GateStatus.PASS,
        rationale="Proposed fix",
        candidates=[
            SuggestedCandidate(
                dependency=DEPENDENCY, advisory_id=ADVISORY.advisory_id, target_version="3"
            )
        ],
    )
    proposed = ProposedCandidate(
        dependency=DEPENDENCY, advisory_id=ADVISORY.advisory_id, target_version="2"
    )
    with pytest.raises(CIEvaluationError, match="conflicts"):
        run(data, proposed=(proposed,))


def test_adapter_preserves_coordinator_recommendation() -> None:
    """Carry the coordinator's recommendation into the neutral CI contract."""
    recommendation = GateRecommendation(status=GateStatus.BLOCK, rationale="Investigate further.")
    investigation = InvestigationResult(
        mode="ci",
        explanation=Explanation(explanation="Investigate further."),
        evidence=[],
        recommendation=recommendation,
    )
    converted = CrewAICIEvidenceWorkflow._convert(COMMIT, investigation)
    assert converted.recommendation == recommendation
    result = run(converted)
    assert result.status is GateStatus.BLOCK
    assert not result.evidence_complete


def test_adapter_aggregates_multiple_cves_and_retains_partial_failures() -> None:
    advisory = ADVISORY.model_copy(update={"aliases": ["CVE-2025-5678"]})
    dep = DEPENDENCY.model_dump(mode="json")
    reach = evidence().signals[0].reachability
    assert reach is not None
    records: list[ToolEvidence] = []

    def add(name: str, arguments: dict, output: dict) -> None:
        records.append(
            ToolEvidence(
                request=RequiredToolCall(name=name, arguments=arguments),
                status="available",
                output=output,
                observed_at=NOW,
            )
        )

    add("inventory_dependencies", {}, {"dependencies": [dep]})
    add("query_osv", {"dependency": dep}, {"advisories": [advisory.model_dump(mode="json")]})
    add(
        "analyze_python_reachability",
        {"dependency": dep, "advisory": advisory.model_dump(mode="json")},
        reach.model_dump(mode="json"),
    )
    for cve, score, listed in [("CVE-2025-1234", 0.01, False), ("CVE-2025-5678", 0.2, True)]:
        args = {"cve_id": cve}
        nvd = NVDResult(
            cve_id=cve,
            found=True,
            metrics=[
                NVDMetric(
                    version="3.1",
                    source="fixture",
                    metric_type="primary",
                    evidence=CvssEvidence(score=5, provenance=PROVENANCE),
                )
            ],
            provenance=PROVENANCE,
        )
        add("get_nvd_cvss", args, nvd.model_dump(mode="json"))
        epss = EPSSResult(
            cve_id=cve,
            score_date=None,
            evidence=EpssEvidence(score=score, provenance=PROVENANCE),
            provenance=PROVENANCE,
        )
        add("get_epss_score", args, epss.model_dump(mode="json"))
        kev = KEVResult(
            cve_id=cve,
            catalog_version="1",
            catalog_released_at=NOW,
            evidence=KevEvidence(listed=listed, provenance=PROVENANCE),
        )
        add("get_kev_status", args, kev.model_dump(mode="json"))
    investigation = InvestigationResult(
        mode="ci", explanation=Explanation(explanation="fixture"), evidence=records
    )
    converted = CrewAICIEvidenceWorkflow._convert(COMMIT, investigation)
    assert converted.signals[0].kev is not None and converted.signals[0].kev.listed
    assert converted.signals[0].epss is not None and converted.signals[0].epss.score == 0.2
    result = run(converted)
    assert result.status is GateStatus.BLOCK
    assert result.evidence_complete is False  # Fix availability has not been established.
    records.pop()
    investigation.evidence = records
    partial = CrewAICIEvidenceWorkflow._convert(COMMIT, investigation)
    assert "KEV" in partial.source_errors
