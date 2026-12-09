"""Exercise CI orchestration with deterministic, offline evidence."""

from datetime import UTC, datetime, timedelta
from typing import Literal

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
    GateRecommendation,
    ProposedCandidate,
    SuggestedCandidate,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CacheMetadata,
    CandidateFix,
    DependencyRecord,
    DependencyScope,
    EvidenceLookupStatus,
    EvidenceProvenance,
    EvidenceSourceState,
    GateDecision,
    GateStatus,
    RiskAcceptance,
    ValidationState,
)
from riskoutpost.domain.policy import PolicyParameters

COMMIT = "a" * 40
NOW = datetime(2026, 1, 1, tzinfo=UTC)
PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=NOW)
DEPENDENCY = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
ADVISORY = AdvisoryEvidence(
    advisory_id="CVE-2025-1234", affected_versions=["1"], provenance=PROVENANCE
)
TIMES = dict.fromkeys(("inventory", "OSV"), NOW)


def cache_lookups() -> dict[str, list[EvidenceLookupStatus]]:
    """Provide fresh, independently recorded provider lookup metadata."""
    observed = datetime.now(UTC) - timedelta(seconds=1)
    requests = {
        "OSV": ("query_osv", {"dependency": DEPENDENCY.model_dump(mode="json")}),
    }
    return {
        name: [
            EvidenceLookupStatus(
                lookup=source_lookup_key(tool, args),
                state=EvidenceSourceState.AVAILABLE,
                observed_at=observed,
                cache=CacheMetadata(
                    retrieved_at=observed,
                    age_seconds=0,
                    cache_hit=False,
                    ttl_seconds=3600,
                    provider_expires_at=observed + timedelta(days=1) if name == "KEV" else None,
                ),
            )
        ]
        for name, (tool, args) in requests.items()
    }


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


def evidence() -> CIEvidence:
    """Provide one advisory and the required inventory and OSV evidence."""
    return CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[ADVISORY])],
        source_observed_at=TIMES,
        source_lookups=cache_lookups(),
    )


@pytest.mark.parametrize(
    ("shared", "accept_other", "expected"),
    [
        (False, False, GateStatus.WARN),
        (True, False, GateStatus.BLOCK),
        (True, True, GateStatus.WARN),
    ],
)
def test_package_acceptance_traverses_transitive_graph(
    shared: bool, accept_other: bool, expected: GateStatus
) -> None:
    root = DEPENDENCY.model_copy(update={"name": "root"})
    child = DEPENDENCY.model_copy(update={"is_direct": False})
    middle = child.model_copy(update={"name": "middle"})
    dependencies = [root, middle, child]
    parents = {"example": {"middle"}, "middle": {"root"}}
    if shared:
        dependencies.append(root.model_copy(update={"name": "other"}))
        parents["example"].add("other")
    data = evidence()
    data.dependencies = dependencies
    data.advisory_lookups = [
        AdvisoryLookup(
            dependency=dependency,
            advisories=[ADVISORY.model_copy(update={"fixed_versions": ["2"]})]
            if dependency.name == "example"
            else [],
        )
        for dependency in dependencies
    ]
    data.source_lookups["OSV"] = [
        cache_lookups()["OSV"][0].model_copy(
            update={
                "lookup": source_lookup_key(
                    "query_osv", {"dependency": item.model_dump(mode="json")}
                )
            }
        )
        for item in dependencies
    ]
    acceptances = [
        RiskAcceptance(package="root:1", reason="reviewed", expires="2099-01-01")
    ]
    if accept_other:
        acceptances.append(
            RiskAcceptance(package="other:1", reason="reviewed", expires="2099-01-01")
        )
    result = evaluate_ci(
        repository="example",
        commit_sha=COMMIT,
        workflow=FakeWorkflow(data),
        validators={},
        parameters=PolicyParameters(epss_threshold=0.1),
        policy_version="1",
        analyzer_version="1",
        risk_acceptances=acceptances,
        dependency_parents=parents,
    ).decision
    assert result.status is expected
    assert result.evidence_complete
    assert {item.package: item for item in result.accepted_risks} == {
        item.package: item for item in (acceptances if expected is GateStatus.WARN else [])
    }


def test_clean_inventory_passes() -> None:
    clean = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
    )
    result = run(clean)
    assert result.status is GateStatus.PASS
    assert result.evidence_complete


@pytest.mark.parametrize("direct", [True, False])
def test_advisory_fix_blocks_without_reachability_or_cve_intelligence(direct: bool) -> None:
    """Block fixed advisories for direct and transitive dependencies using only OSV."""
    data = evidence()
    dependency = DEPENDENCY.model_copy(update={"is_direct": direct})
    data.dependencies = [dependency]
    data.advisory_lookups = [
        AdvisoryLookup(
            dependency=dependency,
            advisories=[ADVISORY.model_copy(update={"fixed_versions": ["2"]})],
        )
    ]
    data.source_lookups["OSV"][0].lookup = source_lookup_key(
        "query_osv", {"dependency": dependency.model_dump(mode="json")}
    )
    result = run(data)
    assert result.status is GateStatus.BLOCK
    assert result.evidence_complete
    assert {source.provider for source in result.run.evidence_sources} == {"inventory", "OSV"}
    assert "reachability" not in result.model_dump_json()


def test_fixed_finding_blocks_when_another_has_no_fix() -> None:
    """Keep both findings and apply the strongest vulnerability outcome."""
    data = evidence()
    data.advisory_lookups[0].advisories = [
        ADVISORY,
        ADVISORY.model_copy(update={"advisory_id": "TEST-2", "fixed_versions": ["2"]}),
    ]
    result = run(data)
    assert result.status is GateStatus.BLOCK
    assert len(result.findings) == 2
    assert {reason.code for reason in result.reasons} == {"NO_KNOWN_FIX", "FIX_AVAILABLE"}


def test_optional_intelligence_failure_does_not_change_gate() -> None:
    """Keep non-required intelligence failures from affecting OSV-only decisions."""
    data = evidence()
    data.advisory_lookups[0].advisories = []
    data.source_errors["KEV"] = "unavailable"
    result = run(data)
    assert result.status is GateStatus.PASS
    assert result.evidence_complete


@pytest.mark.parametrize("strict", [False, True])
def test_missing_advisory_lookup_is_incomplete(strict: bool) -> None:
    """Never pass when OSV fails, and honor the explicit strict setting."""
    data = evidence()
    data.advisory_lookups[0].advisories = None
    result = evaluate_ci(
        repository="example",
        commit_sha=COMMIT,
        workflow=FakeWorkflow(data),
        validators={},
        parameters=PolicyParameters(epss_threshold=0.1, strict_unknown_evidence=strict),
        policy_version="1",
        analyzer_version="1",
    ).decision
    assert result.status is (GateStatus.BLOCK if strict else GateStatus.WARN)
    assert not result.evidence_complete


def test_cache_hit_age_and_retrieval_time_are_reported() -> None:
    """Report the original retrieval and updated age for cached intelligence."""
    data = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
    )
    lookup = data.source_lookups["OSV"][0]
    assert lookup.cache is not None and lookup.observed_at is not None
    retrieved = lookup.observed_at - timedelta(seconds=30)
    lookup.cache = CacheMetadata(
        retrieved_at=retrieved, age_seconds=30, cache_hit=True, ttl_seconds=3600
    )
    result = run(data)
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    assert result.status is GateStatus.PASS and result.evidence_complete
    assert source.retrieved_at == retrieved
    assert source.lookups[0].cache is not None
    assert source.lookups[0].cache.cache_hit
    assert source.lookups[0].cache.age_seconds >= 31


@pytest.mark.parametrize("ttl", [60, 0])
def test_expired_evidence_at_evaluation_cannot_pass(ttl: int) -> None:
    """Treat evidence that ages out during the run as incomplete."""
    data = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
    )
    lookup = data.source_lookups["OSV"][0]
    lookup.observed_at = datetime.now(UTC) - timedelta(seconds=3601 if ttl == 0 else 61)
    lookup.cache = CacheMetadata(
        retrieved_at=lookup.observed_at, age_seconds=0, cache_hit=False, ttl_seconds=ttl
    )
    result = run(data)
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    assert result.status is GateStatus.WARN and not result.evidence_complete
    assert source.state is EvidenceSourceState.UNAVAILABLE
    assert source.lookups[0].error and "stale" in source.lookups[0].error


def test_multiple_lookups_preserve_failures_and_prevent_complete_evidence() -> None:
    """Do not hide one failed lookup behind another successful provider lookup."""
    data = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
    )
    data.source_lookups["OSV"].append(
        EvidenceLookupStatus(
            lookup="another-package",
            state=EvidenceSourceState.UNAVAILABLE,
            error="Intelligence provider retrieval failed (OSVError)",
        )
    )
    result = run(data)
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    assert not result.evidence_complete
    assert source.state is EvidenceSourceState.UNAVAILABLE
    assert len(source.lookups) == 2
    assert "OSVError" in (source.lookups[1].error or "")


def test_missing_package_lookup_metadata_cannot_be_masked_by_another_package() -> None:
    """Require metadata for every inventoried package, even when both outputs exist."""
    second = DEPENDENCY.model_copy(update={"name": "another"})
    data = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY, second],
        advisory_lookups=[
            AdvisoryLookup(dependency=DEPENDENCY, advisories=[]),
            AdvisoryLookup(dependency=second, advisories=[]),
        ],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
    )
    result = run(data)
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    missing_key = source_lookup_key("query_osv", {"dependency": second.model_dump(mode="json")})
    assert result.status is GateStatus.WARN and not result.evidence_complete
    assert any(item.lookup == missing_key and item.error for item in source.lookups)


@pytest.mark.parametrize("status", ["failed", "omitted"])
def test_adapter_aggregates_required_lookups_independently(
    status: Literal["failed", "omitted"],
) -> None:
    """Keep a missing or failed package lookup visible beside a successful one."""
    second = DEPENDENCY.model_copy(update={"name": "another"})
    first_args = {"dependency": DEPENDENCY.model_dump(mode="json")}
    second_args = {"dependency": second.model_dump(mode="json")}
    cache_status = cache_lookups()["OSV"][0]
    investigation = InvestigationResult(
        mode="ci",
        explanation=Explanation(explanation="Everything is safe"),
        evidence=[
            ToolEvidence(
                request=RequiredToolCall(name="inventory_dependencies"),
                status="available",
                output={"dependencies": [first_args["dependency"], second_args["dependency"]]},
                observed_at=datetime.now(UTC),
            ),
            ToolEvidence(
                request=RequiredToolCall(name="query_osv", arguments=first_args),
                status="available",
                output={"advisories": []},
                observed_at=cache_status.observed_at,
                cache=cache_status.cache,
            ),
            ToolEvidence(
                request=RequiredToolCall(name="query_osv", arguments=second_args),
                status=status,
                error="OSVError" if status == "failed" else None,
            ),
        ],
    )
    result = run(CrewAICIEvidenceWorkflow._convert(COMMIT, investigation))
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    assert result.status is GateStatus.WARN and not result.evidence_complete
    assert len(source.lookups) == 2
    assert source.lookups[0].state is EvidenceSourceState.AVAILABLE
    assert source.lookups[1].state is EvidenceSourceState.UNAVAILABLE
    assert source.lookups[1].error == (
        "OSVError" if status == "failed" else "Tool call omitted or cache metadata missing"
    )


def test_missing_cache_metadata_cannot_look_complete() -> None:
    """Reject an otherwise successful provider result without cache provenance."""
    dep = DEPENDENCY.model_dump(mode="json")
    investigation = InvestigationResult(
        mode="ci",
        explanation=Explanation(explanation="fixture"),
        evidence=[
            ToolEvidence(
                request=RequiredToolCall(name="inventory_dependencies"),
                status="available",
                output={"dependencies": [dep]},
                observed_at=datetime.now(UTC),
            ),
            ToolEvidence(
                request=RequiredToolCall(name="query_osv", arguments={"dependency": dep}),
                status="available",
                output={"advisories": []},
                observed_at=datetime.now(UTC),
            ),
        ],
    )
    result = run(CrewAICIEvidenceWorkflow._convert(COMMIT, investigation))
    source = next(item for item in result.run.evidence_sources if item.provider == "OSV")
    assert result.status is GateStatus.WARN and not result.evidence_complete
    assert "cache metadata missing" in (source.lookups[0].error or "")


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


@pytest.mark.parametrize("recommendation", [GateStatus.WARN, GateStatus.BLOCK])
def test_coordinator_cannot_change_a_clean_gate_decision(recommendation: GateStatus) -> None:
    """Retain the recommendation while enforcing the deterministic dependency policy."""
    clean = CIEvidence(
        commit_sha=COMMIT,
        dependencies=[DEPENDENCY],
        advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
        source_observed_at=TIMES,
        source_lookups={"OSV": cache_lookups()["OSV"]},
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
    assert result.decision.status is GateStatus.PASS
    assert result.guardrail_status is GateStatus.PASS
    assert result.recommendation is not None
    assert result.recommendation.rationale == "Risk warrants review."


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


@pytest.mark.parametrize(
    "changes",
    [
        {"scope": DependencyScope.RUNTIME},
        {"is_direct": False},
        {"scope": DependencyScope.RUNTIME, "is_direct": False},
    ],
)
def test_suggested_metadata_is_reconciled_without_mutating_evidence(changes: dict) -> None:
    """Use inventory metadata for a matching suggestion and report the correction."""
    data = evidence()
    inaccurate = DEPENDENCY.model_copy(update=changes)
    data.recommendation = GateRecommendation(
        status=GateStatus.WARN,
        rationale="Proposed fix",
        candidates=[
            SuggestedCandidate(
                dependency=inaccurate, advisory_id=ADVISORY.advisory_id, target_version="2"
            )
        ],
    )
    proposed = ProposedCandidate(
        dependency=DEPENDENCY, advisory_id=ADVISORY.advisory_id, target_version="2"
    )
    result = evaluate_ci(
        repository="example",
        commit_sha=COMMIT,
        workflow=FakeWorkflow(data),
        validators={"PyPI": InvalidValidator()},
        parameters=PolicyParameters(epss_threshold=0.1),
        policy_version="1",
        analyzer_version="1",
        proposed=(proposed,),
    )
    assert result.recommendation is not None
    assert result.recommendation.candidates[0].dependency == DEPENDENCY
    assert data.recommendation.candidates[0].dependency == inaccurate
    assert len(result.recommendation_warnings) == 1
    assert "PyPI:example:1" in result.recommendation_warnings[0]
    assert result.decision.findings[0].candidate_fix is not None
    assert result.decision.findings[0].candidate_fix.registry_status is ValidationState.INVALID


@pytest.mark.parametrize("unknown", ["dependency", "advisory"])
def test_suggested_candidate_requires_observed_identity_and_advisory(unknown: str) -> None:
    """Reject suggestions that cannot be bound to independently observed evidence."""
    data = evidence()
    dependency = DEPENDENCY.model_copy(
        update={"name": "unknown"}
        if unknown == "dependency"
        else {"scope": DependencyScope.RUNTIME}
    )
    data.recommendation = GateRecommendation(
        status=GateStatus.WARN,
        rationale="Proposed fix",
        candidates=[
            SuggestedCandidate(
                dependency=dependency,
                advisory_id="unknown" if unknown == "advisory" else ADVISORY.advisory_id,
                target_version="2",
            )
        ],
    )
    with pytest.raises(CIEvaluationError, match="inventory|observed advisory"):
        run(data)


@pytest.mark.parametrize("with_suggestion", [False, True])
def test_caller_candidate_metadata_remains_strict(with_suggestion: bool) -> None:
    """Reject caller proposals that do not exactly match the trusted inventory."""
    data = evidence()
    proposed = ProposedCandidate(
        dependency=DEPENDENCY.model_copy(update={"is_direct": False}),
        advisory_id=ADVISORY.advisory_id,
        target_version="2",
    )
    if with_suggestion:
        data.recommendation = GateRecommendation(
            status=GateStatus.WARN,
            rationale="Proposed fix",
            candidates=[
                SuggestedCandidate(
                    dependency=DEPENDENCY, advisory_id=ADVISORY.advisory_id, target_version="2"
                )
            ],
        )
    with pytest.raises(CIEvaluationError, match="Candidate dependency details|conflicts"):
        run(data, proposed=(proposed,))


def test_duplicate_suggestions_remain_rejected_after_metadata_correction() -> None:
    """Do not merge repeated suggestions for the same advisory."""
    data = evidence()
    suggestion = SuggestedCandidate(
        dependency=DEPENDENCY.model_copy(update={"is_direct": False}),
        advisory_id=ADVISORY.advisory_id,
        target_version="2",
    )
    data.recommendation = GateRecommendation(
        status=GateStatus.WARN, rationale="Proposed fix", candidates=[suggestion, suggestion]
    )
    with pytest.raises(CIEvaluationError, match="Duplicate suggested candidates"):
        run(data)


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
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete
