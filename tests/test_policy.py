"""Verify the dependency advisory and documented-fix gate."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    AdvisoryRangeEvent,
    DependencyRecord,
    EvidenceProvenance,
    Finding,
    GateStatus,
    RiskAcceptance,
    RunMetadata,
)
from riskoutpost.domain.policy import (
    PolicyFinding,
    PolicyParameters,
    evaluate_gate,
    proposed_fix_version,
)

NOW = datetime.now(UTC)
PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=NOW)
RUN = RunMetadata(
    run_id=uuid4(),
    repository="fixture",
    commit_sha=None,
    started_at=NOW,
    policy_version="1",
    analyzer_version="1",
)
PARAMETERS = PolicyParameters(epss_threshold=0.1)


@pytest.mark.parametrize(
    ("direct", "accepted_packages", "expected"),
    [
        (True, ["example:1.0"], GateStatus.WARN),
        (True, ["example:2.0"], GateStatus.BLOCK),
        (False, ["root:1.0"], GateStatus.WARN),
        (False, ["example:1.0"], GateStatus.BLOCK),
        (False, ["root:1.0", "other:1.0"], GateStatus.WARN),
    ],
)
def test_package_acceptance_requires_all_direct_roots(
    direct: bool, accepted_packages: list[str], expected: GateStatus
) -> None:
    affected = finding(direct=direct, fixed=["2.0"])
    roots = [affected.dependency] if direct else [
        DependencyRecord(name="root", ecosystem="PyPI", version="1.0", is_direct=True)
    ]
    if "other:1.0" in accepted_packages:
        roots.append(
            DependencyRecord(name="other", ecosystem="PyPI", version="1.0", is_direct=True)
        )
    acceptances = [
        RiskAcceptance(package=package, reason="reviewed", expires=(NOW + timedelta(days=1)).date())
        for package in accepted_packages
    ]
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=affected)],
        PARAMETERS,
        evidence_complete=True,
        risk_acceptances=acceptances,
        dependency_roots={"example": roots},
    )
    assert result.status is expected
    assert result.accepted_risks == (acceptances if expected is GateStatus.WARN else [])


def test_package_acceptance_does_not_cover_unaccepted_shared_root() -> None:
    roots = [
        DependencyRecord(name=name, ecosystem="PyPI", version="1.0", is_direct=True)
        for name in ("root", "other")
    ]
    acceptance = RiskAcceptance(
        package="root:1.0", reason="reviewed", expires=(NOW + timedelta(days=1)).date()
    )
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=False, fixed=["2.0"]))],
        PARAMETERS,
        evidence_complete=True,
        risk_acceptances=[acceptance],
        dependency_roots={"example": roots},
    )
    assert result.status is GateStatus.BLOCK
    assert result.accepted_risks == []


def test_package_acceptance_preserves_strict_incomplete_evidence() -> None:
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=True, fixed=["2.0"]))],
        PolicyParameters(epss_threshold=0.1, strict_unknown_evidence=True),
        evidence_complete=False,
        risk_acceptances=[
            RiskAcceptance(package="example:1.0", reason="reviewed", expires="2099-01-01")
        ],
    )
    assert result.status is GateStatus.BLOCK


def finding(
    *, direct: bool, fixed: list[str], ranges: list[AdvisoryRange] | None = None
) -> Finding:
    """Build an affected dependency with the supplied advisory boundaries."""
    return Finding(
        finding_id="PyPI:example:1.0:TEST",
        dependency=DependencyRecord(
            name="example", ecosystem="PyPI", version="1.0", is_direct=direct
        ),
        advisory=AdvisoryEvidence(
            advisory_id="TEST",
            affected_versions=["1.0"],
            fixed_versions=fixed,
            affected_ranges=ranges or [],
            provenance=PROVENANCE,
        ),
    )


@pytest.mark.parametrize("direct", [True, False])
def test_documented_fix_blocks_direct_and_transitive_dependencies(direct: bool) -> None:
    """Block affected dependencies with a newer documented fix regardless of scope."""
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=direct, fixed=["2.0"]))],
        PARAMETERS,
        evidence_complete=True,
    )
    assert result.status is GateStatus.BLOCK
    assert result.reasons[0].code == "FIX_AVAILABLE"
    assert "2.0" in result.reasons[0].message


def test_no_fix_warns_and_clean_inventory_passes() -> None:
    """Warn for an unfixed advisory and pass only when no findings exist."""
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=True, fixed=[]))],
        PARAMETERS,
        evidence_complete=True,
    )
    assert result.status is GateStatus.WARN
    assert result.reasons[0].code == "NO_KNOWN_FIX"
    assert evaluate_gate(RUN, [], PARAMETERS, evidence_complete=True).status is GateStatus.PASS


def test_reintroduced_and_older_fix_boundaries_do_not_count() -> None:
    """Do not present a fixed boundary that is itself affected or older as a fix."""
    ranges = [
        AdvisoryRange(
            type="ECOSYSTEM",
            events=[
                AdvisoryRangeEvent(kind="introduced", version="0"),
                AdvisoryRangeEvent(kind="fixed", version="2"),
            ],
        ),
        AdvisoryRange(
            type="ECOSYSTEM",
            events=[
                AdvisoryRangeEvent(kind="introduced", version="2"),
                AdvisoryRangeEvent(kind="fixed", version="3"),
            ],
        ),
    ]
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=True, fixed=["0.9", "2"], ranges=ranges))],
        PARAMETERS,
        evidence_complete=True,
    )
    assert result.status is GateStatus.WARN


def test_uninterpretable_fix_is_explained() -> None:
    """Report unsupported fix versions rather than claiming they were verified."""
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=True, fixed=["not-a-version"]))],
        PARAMETERS,
        evidence_complete=True,
    )
    assert result.status is GateStatus.WARN
    assert "cannot be interpreted" in result.reasons[0].message


@pytest.mark.parametrize("fixed", [["2"], []])
def test_accepted_finding_warns_without_blocking(fixed: list[str]) -> None:
    """Keep accepted findings visible while preventing them from blocking."""
    acceptance = RiskAcceptance(
        finding_id="PyPI:example:1.0:TEST",
        reason="reviewed",
        expires=(NOW + timedelta(days=1)).date(),
    )
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=finding(direct=True, fixed=fixed))],
        PARAMETERS,
        evidence_complete=True,
        risk_acceptances=[acceptance],
    )
    assert result.status is GateStatus.WARN
    assert result.accepted_risks == [acceptance]
    assert len(result.findings) == 1
    assert any(reason.code == "RISK_ACCEPTANCE_RECORDED" for reason in result.reasons)
    assert any(
        reason.code == ("FIX_AVAILABLE" if fixed else "NO_KNOWN_FIX") for reason in result.reasons
    )


def test_unaccepted_finding_still_blocks_with_other_accepted_risks() -> None:
    """Apply acceptances only to the exact finding ID, regardless of finding order."""
    accepted_finding = finding(direct=True, fixed=["2"])
    other = finding(direct=True, fixed=["2"]).model_copy(
        update={"finding_id": "PyPI:example:1.0:OTHER"}
    )
    acceptance = RiskAcceptance(
        finding_id=accepted_finding.finding_id,
        reason="reviewed",
        expires=(NOW + timedelta(days=1)).date(),
    )
    for findings in ([accepted_finding, other], [other, accepted_finding]):
        result = evaluate_gate(
            RUN,
            [PolicyFinding(finding=item) for item in findings],
            PARAMETERS,
            evidence_complete=True,
            risk_acceptances=[acceptance],
        )
        assert result.status is GateStatus.BLOCK
        assert result.accepted_risks == [acceptance]


@pytest.mark.parametrize("strict", [False, True])
def test_acceptance_does_not_override_incomplete_evidence(strict: bool) -> None:
    """Preserve the configured incomplete-evidence outcome for accepted findings."""
    accepted_finding = finding(direct=True, fixed=["2"])
    acceptance = RiskAcceptance(
        finding_id=accepted_finding.finding_id,
        reason="reviewed",
        expires=(NOW + timedelta(days=1)).date(),
    )
    result = evaluate_gate(
        RUN,
        [PolicyFinding(finding=accepted_finding)],
        PolicyParameters(epss_threshold=0.1, strict_unknown_evidence=strict),
        evidence_complete=False,
        risk_acceptances=[acceptance],
    )
    assert result.status is (GateStatus.BLOCK if strict else GateStatus.WARN)
    assert not result.evidence_complete
    assert any(reason.code == "EVIDENCE_INCOMPLETE" for reason in result.reasons)


def test_unavailable_inventory_never_passes() -> None:
    """Retain explicit warnings when the inventory or advisory lookup is incomplete."""
    result = evaluate_gate(RUN, [], PARAMETERS, evidence_complete=False)
    assert result.status is GateStatus.WARN
    assert not result.evidence_complete


def test_proposed_version_covers_every_advisory_in_version_order() -> None:
    """Prefer the latest documented boundary that resolves all advisory ranges."""
    first = finding(
        direct=True,
        fixed=["2", "10"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="2"),
                    AdvisoryRangeEvent(kind="introduced", version="9"),
                    AdvisoryRangeEvent(kind="fixed", version="10"),
                ],
            )
        ],
    )
    second = finding(
        direct=True,
        fixed=["3"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="3"),
                ],
            )
        ],
    )
    assert proposed_fix_version([first, second]) == ("10", True)


def test_latest_fix_is_skipped_when_another_advisory_is_reintroduced() -> None:
    """Fall back to a safe earlier boundary if the newest affects another finding."""
    first = finding(
        direct=True,
        fixed=["2"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="2"),
                    AdvisoryRangeEvent(kind="introduced", version="3"),
                ],
            )
        ],
    )
    second = finding(
        direct=True,
        fixed=["2.5", "4"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="2.5"),
                    AdvisoryRangeEvent(kind="introduced", version="3.5"),
                    AdvisoryRangeEvent(kind="fixed", version="4"),
                ],
            )
        ],
    )
    assert proposed_fix_version([first, second]) == ("2.5", True)


def test_proposed_version_skips_reintroduced_vulnerability() -> None:
    """Do not propose a later fix boundary that reintroduces another advisory."""
    first = finding(
        direct=True,
        fixed=["2", "4"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="2"),
                    AdvisoryRangeEvent(kind="introduced", version="2.5"),
                    AdvisoryRangeEvent(kind="fixed", version="4"),
                ],
            )
        ],
    )
    second = finding(
        direct=True,
        fixed=["3"],
        ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="3"),
                ],
            )
        ],
    )
    assert proposed_fix_version([first, second]) == ("4", True)


def test_no_proposal_when_any_fix_is_unknown_or_unverified() -> None:
    """Label partial fixes and avoid claiming unsupported boundaries are resolved."""
    fixed = finding(direct=True, fixed=["2"])
    assert proposed_fix_version([fixed, finding(direct=True, fixed=[])]) == ("2", False)
    assert proposed_fix_version([fixed, finding(direct=True, fixed=["3"])]) == (None, False)
    assert proposed_fix_version([fixed, finding(direct=True, fixed=["invalid"])]) == ("2", False)
    assert proposed_fix_version([]) == (None, False)
