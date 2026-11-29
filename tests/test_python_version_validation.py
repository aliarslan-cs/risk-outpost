"""Check proposed versions against PyPI and OSV-style evidence."""

from datetime import UTC, datetime

import pytest

from riskoutpost.analysis.python_version_validation import PyPICandidateVersionValidator
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    AdvisoryRangeEvent,
    DependencyRecord,
    EvidenceProvenance,
    ValidationState,
)
from riskoutpost.domain.ports import RegistryVersionEvidence
from riskoutpost.intelligence.pypi import PyPIError

PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=datetime(2026, 1, 1, tzinfo=UTC))
DEPENDENCY = DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True)


class Registry:
    def __init__(self, exists: bool = True, unavailable: bool = False) -> None:
        self.exists = exists
        self.unavailable = unavailable

    def check_version(self, dependency: DependencyRecord, version: str) -> RegistryVersionEvidence:
        if self.unavailable:
            raise PyPIError("unavailable")
        return RegistryVersionEvidence(exists=self.exists, provenance=PROVENANCE)


def advisory(*events: tuple[str, str], versions: list[str] | None = None) -> AdvisoryEvidence:
    return AdvisoryEvidence(
        advisory_id="TEST-1",
        affected_ranges=[
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[AdvisoryRangeEvent(kind=kind, version=version) for kind, version in events],
            )
        ],
        affected_versions=versions or [],
        provenance=PROVENANCE,
    )


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("1.0", ValidationState.INVALID),
        ("1.5", ValidationState.INVALID),
        ("2.0", ValidationState.VALID),
        ("2.5", ValidationState.VALID),
        ("3.0", ValidationState.INVALID),
        ("4.0", ValidationState.VALID),
    ],
)
def test_fixed_intervals_and_reintroductions(target: str, expected: ValidationState) -> None:
    evidence = advisory(
        ("introduced", "0"), ("fixed", "2.0"), ("introduced", "3.0"), ("fixed", "4.0")
    )
    result = PyPICandidateVersionValidator(Registry()).validate(DEPENDENCY, evidence, target)
    assert result.registry_status is ValidationState.VALID
    assert result.advisory_status is expected


def test_explicit_affected_version_overrides_fixed_interval() -> None:
    evidence = advisory(("introduced", "0"), ("fixed", "2.0"), versions=["2.1"])
    result = PyPICandidateVersionValidator(Registry()).validate(DEPENDENCY, evidence, "2.1")
    assert result.advisory_status is ValidationState.INVALID
    assert "VERSION_AFFECTED" in result.reason_codes


@pytest.mark.parametrize(
    "evidence",
    [
        advisory(("introduced", "0"), ("last_affected", "2.0")),
        advisory(("introduced", "0"), ("limit", "2.0")),
        advisory(("introduced", "0"), ("fixed", "2.0"), ("introduced", "1.5")),
        AdvisoryEvidence(advisory_id="TEST-1", affected_ranges=["<2"], provenance=PROVENANCE),
    ],
)
def test_incomplete_or_ambiguous_evidence_is_unknown(evidence: AdvisoryEvidence) -> None:
    result = PyPICandidateVersionValidator(Registry()).validate(DEPENDENCY, evidence, "3.0")
    assert result.advisory_status is ValidationState.UNKNOWN


def test_registry_failure_and_missing_version_are_distinct() -> None:
    evidence = advisory(("introduced", "0"), ("fixed", "2.0"))
    missing = PyPICandidateVersionValidator(Registry(exists=False)).validate(
        DEPENDENCY, evidence, "2.0"
    )
    unavailable = PyPICandidateVersionValidator(Registry(unavailable=True)).validate(
        DEPENDENCY, evidence, "2.0"
    )
    assert missing.registry_status is ValidationState.INVALID
    assert unavailable.registry_status is ValidationState.UNKNOWN
    assert "REGISTRY_UNAVAILABLE" in unavailable.reason_codes


def test_unsupported_git_range_cannot_validate_a_version() -> None:
    evidence = AdvisoryEvidence(
        advisory_id="TEST-1",
        affected_ranges=[
            AdvisoryRange(
                type="GIT",
                repo="https://example.invalid/repo",
                events=[AdvisoryRangeEvent(kind="introduced", version="0")],
            )
        ],
        provenance=PROVENANCE,
    )
    result = PyPICandidateVersionValidator(Registry()).validate(DEPENDENCY, evidence, "3.0")
    assert result.advisory_status is ValidationState.UNKNOWN


def test_invalid_installed_version_cannot_validate_an_upgrade() -> None:
    invalid = DEPENDENCY.model_copy(update={"version": "not-a-version"})
    result = PyPICandidateVersionValidator(Registry()).validate(
        invalid, advisory(("introduced", "0"), ("fixed", "2.0")), "2.0"
    )
    assert result.advisory_status is ValidationState.UNKNOWN
    assert "INVALID_INSTALLED_VERSION" in result.reason_codes
