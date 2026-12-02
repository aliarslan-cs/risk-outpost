"""Verify structured CVE routine matching and reviewed fallback mappings."""

import json
from datetime import UTC, datetime
from io import BytesIO

import pytest

from riskoutpost.analysis import vulnerable_locations
from riskoutpost.domain.models import AdvisoryEvidence, DependencyRecord, EvidenceProvenance


def _record() -> dict:
    """Build a published CVE record with an exact package-specific routine."""
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2025-1234", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": [{
            "collectionURL": "https://pypi.org",
            "packageName": "example",
            "versions": [{"version": "1.0", "status": "affected"}],
            "programRoutines": [{"name": "example.vulnerable"}],
        }]}},
    }


def _advisory() -> AdvisoryEvidence:
    """Associate an OSV advisory with a public CVE record."""
    return AdvisoryEvidence(
        advisory_id="GHSA-example",
        aliases=["CVE-2025-1234"],
        affected_versions=["1.0"],
        provenance=EvidenceProvenance(provider="OSV", retrieved_at=datetime.now(UTC)),
    )


def _dependency() -> DependencyRecord:
    """Return the version inventoried for the selected project."""
    return DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True)


def test_fetch_published_cve_record(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fetch a CVE by public ID without sending project data."""
    requests: list[str] = []

    def open_record(request: object, *, timeout: float) -> BytesIO:
        """Return a structured CVE response and capture the requested URL."""
        requests.append(getattr(request, "full_url"))
        assert timeout > 0
        return BytesIO(json.dumps(_record()).encode())

    monkeypatch.setattr(vulnerable_locations, "urlopen", open_record)
    record = vulnerable_locations._cve_record("CVE-2025-1234")
    assert record["cveMetadata"]["cveId"] == "CVE-2025-1234"
    assert requests == ["https://cveawg.mitre.org/api/cve/CVE-2025-1234"]


@pytest.mark.parametrize(
    "change", ["package", "collection", "version", "range", "conflict", "routine"]
)
def test_ambiguous_cve_locations_are_not_used(
    monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    """Reject routines that are not tied to an exact PyPI package, version and function."""
    record = _record()
    product = record["containers"]["cna"]["affected"][0]
    if change == "package":
        product["packageName"] = "other"
    elif change == "collection":
        product["collectionURL"] = "https://example.com"
    elif change == "version":
        product["versions"][0]["version"] = "2.0"
    elif change == "range":
        product["versions"][0]["lessThan"] = "2.0"
    elif change == "conflict":
        product["versions"].append({"version": "1.0", "status": "unaffected"})
    else:
        product["programRoutines"][0]["name"] = "vulnerable"
    monkeypatch.setattr(vulnerable_locations, "_cve_record", lambda cve: record)
    symbols, reason = vulnerable_locations.VulnerableLocations([]).find(_dependency(), _advisory())
    assert symbols == ()
    assert "mapping" in reason


def test_reviewed_mapping_is_used_when_cve_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Use an exact reviewed mapping without hiding a missing CVE response."""
    def unavailable(cve: str) -> dict:
        """Simulate an unavailable public CVE provider."""
        raise vulnerable_locations.CVELocationError("unavailable")

    monkeypatch.setattr(vulnerable_locations, "_cve_record", unavailable)
    mapping = vulnerable_locations.LocationMapping(
        advisory="CVE-2025-1234", package="Example", version="1.0",
        function="example.vulnerable", provenance="Reviewed advisory",
    )
    symbols, reason = vulnerable_locations.VulnerableLocations([mapping]).find(
        _dependency(), _advisory()
    )
    assert reason == ""
    assert symbols[0].symbol == "example.vulnerable"
    assert ".riskoutpost.yml" in symbols[0].provenance


def test_excess_cve_aliases_do_not_trigger_unbounded_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report unknown instead of fetching an unbounded number of public records."""
    def unexpected(cve: str) -> dict:
        """Reject unexpected external requests."""
        raise AssertionError("CVE lookup should be bounded")

    monkeypatch.setattr(vulnerable_locations, "_cve_record", unexpected)
    advisory = _advisory().model_copy(
        update={"aliases": [f"CVE-2025-{number:04}" for number in range(17)]}
    )
    symbols, reason = vulnerable_locations.VulnerableLocations([]).find(_dependency(), advisory)
    assert not symbols
    assert "lookup limit" in reason
