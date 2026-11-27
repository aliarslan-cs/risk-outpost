"""Contract tests for OSV advisory retrieval."""

import json
from io import BytesIO
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from riskoutpost.domain.models import AdvisoryRange, DependencyRecord
from riskoutpost.intelligence import osv


@pytest.fixture
def dependency() -> DependencyRecord:
    """Provide a normalized PyPI dependency."""
    return DependencyRecord(name="example-pkg", ecosystem="PyPI", version="1.0", is_direct=True)


def vulnerability() -> dict[str, Any]:
    """Build an OSV advisory with multiple packages and range boundaries."""
    return {
        "id": "GHSA-123",
        "aliases": ["CVE-2025-1234"],
        "affected": [
            {
                "package": {"name": "Example_Pkg", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.2"},
                            {"introduced": "2.0"},
                            {"last_affected": "2.1"},
                        ],
                    }
                ],
                "versions": ["1.0"],
            },
            {
                "package": {"name": "other", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "99"}]}],
            },
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.com/advisory"}],
    }


def test_query_normalizes_osv_evidence_and_request(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserve matching ranges and provenance without mixing packages."""
    requests: list[tuple[Request, float]] = []

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Return a successful OSV response and capture the request."""
        requests.append((request, timeout))
        return BytesIO(json.dumps({"vulns": [vulnerability()]}).encode())

    monkeypatch.setattr(osv, "urlopen", open_response)
    evidence = osv.query_advisories(dependency, timeout_seconds=4.0)
    request, timeout = requests[0]
    assert request.full_url == "https://api.osv.dev/v1/query"
    assert request.method == "POST"
    assert json.loads(request.data or b"") == {
        "package": {"name": "example-pkg", "ecosystem": "PyPI"},
        "version": "1.0",
    }
    assert timeout == 4.0
    advisory = evidence[0]
    assert advisory.advisory_id == "GHSA-123"
    assert advisory.aliases == ["CVE-2025-1234"]
    assert advisory.affected_versions == ["1.0"]
    assert advisory.fixed_versions == ["1.2"]
    affected_range = advisory.affected_ranges[0]
    assert isinstance(affected_range, AdvisoryRange)
    assert [(event.kind, event.version) for event in affected_range.events] == [
        ("introduced", "0"),
        ("fixed", "1.2"),
        ("introduced", "2.0"),
        ("last_affected", "2.1"),
    ]
    assert str(advisory.references[0]) == "https://example.com/advisory"
    assert str(advisory.provenance.source_url) == "https://osv.dev/vulnerability/GHSA-123"
    assert advisory.provenance.provider == "OSV.dev"
    assert advisory.provenance.retrieved_at.utcoffset().total_seconds() == 0


@pytest.mark.parametrize("payload", [{}, {"vulns": []}])
def test_empty_response_is_not_an_error(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any]
) -> None:
    """Treat documented empty results as no matching advisories."""
    monkeypatch.setattr(
        osv, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps(payload).encode())
    )
    assert osv.query_advisories(dependency, timeout_seconds=1) == []


def test_default_timeout_uses_settings(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Apply the configured provider timeout when no override is supplied."""
    monkeypatch.setattr(osv, "get_settings", lambda: SimpleNamespace(provider_timeout_seconds=3.0))

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Verify the timeout passed to the HTTP client."""
        assert timeout == 3.0
        return BytesIO(b"{}")

    monkeypatch.setattr(osv, "urlopen", open_response)
    assert osv.query_advisories(dependency) == []


def test_pagination_collects_all_pages(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Follow OSV page tokens without losing earlier advisories."""
    first = vulnerability()
    second = vulnerability()
    second["id"] = "GHSA-456"
    pages = iter(
        [
            {"vulns": [first], "next_page_token": "next"},
            {"vulns": [second]},
        ]
    )
    queries: list[dict[str, Any]] = []

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Return the next page and record its query."""
        queries.append(json.loads(request.data or b""))
        return BytesIO(json.dumps(next(pages)).encode())

    monkeypatch.setattr(osv, "urlopen", open_response)
    assert [item.advisory_id for item in osv.query_advisories(dependency, timeout_seconds=1)] == [
        "GHSA-123",
        "GHSA-456",
    ]
    assert queries[1]["page_token"] == "next"


def test_versions_only_are_preserved(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Allow explicit affected versions when no range is supplied."""
    advisory = vulnerability()
    advisory["affected"] = [
        {"package": {"name": "example-pkg", "ecosystem": "PyPI"}, "versions": ["1.0"]}
    ]
    monkeypatch.setattr(
        osv, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps({"vulns": [advisory]}).encode())
    )
    result = osv.query_advisories(dependency, timeout_seconds=1)[0]
    assert result.affected_ranges == []
    assert result.affected_versions == ["1.0"]
    assert result.fixed_versions == []


def test_git_fix_is_not_a_package_version(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep Git fix commits in their range rather than claiming they are package versions."""
    advisory = vulnerability()
    advisory["affected"][0]["ranges"] = [
        {
            "type": "GIT",
            "repo": "https://example.com/repo",
            "events": [{"introduced": "0"}, {"fixed": "abcdef"}],
        }
    ]
    monkeypatch.setattr(
        osv, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps({"vulns": [advisory]}).encode())
    )
    result = osv.query_advisories(dependency, timeout_seconds=1)[0]
    assert result.fixed_versions == []
    affected_range = result.affected_ranges[0]
    assert isinstance(affected_range, AdvisoryRange)
    assert affected_range.repo == "https://example.com/repo"
    assert affected_range.events[1].version == "abcdef"


@pytest.mark.parametrize(
    "payload",
    [
        b"not-json",
        b"[]",
        b'{"error": "unavailable"}',
        b'{"vulns": null}',
        b'{"vulns": [{"id": "GHSA-1", "affected": []}]}',
        b'{"vulns": [{"id": "GHSA-1", "affected": [{"package": '
        b'{"name": "example-pkg", "ecosystem": "PyPI"}, "ranges": '
        b'[{"type": "ECOSYSTEM", "events": [{"unknown": "1"}]}]}]}]}',
        b'{"vulns": [{"id": "GHSA-1", "affected": [{"package": '
        b'{"name": "example-pkg", "ecosystem": "PyPI"}, "versions": [" "]}]}]}',
        b'{"vulns": [{"id": "GHSA-1", "affected": [{"package": '
        b'{"name": "example-pkg", "ecosystem": "PyPI"}, "ranges": '
        b'[{"type": "GIT", "events": [{"fixed": "abcdef"}]}]}]}]}',
    ],
)
def test_malformed_responses_fail_explicitly(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    """Reject malformed responses instead of returning an empty result."""
    monkeypatch.setattr(osv, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(osv.OSVError, match="Invalid OSV response"):
        osv.query_advisories(dependency, timeout_seconds=1)


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timed out"),
        URLError("unavailable"),
        HTTPError("https://api.osv.dev/v1/query", 503, "unavailable", None, None),
    ],
)
def test_unavailable_osv_fails_explicitly(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Surface timeouts and provider failures rather than returning clean results."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Simulate an unavailable provider."""
        raise error

    monkeypatch.setattr(osv, "urlopen", fail)
    with pytest.raises(osv.OSVError, match="OSV request failed"):
        osv.query_advisories(dependency, timeout_seconds=1)


def test_repeated_page_token_fails(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject repeated page tokens rather than looping or returning partial results."""
    payload = json.dumps({"vulns": [], "next_page_token": "same"}).encode()
    monkeypatch.setattr(osv, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(osv.OSVError, match="repeated a pagination token"):
        osv.query_advisories(dependency, timeout_seconds=1)


def test_later_page_failure_does_not_return_partial_results(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail the whole lookup if a later page is unavailable."""
    calls = 0

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Return one page before simulating a provider failure."""
        nonlocal calls
        calls += 1
        if calls == 1:
            return BytesIO(
                json.dumps({"vulns": [vulnerability()], "next_page_token": "2"}).encode()
            )
        raise URLError("unavailable")

    monkeypatch.setattr(osv, "urlopen", open_response)
    with pytest.raises(osv.OSVError, match="OSV request failed"):
        osv.query_advisories(dependency, timeout_seconds=1)


def test_mismatched_package_fails(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject a response with no evidence for the queried package."""
    advisory = vulnerability()
    advisory["affected"] = advisory["affected"][1:]
    monkeypatch.setattr(
        osv, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps({"vulns": [advisory]}).encode())
    )
    with pytest.raises(osv.OSVError, match="no matching package evidence"):
        osv.query_advisories(dependency, timeout_seconds=1)


def test_incomplete_matching_package_fails(
    dependency: DependencyRecord, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject incomplete matching records even when another record has ranges."""
    advisory = vulnerability()
    advisory["affected"].append({"package": {"name": "example-pkg", "ecosystem": "PyPI"}})
    monkeypatch.setattr(
        osv, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps({"vulns": [advisory]}).encode())
    )
    with pytest.raises(osv.OSVError, match="incomplete package evidence"):
        osv.query_advisories(dependency, timeout_seconds=1)
