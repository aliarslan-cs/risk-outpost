"""Contract tests for NVD CVSS retrieval."""

import json
from io import BytesIO
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request

import pytest
from pydantic import SecretStr

from riskoutpost.intelligence import nvd

CVE = "CVE-2024-1234"


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use deterministic settings without reading local secrets."""
    monkeypatch.setattr(
        nvd,
        "get_settings",
        lambda: SimpleNamespace(provider_timeout_seconds=3.0, nvd_api_key=SecretStr("test-key")),
    )


def page(offset: int, total: int, vulnerabilities: list[dict]) -> bytes:
    """Build an NVD page with explicit pagination."""
    return json.dumps(
        {
            "startIndex": offset,
            "resultsPerPage": 1,
            "totalResults": total,
            "vulnerabilities": vulnerabilities,
        }
    ).encode()


def test_cvss_results_preserve_sources_and_pagination(monkeypatch: pytest.MonkeyPatch) -> None:
    """Collect all pages and retain individual CVSS provenance."""
    requests: list[Request] = []
    metrics = {
        "cvssMetricV31": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": 9.8},
            }
        ]
    }

    def open_page(request: Request, *, timeout: float) -> BytesIO:
        """Return a page and check timeout and credentials."""
        assert timeout == 3.0
        assert request.get_header("Apikey") == "test-key"
        requests.append(request)
        offset = len(requests) - 1
        return BytesIO(page(offset, 2, [{"cve": {"id": CVE, "metrics": metrics}}]))

    monkeypatch.setattr(nvd, "urlopen", open_page)
    result = nvd.get_cvss(CVE)
    assert result.found and len(result.metrics) == 2
    assert result.metrics[0].version == "3.1"
    assert result.metrics[0].source == "nvd@nist.gov"
    assert result.metrics[0].evidence.score == 9.8
    assert str(result.provenance.source_url) == f"https://nvd.nist.gov/vuln/detail/{CVE}"
    assert parse_qs(urlparse(requests[1].full_url).query)["startIndex"] == ["1"]


@pytest.mark.parametrize("found", [True, False])
def test_absent_match_and_absent_metrics_are_distinct(
    monkeypatch: pytest.MonkeyPatch, found: bool
) -> None:
    """Differentiate an absent CVE from one without CVSS metrics."""
    entries = [{"cve": {"id": CVE}}] if found else []
    monkeypatch.setattr(
        nvd, "urlopen", lambda *args, **kwargs: BytesIO(page(0, len(entries), entries))
    )
    result = nvd.get_cvss(CVE)
    assert result.found is found
    assert result.metrics == []


@pytest.mark.parametrize(
    "payload", [b"bad json", b"{}", page(0, 1, []), page(0, 1, [{"cve": {"id": "CVE-2020-0001"}}])]
)
def test_invalid_or_incomplete_pages_fail(monkeypatch: pytest.MonkeyPatch, payload: bytes) -> None:
    """Reject malformed, incomplete or mismatched NVD results."""
    monkeypatch.setattr(nvd, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(nvd.NVDError):
        nvd.get_cvss(CVE)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (HTTPError("https://example.test", 429, "rate limit", None, None), nvd.NVDRateLimitError),
        (HTTPError("https://example.test", 503, "unavailable", None, None), nvd.NVDError),
        (URLError("unavailable"), nvd.NVDError),
        (TimeoutError("timeout"), nvd.NVDError),
    ],
)
def test_provider_failures_are_explicit(
    monkeypatch: pytest.MonkeyPatch, error: Exception, expected: type[Exception]
) -> None:
    """Surface rate limits, timeouts, and provider failures."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Raise the simulated provider error."""
        raise error

    monkeypatch.setattr(nvd, "urlopen", fail)
    with pytest.raises(expected):
        nvd.get_cvss(CVE)


def test_invalid_identifier_is_rejected() -> None:
    """Reject invalid CVE identifiers before making a request."""
    with pytest.raises(ValueError):
        nvd.get_cvss("not-a-cve")
