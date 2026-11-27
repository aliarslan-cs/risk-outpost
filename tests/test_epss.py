"""Contract tests for FIRST EPSS score retrieval."""

import json
from datetime import date
from io import BytesIO
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from riskoutpost.intelligence import epss

CVE = "CVE-2021-44228"


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic timeout configuration."""
    monkeypatch.setattr(epss, "get_settings", lambda: SimpleNamespace(provider_timeout_seconds=4.0))


def response(data: list[dict]) -> bytes:
    """Build a FIRST response for the given score rows."""
    return json.dumps(
        {"status": "OK", "status-code": 200, "total": len(data), "offset": 0, "data": data}
    ).encode()


def test_score_and_date_are_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return a validated score with score date and retrieval provenance."""
    row = {"cve": CVE, "epss": "0.91", "percentile": "0.99", "date": "2026-01-02"}

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Check the query and return an EPSS row."""
        assert request.full_url.endswith(f"?cve={CVE}")
        assert timeout == 4.0
        return BytesIO(response([row]))

    monkeypatch.setattr(epss, "urlopen", open_response)
    result = epss.get_score(CVE)
    assert result.score_date == date(2026, 1, 2)
    assert result.evidence is not None
    assert result.evidence.score == 0.91 and result.evidence.percentile == 0.99
    assert result.provenance.provider == "FIRST EPSS"
    assert result.provenance.retrieved_at.utcoffset().total_seconds() == 0


def test_missing_cve_is_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Represent a successful lookup without a score separately from failures."""
    monkeypatch.setattr(epss, "urlopen", lambda *args, **kwargs: BytesIO(response([])))
    result = epss.get_score(CVE)
    assert result.evidence is None and result.score_date is None


@pytest.mark.parametrize(
    "payload",
    [
        b"bad",
        b"{}",
        b'{"status":"error","status-code":200,"total":0,"offset":0,"data":[]}',
        b'{"status":"OK","status-code":200,"total":1,"offset":0,"data":[]}',
        response([{"cve": CVE, "epss": "1.1", "percentile": "0.1", "date": "2026-01-01"}]),
        response([{"cve": CVE, "epss": "0.1", "percentile": "0.1", "date": "bad"}]),
        response(
            [{"cve": "CVE-2020-0001", "epss": "0.1", "percentile": "0.1", "date": "2026-01-01"}]
        ),
    ],
)
def test_invalid_responses_fail(monkeypatch: pytest.MonkeyPatch, payload: bytes) -> None:
    """Reject malformed, incomplete or mismatched score responses."""
    monkeypatch.setattr(epss, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(epss.EPSSError):
        epss.get_score(CVE)


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timeout"),
        URLError("unavailable"),
        HTTPError("https://example.test", 503, "", None, None),
    ],
)
def test_provider_failures_are_explicit(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    """Surface timeouts and provider errors instead of a missing score."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Raise the simulated provider failure."""
        raise error

    monkeypatch.setattr(epss, "urlopen", fail)
    with pytest.raises(epss.EPSSError):
        epss.get_score(CVE)


def test_invalid_cve_is_rejected() -> None:
    """Reject an invalid identifier before a request is made."""
    with pytest.raises(ValueError):
        epss.get_score("bad")
