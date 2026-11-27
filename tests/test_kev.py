"""Contract tests for the CISA KEV feed lookup."""

import json
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from riskoutpost.intelligence import kev

CVE = "CVE-2021-44228"


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic timeout configuration."""
    monkeypatch.setattr(kev, "get_settings", lambda: SimpleNamespace(provider_timeout_seconds=4.0))


def catalog(*, entries: list[dict], age: timedelta = timedelta(days=1)) -> dict:
    """Build a catalog with a configurable release age."""
    return {
        "catalogVersion": "2026.01.01",
        "dateReleased": (datetime.now(UTC) - age).isoformat(),
        "count": len(entries),
        "vulnerabilities": entries,
    }


def test_match_and_nonmatch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return KEV evidence with feed provenance for matches and non-matches."""
    data = catalog(entries=[{"cveID": CVE, "dateAdded": "2021-12-10"}])

    def open_feed(request: Request, *, timeout: float) -> BytesIO:
        """Return the catalog after checking request configuration."""
        assert request.full_url == kev._FEED_URL
        assert timeout == 4.0
        return BytesIO(json.dumps(data).encode())

    monkeypatch.setattr(kev, "urlopen", open_feed)
    result = kev.get_kev(CVE)
    assert result.evidence.listed
    assert str(result.evidence.date_added) == "2021-12-10"
    assert result.catalog_version == "2026.01.01"
    assert result.catalog_released_at.tzinfo is not None
    assert result.evidence.provenance.provider == "CISA KEV"
    absent = kev.get_kev("CVE-2020-0001")
    assert not absent.evidence.listed and absent.evidence.date_added is None


@pytest.mark.parametrize("age", [timedelta(days=31), timedelta(days=-1)])
def test_stale_or_future_catalog_fails(monkeypatch: pytest.MonkeyPatch, age: timedelta) -> None:
    """Do not treat stale or future-dated catalogs as reliable evidence."""
    data = catalog(entries=[], age=age)
    monkeypatch.setattr(kev, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps(data).encode()))
    with pytest.raises(kev.KEVError, match="stale or in the future"):
        kev.get_kev(CVE)


def test_freshness_window_can_be_overridden(monkeypatch: pytest.MonkeyPatch) -> None:
    """Apply the caller's freshness limit to the release time."""
    data = catalog(entries=[], age=timedelta(days=31))
    monkeypatch.setattr(kev, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps(data).encode()))
    assert not kev.get_kev(CVE, max_catalog_age=timedelta(days=32)).evidence.listed


def test_invalid_json_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject an invalid JSON catalog."""
    monkeypatch.setattr(kev, "urlopen", lambda *args, **kwargs: BytesIO(b"bad"))
    with pytest.raises(kev.KEVError, match="Invalid"):
        kev.get_kev(CVE)


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"catalogVersion": "1", "dateReleased": "bad", "count": 0, "vulnerabilities": []},
        {
            "catalogVersion": "1",
            "dateReleased": "2026-01-01T00:00:00",
            "count": 0,
            "vulnerabilities": [],
        },
        catalog(entries=[{"cveID": CVE, "dateAdded": "invalid"}]),
        {**catalog(entries=[]), "count": 1},
        catalog(entries=[{"cveID": CVE, "dateAdded": "2021-12-10"}] * 2),
    ],
)
def test_invalid_catalog_fails(monkeypatch: pytest.MonkeyPatch, data: dict) -> None:
    """Reject malformed, incomplete or ambiguous catalogs."""
    monkeypatch.setattr(kev, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps(data).encode()))
    with pytest.raises(kev.KEVError):
        kev.get_kev(CVE)


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timeout"),
        URLError("unavailable"),
        HTTPError("https://example.test", 503, "", None, None),
    ],
)
def test_refresh_failure_is_explicit(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    """Surface feed refresh failures instead of returning a non-match."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Raise the simulated provider failure."""
        raise error

    monkeypatch.setattr(kev, "urlopen", fail)
    with pytest.raises(kev.KEVError):
        kev.get_kev(CVE)


def test_invalid_inputs_are_rejected() -> None:
    """Reject invalid CVEs and negative freshness windows."""
    with pytest.raises(ValueError):
        kev.get_kev("bad")
    with pytest.raises(ValueError):
        kev.get_kev(CVE, max_catalog_age=timedelta(days=-1))
