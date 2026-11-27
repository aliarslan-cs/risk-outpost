"""Tests for independently cached intelligence lookups."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from riskoutpost.domain.models import DependencyRecord, EvidenceProvenance, KevEvidence
from riskoutpost.intelligence import cache, epss, kev, nvd, osv

CVE = "CVE-2021-44228"
NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Provide a controllable monotonic clock for expiry checks."""
    now = [100.0]
    monkeypatch.setattr(cache, "monotonic", lambda: now[0])
    return now


@pytest.fixture
def provenance() -> EvidenceProvenance:
    """Provide a retrieval provenance for provider fixtures."""
    return EvidenceProvenance(provider="test", retrieved_at=NOW)


def test_cache_hits_expiry_and_failure(
    monkeypatch: pytest.MonkeyPatch, clock: list[float], provenance: EvidenceProvenance
) -> None:
    """Cache successful missing results, expire at the TTL, and propagate failures."""
    result = nvd.NVDResult(cve_id=CVE, found=False, metrics=[], provenance=provenance)
    fetch = Mock(side_effect=[result, nvd.NVDError("refresh failed"), result])
    monkeypatch.setattr(nvd, "get_cvss", fetch)
    client = cache.IntelligenceCache(ttl_seconds=60)

    first = client.get_cvss(CVE)
    clock[0] += 59
    hit = client.get_cvss(CVE)
    assert not first.cache_hit and first.age_seconds == 0
    assert hit.cache_hit and hit.age_seconds == 59 and hit.retrieved_at == first.retrieved_at
    assert not hit.value.found and fetch.call_count == 1
    clock[0] += 1
    with pytest.raises(nvd.NVDError, match="refresh failed"):
        client.get_cvss(CVE)
    assert not client.get_cvss(CVE).cache_hit
    assert fetch.call_count == 3


def test_configured_default_and_disabled_cache(
    monkeypatch: pytest.MonkeyPatch, clock: list[float], provenance: EvidenceProvenance
) -> None:
    """Use the configured lifetime and bypass caching when its value is zero."""
    monkeypatch.setattr(cache, "get_settings", lambda: SimpleNamespace(cache_ttl_seconds=3600))
    result = epss.EPSSResult(cve_id=CVE, score_date=None, evidence=None, provenance=provenance)
    fetch = Mock(return_value=result)
    monkeypatch.setattr(epss, "get_score", fetch)
    client = cache.IntelligenceCache()
    client.get_score(CVE)
    clock[0] += 3599
    assert client.get_score(CVE).cache_hit
    clock[0] += 1
    assert not client.get_score(CVE).cache_hit
    disabled = cache.IntelligenceCache(ttl_seconds=0)
    assert not disabled.get_score(CVE).cache_hit
    assert not disabled.get_score(CVE).cache_hit
    assert fetch.call_count == 4
    with pytest.raises(ValueError):
        cache.IntelligenceCache(ttl_seconds=-1)


def test_osv_keys_and_mutation_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Separate package versions and protect cached mutable results from callers."""
    fetch = Mock(side_effect=lambda dependency: [])
    monkeypatch.setattr(osv, "query_advisories", fetch)
    client = cache.IntelligenceCache(ttl_seconds=60)
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
    first = client.query_advisories(dependency)
    first.value.append(Mock())
    assert client.query_advisories(dependency).value == []
    assert client.query_advisories(dependency.model_copy(update={"version": "2"})).value == []
    assert client.query_advisories(dependency.model_copy(update={"ecosystem": "npm"})).value == []
    assert fetch.call_count == 3


def test_cache_evicts_least_recently_used_entry(
    monkeypatch: pytest.MonkeyPatch, provenance: EvidenceProvenance
) -> None:
    """Keep the per-provider cache bounded and preserve recently used entries."""
    monkeypatch.setattr(cache, "_MAX_ENTRIES", 2)
    fetch = Mock(
        side_effect=lambda cve_id: epss.EPSSResult(
            cve_id=cve_id, score_date=None, evidence=None, provenance=provenance
        )
    )
    monkeypatch.setattr(epss, "get_score", fetch)
    client = cache.IntelligenceCache(ttl_seconds=60)
    client.get_score("CVE-2020-0001")
    client.get_score("CVE-2020-0002")
    assert client.get_score("CVE-2020-0001").cache_hit
    client.get_score("CVE-2020-0003")
    assert client.get_score("CVE-2020-0001").cache_hit
    assert not client.get_score("CVE-2020-0002").cache_hit
    assert fetch.call_count == 4


def test_kev_catalog_freshness_and_query_options(
    monkeypatch: pytest.MonkeyPatch, provenance: EvidenceProvenance
) -> None:
    """Refresh a catalog when its release age exceeds the caller's limit."""

    class FrozenDatetime(datetime):
        """Provide a controllable UTC time for catalog freshness."""

        current = NOW

        @classmethod
        def now(cls, tz: object = None) -> datetime:
            """Return the test's current timestamp."""
            return cls.current

    monkeypatch.setattr(cache, "datetime", FrozenDatetime)
    result = kev.KEVResult(
        cve_id=CVE,
        catalog_version="1",
        catalog_released_at=NOW - timedelta(days=30) + timedelta(seconds=1),
        evidence=KevEvidence(listed=False, provenance=provenance),
    )
    fetch = Mock(side_effect=[result, kev.KEVError("stale catalog"), result])
    monkeypatch.setattr(kev, "get_kev", fetch)
    client = cache.IntelligenceCache(ttl_seconds=3600)
    assert not client.get_kev(CVE).cache_hit
    assert client.get_kev(CVE).cache_hit
    FrozenDatetime.current += timedelta(seconds=2)
    with pytest.raises(kev.KEVError, match="stale catalog"):
        client.get_kev(CVE)
    assert not client.get_kev(CVE, max_catalog_age=timedelta(days=31)).cache_hit
    assert fetch.call_count == 3
    with pytest.raises(ValueError):
        client.get_kev(CVE, max_catalog_age=timedelta(seconds=-1))


def test_concurrent_requests_share_a_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    """Avoid duplicate provider requests for concurrent lookups of the same key."""
    started = Event()
    release = Event()

    def fetch(dependency: DependencyRecord) -> list:
        """Pause the first request while another caller enters the cache."""
        started.set()
        assert release.wait(timeout=5)
        return []

    provider = Mock(side_effect=fetch)
    monkeypatch.setattr(osv, "query_advisories", provider)
    client = cache.IntelligenceCache(ttl_seconds=60)
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(client.query_advisories, dependency)
        assert started.wait(timeout=5)
        second = executor.submit(client.query_advisories, dependency)
        release.set()
        assert not first.result(timeout=5).cache_hit
        assert second.result(timeout=5).cache_hit
    assert provider.call_count == 1
