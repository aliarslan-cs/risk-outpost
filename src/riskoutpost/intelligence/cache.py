"""Cache independent intelligence lookups without hiding provider failures."""

from collections import OrderedDict
from collections.abc import Callable, Hashable
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock
from time import monotonic
from typing import Generic, TypeVar

from riskoutpost.domain.models import AdvisoryEvidence, DependencyRecord
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.settings import get_settings

T = TypeVar("T")
_MAX_ENTRIES = 1024


@dataclass(frozen=True)
class CachedResult(Generic[T]):
    """Return a provider result with its retrieval time and cache age."""

    value: T
    retrieved_at: datetime
    age_seconds: float
    cache_hit: bool


@dataclass(frozen=True)
class _Entry(Generic[T]):
    """Store a successful result with wall-clock and monotonic retrieval times."""

    value: T
    retrieved_at: datetime
    stored_at: float


class _Cache(Generic[T]):
    """Store a bounded set of successful results for one provider."""

    def __init__(self, ttl_seconds: int) -> None:
        """Create an empty cache with the supplied lifetime."""
        self._ttl_seconds = ttl_seconds
        self._entries: OrderedDict[tuple[Hashable, ...], _Entry[T]] = OrderedDict()
        self._lock = Lock()

    def get(
        self,
        key: tuple[Hashable, ...],
        fetch: Callable[[], T],
        *,
        valid: Callable[[T], bool] | None = None,
    ) -> CachedResult[T]:
        """Return a fresh entry or fetch a replacement, propagating failures."""
        # Serialize cache misses so concurrent callers cannot duplicate a refresh.
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                age = monotonic() - entry.stored_at
                if 0 <= age < self._ttl_seconds and (valid is None or valid(entry.value)):
                    self._entries.move_to_end(key)
                    return CachedResult(deepcopy(entry.value), entry.retrieved_at, age, True)
                del self._entries[key]
            value = fetch()
            retrieved_at = datetime.now(UTC)
            if self._ttl_seconds > 0:
                self._entries[key] = _Entry(deepcopy(value), retrieved_at, monotonic())
                if len(self._entries) > _MAX_ENTRIES:
                    self._entries.popitem(last=False)
            return CachedResult(value, retrieved_at, 0.0, False)


class IntelligenceCache:
    """Cache typed provider results independently of orchestration and transport."""

    def __init__(self, *, ttl_seconds: int | None = None) -> None:
        """Use the configured lifetime unless an explicit lifetime is provided."""
        ttl = get_settings().cache_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl < 0:
            raise ValueError("ttl_seconds must not be negative")
        self._ttl_seconds = ttl
        self._osv: _Cache[list[AdvisoryEvidence]] = _Cache(ttl)
        self._nvd: _Cache[nvd.NVDResult] = _Cache(ttl)
        self._epss: _Cache[epss.EPSSResult] = _Cache(ttl)
        self._kev: _Cache[kev.KEVResult] = _Cache(ttl)

    @property
    def ttl_seconds(self) -> int:
        """Return the cache lifetime configured for this instance."""
        return self._ttl_seconds

    def query_advisories(
        self, dependency: DependencyRecord
    ) -> CachedResult[list[AdvisoryEvidence]]:
        """Retrieve OSV advisories keyed by ecosystem, package, and version."""
        key = (dependency.ecosystem, dependency.name, dependency.version)
        return self._osv.get(key, lambda: osv.query_advisories(dependency))

    def get_cvss(self, cve_id: str) -> CachedResult[nvd.NVDResult]:
        """Retrieve NVD CVSS metadata for a CVE."""
        return self._nvd.get((cve_id,), lambda: nvd.get_cvss(cve_id))

    def get_score(self, cve_id: str) -> CachedResult[epss.EPSSResult]:
        """Retrieve FIRST EPSS data for a CVE."""
        return self._epss.get((cve_id,), lambda: epss.get_score(cve_id))

    def get_kev(
        self, cve_id: str, *, max_catalog_age: timedelta = timedelta(days=30)
    ) -> CachedResult[kev.KEVResult]:
        """Retrieve CISA KEV data without serving an out-of-date catalog."""
        if max_catalog_age < timedelta(0):
            raise ValueError("max_catalog_age must not be negative")

        def catalog_is_fresh(result: kev.KEVResult) -> bool:
            """Check catalog release age independently of the cache lifetime."""
            age = datetime.now(UTC) - result.catalog_released_at
            return timedelta(0) <= age <= max_catalog_age

        return self._kev.get(
            (cve_id, max_catalog_age),
            lambda: kev.get_kev(cve_id, max_catalog_age=max_catalog_age),
            valid=catalog_is_fresh,
        )
