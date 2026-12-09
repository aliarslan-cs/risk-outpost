"""Retrieve and normalize vulnerability evidence from OSV.dev."""

import json
import logging
import math
import ssl
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Annotated, Literal, Self
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from packaging.utils import canonicalize_name
from pydantic import (
    AnyHttpUrl,
    BaseModel,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    AdvisoryRangeEvent,
    DependencyRecord,
    EvidenceProvenance,
)
from riskoutpost.settings import get_settings

_QUERY_URL = "https://api.osv.dev/v1/query"
_LOGGER = logging.getLogger(__name__)
_RETRY_DELAYS = (0.5, 1.0)
_MAX_RETRY_DELAY = 10.0
_RETRYABLE_HTTP_CODES = {408, 429, 500, 502, 503, 504}
_NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class OSVError(RuntimeError):
    """Report unavailable or invalid OSV advisory data."""


class _Package(BaseModel):
    """Identify a package in an OSV affected record."""

    name: _NonEmpty
    ecosystem: _NonEmpty


class _Range(BaseModel):
    """Validate an OSV range and retain its ordered events."""

    type: Literal["ECOSYSTEM", "SEMVER", "GIT"]
    events: list[dict[str, _NonEmpty]] = Field(min_length=1)
    repo: _NonEmpty | None = None

    @field_validator("events")
    @classmethod
    def validate_events(cls, events: list[dict[str, str]]) -> list[dict[str, str]]:
        """Reject unknown, ambiguous, or empty event boundaries."""
        for event in events:
            if (
                len(event) != 1
                or next(iter(event))
                not in {
                    "introduced",
                    "fixed",
                    "last_affected",
                    "limit",
                }
                or not next(iter(event.values())).strip()
            ):
                raise ValueError("invalid OSV range event")
        return events

    @model_validator(mode="after")
    def validate_repo(self) -> Self:
        """Require a repository to interpret Git commit boundaries."""
        if self.type == "GIT" and self.repo is None:
            raise ValueError("GIT ranges require a repository")
        return self


class _Affected(BaseModel):
    """Validate package-specific OSV version evidence."""

    package: _Package
    ranges: list[_Range] = Field(default_factory=list)
    versions: list[_NonEmpty] = Field(default_factory=list)


class _Reference(BaseModel):
    """Validate an advisory reference URL."""

    url: AnyHttpUrl


class _Vulnerability(BaseModel):
    """Validate the OSV fields needed for advisory evidence."""

    id: _NonEmpty
    aliases: list[_NonEmpty] = Field(default_factory=list)
    affected: list[_Affected] = Field(min_length=1)
    references: list[_Reference] = Field(default_factory=list)


class _Response(BaseModel):
    """Validate one page of an OSV query response."""

    vulns: list[_Vulnerability] = Field(default_factory=list)
    next_page_token: _NonEmpty | None = None


def _retry_delay(exc: OSError, delay: float) -> float | None:
    """Return a bounded delay for transient errors, respecting Retry-After."""
    if isinstance(exc, HTTPError):
        if exc.code not in _RETRYABLE_HTTP_CODES:
            return None
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        if retry_after:
            try:
                seconds = float(retry_after)
            except ValueError:
                try:
                    retry_at = parsedate_to_datetime(retry_after)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=UTC)
                    seconds = (retry_at - datetime.now(UTC)).total_seconds()
                except (TypeError, ValueError, OverflowError):
                    return None
            if not math.isfinite(seconds) or seconds > _MAX_RETRY_DELAY:
                return None
            delay = max(delay, seconds)
    elif isinstance(exc, ssl.SSLError) or (
        isinstance(exc, URLError) and isinstance(exc.reason, ssl.SSLError)
    ):
        return None
    return delay


def _request_page(request: Request, timeout: float) -> object:
    """Request a page, retrying transient failures without returning partial data."""
    for attempt in range(len(_RETRY_DELAYS) + 1):
        try:
            with urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except (URLError, TimeoutError, OSError) as exc:
            delay = (
                _retry_delay(exc, _RETRY_DELAYS[attempt]) if attempt < len(_RETRY_DELAYS) else None
            )
            if delay is None:
                raise OSVError(f"OSV request failed: {exc}") from exc
            if isinstance(exc, HTTPError):
                exc.close()
            _LOGGER.warning("OSV request failed; retrying in %.1f seconds", delay)
            time.sleep(delay)
    raise AssertionError("unreachable")


def _matches_package(package: _Package, dependency: DependencyRecord) -> bool:
    """Compare package names using PyPI normalization only for PyPI."""
    if package.ecosystem != dependency.ecosystem:
        return False
    if package.ecosystem == "PyPI":
        return canonicalize_name(package.name) == canonicalize_name(dependency.name)
    return package.name == dependency.name


def _normalize(
    vulnerability: _Vulnerability, dependency: DependencyRecord, retrieved_at: datetime
) -> AdvisoryEvidence:
    """Preserve the selected package's ranges, versions, identifiers, and provenance."""
    affected = [
        item for item in vulnerability.affected if _matches_package(item.package, dependency)
    ]
    if not affected:
        raise OSVError(f"OSV advisory {vulnerability.id!r} has no matching package evidence")
    ranges: list[str | AdvisoryRange] = []
    versions: list[str] = []
    fixed: list[str] = []
    for item in affected:
        if not item.ranges and not item.versions:
            raise OSVError(f"OSV advisory {vulnerability.id!r} has incomplete package evidence")
        versions.extend(item.versions)
        for item_range in item.ranges:
            events = []
            for event in item_range.events:
                kind, version = next(iter(event.items()))
                events.append(AdvisoryRangeEvent.model_validate({"kind": kind, "version": version}))
                if kind == "fixed" and item_range.type != "GIT":
                    fixed.append(version)
            ranges.append(AdvisoryRange(type=item_range.type, events=events, repo=item_range.repo))
    try:
        return AdvisoryEvidence(
            advisory_id=vulnerability.id,
            aliases=vulnerability.aliases,
            affected_ranges=ranges,
            affected_versions=list(dict.fromkeys(versions)),
            fixed_versions=list(dict.fromkeys(fixed)),
            references=[reference.url for reference in vulnerability.references],
            provenance=EvidenceProvenance(
                provider="OSV.dev",
                retrieved_at=retrieved_at,
                source_url=AnyHttpUrl(
                    f"https://osv.dev/vulnerability/{quote(vulnerability.id, safe='')}"
                ),
            ),
        )
    except ValidationError as exc:
        raise OSVError(f"Invalid evidence for OSV advisory {vulnerability.id!r}") from exc


def query_advisories(
    dependency: DependencyRecord, *, timeout_seconds: float | None = None
) -> list[AdvisoryEvidence]:
    """Query all OSV pages for a dependency or raise OSVError on incomplete evidence."""
    timeout = (
        get_settings().provider_timeout_seconds if timeout_seconds is None else timeout_seconds
    )
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout_seconds must be finite and greater than zero")
    query: dict[str, object] = {
        "package": {"name": dependency.name, "ecosystem": dependency.ecosystem},
        "version": dependency.version,
    }
    results: list[AdvisoryEvidence] = []
    seen_tokens: set[str] = set()
    while True:
        request = Request(
            _QUERY_URL,
            data=json.dumps(query).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            payload = _request_page(request, timeout)
            if not isinstance(payload, dict) or (payload and "vulns" not in payload):
                raise OSVError("Invalid OSV response: expected an object containing vulns")
            page = _Response.model_validate(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            raise OSVError(f"Invalid OSV response: {exc}") from exc
        retrieved_at = datetime.now(UTC)
        results.extend(_normalize(item, dependency, retrieved_at) for item in page.vulns)
        token = page.next_page_token
        if token is None:
            return results
        if token in seen_tokens:
            raise OSVError("OSV response repeated a pagination token")
        seen_tokens.add(token)
        query["page_token"] = token
