"""Retrieve and validate CISA's known-exploited vulnerabilities catalog."""

import json
import re
from datetime import UTC, date, datetime, timedelta
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pydantic import AnyHttpUrl, BaseModel, Field, ValidationError, field_validator

from riskoutpost.domain.models import DomainModel, EvidenceProvenance, KevEvidence
from riskoutpost.settings import get_settings

_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class KEVError(RuntimeError):
    """Report an unavailable, stale, or invalid CISA catalog."""


class KEVResult(DomainModel):
    """Retain the catalog metadata accompanying a KEV match or non-match."""

    cve_id: str
    catalog_version: str
    catalog_released_at: datetime
    evidence: KevEvidence


class _Vulnerability(BaseModel):
    """Validate the KEV fields needed for an unambiguous lookup."""

    cveID: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")
    dateAdded: date


class _Catalog(BaseModel):
    """Validate catalog metadata and its complete vulnerability list."""

    catalogVersion: str = Field(min_length=1)
    dateReleased: datetime
    count: int = Field(ge=0, strict=True)
    vulnerabilities: list[_Vulnerability]

    @field_validator("dateReleased")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        """Require a catalog release time with a timezone."""
        if value.utcoffset() is None:
            raise ValueError("catalog release time must include a timezone")
        return value


def get_kev(cve_id: str, *, max_catalog_age: timedelta = timedelta(days=30)) -> KEVResult:
    """Look up a CVE in a complete, sufficiently recent CISA catalog."""
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("cve_id must be an uppercase CVE identifier")
    if max_catalog_age < timedelta(0):
        raise ValueError("max_catalog_age must not be negative")
    request = Request(_FEED_URL, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=get_settings().provider_timeout_seconds) as response:
            catalog = _Catalog.model_validate(json.load(response))
    except HTTPError as exc:
        raise KEVError(f"CISA KEV request failed with HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise KEVError("CISA KEV request unavailable") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        raise KEVError("Invalid CISA KEV catalog") from exc
    retrieved_at = datetime.now(UTC)
    age = retrieved_at - catalog.dateReleased
    if age < timedelta(0) or age > max_catalog_age:
        raise KEVError("CISA KEV catalog release time is stale or in the future")
    ids = [entry.cveID for entry in catalog.vulnerabilities]
    if catalog.count != len(ids) or len(set(ids)) != len(ids):
        raise KEVError("Incomplete or ambiguous CISA KEV catalog")
    match = next((entry for entry in catalog.vulnerabilities if entry.cveID == cve_id), None)
    provenance = EvidenceProvenance(
        provider="CISA KEV", retrieved_at=retrieved_at, source_url=AnyHttpUrl(_FEED_URL)
    )
    return KEVResult(
        cve_id=cve_id,
        catalog_version=catalog.catalogVersion,
        catalog_released_at=catalog.dateReleased,
        evidence=KevEvidence(
            listed=match is not None,
            date_added=match.dateAdded if match else None,
            provenance=provenance,
        ),
    )
