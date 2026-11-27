"""Retrieve CVSS metadata from the NVD 2.0 API."""

import json
import re
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from pydantic import AnyHttpUrl, BaseModel, Field, ValidationError

from riskoutpost.domain.models import CvssEvidence, DomainModel, EvidenceProvenance
from riskoutpost.settings import get_settings

_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


class NVDError(RuntimeError):
    """Report an unavailable or malformed NVD response."""


class NVDRateLimitError(NVDError):
    """Report an NVD rate limit without treating it as an absent CVE."""


class NVDMetric(DomainModel):
    """Retain a CVSS score together with its upstream source and version."""

    version: str
    source: str
    metric_type: str
    evidence: CvssEvidence


class NVDResult(DomainModel):
    """Distinguish a missing CVE from a match without CVSS scores."""

    cve_id: str
    found: bool
    metrics: list[NVDMetric]
    provenance: EvidenceProvenance


class _CVSSData(BaseModel):
    """Validate the CVSS data needed from NVD."""

    version: str = Field(min_length=1)
    vectorString: str = Field(min_length=1)
    baseScore: float = Field(ge=0, le=10)


class _Metric(BaseModel):
    """Validate one NVD CVSS metric."""

    source: str = Field(min_length=1)
    type: str = Field(min_length=1)
    cvssData: _CVSSData


class _CVE(BaseModel):
    """Validate the CVE identifier and its available metrics."""

    id: str
    metrics: dict[str, list[_Metric]] = Field(default_factory=dict)


class _Vulnerability(BaseModel):
    """Validate one vulnerability entry."""

    cve: _CVE


class _Page(BaseModel):
    """Validate NVD pagination and vulnerability entries."""

    startIndex: int = Field(ge=0, strict=True)
    resultsPerPage: int = Field(ge=0, strict=True)
    totalResults: int = Field(ge=0, strict=True)
    vulnerabilities: list[_Vulnerability]


def get_cvss(cve_id: str) -> NVDResult:
    """Return all CVSS metrics for a CVE or raise an explicit provider error."""
    if not _CVE_ID.fullmatch(cve_id):
        raise ValueError("cve_id must be an uppercase CVE identifier")
    settings = get_settings()
    headers = {"Accept": "application/json"}
    if settings.nvd_api_key is not None:
        headers["apiKey"] = settings.nvd_api_key.get_secret_value()
    offset = 0
    total: int | None = None
    matches: list[_Vulnerability] = []
    while True:
        query = urlencode({"cveId": cve_id, "startIndex": offset})
        request = Request(f"{_API_URL}?{query}", headers=headers)
        try:
            with urlopen(request, timeout=settings.provider_timeout_seconds) as response:
                page = _Page.model_validate(json.load(response))
        except HTTPError as exc:
            if exc.code == 429:
                raise NVDRateLimitError("NVD rate limit exceeded") from exc
            raise NVDError(f"NVD request failed with HTTP {exc.code}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise NVDError("NVD request unavailable") from exc
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            raise NVDError("Invalid NVD response") from exc
        if page.startIndex != offset or (total is not None and page.totalResults != total):
            raise NVDError("Inconsistent NVD pagination")
        total = page.totalResults
        if (
            len(page.vulnerabilities) > page.resultsPerPage
            or offset + len(page.vulnerabilities) > total
        ):
            raise NVDError("Invalid NVD page size")
        if any(item.cve.id != cve_id for item in page.vulnerabilities):
            raise NVDError("NVD returned a different CVE")
        matches.extend(page.vulnerabilities)
        offset += len(page.vulnerabilities)
        if offset == total:
            break
        if not page.vulnerabilities:
            raise NVDError("Incomplete NVD pagination")
    provenance = EvidenceProvenance(
        provider="NVD",
        retrieved_at=datetime.now(UTC),
        source_url=AnyHttpUrl(f"https://nvd.nist.gov/vuln/detail/{cve_id}"),
    )
    metrics: list[NVDMetric] = []
    for item in matches:
        for entries in item.cve.metrics.values():
            for entry in entries:
                metrics.append(
                    NVDMetric(
                        version=entry.cvssData.version,
                        source=entry.source,
                        metric_type=entry.type,
                        evidence=CvssEvidence(
                            score=entry.cvssData.baseScore,
                            vector=entry.cvssData.vectorString,
                            provenance=provenance,
                        ),
                    )
                )
    return NVDResult(cve_id=cve_id, found=bool(matches), metrics=metrics, provenance=provenance)
