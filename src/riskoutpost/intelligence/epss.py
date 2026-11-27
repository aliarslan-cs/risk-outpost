"""Retrieve exploit probability scores from FIRST EPSS."""

import json
import re
from datetime import UTC, date, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from pydantic import AnyHttpUrl, BaseModel, Field, ValidationError

from riskoutpost.domain.models import DomainModel, EpssEvidence, EvidenceProvenance
from riskoutpost.settings import get_settings

_API_URL = "https://api.first.org/data/v1/epss"


class EPSSError(RuntimeError):
    """Report unavailable or invalid FIRST EPSS data."""


class EPSSResult(DomainModel):
    """Record a score or an explicit missing CVE result."""

    cve_id: str
    score_date: date | None
    evidence: EpssEvidence | None
    provenance: EvidenceProvenance


class _Score(BaseModel):
    """Validate a FIRST EPSS score row."""

    cve: str
    epss: float = Field(ge=0, le=1)
    percentile: float = Field(ge=0, le=1)
    date: date


class _Response(BaseModel):
    """Validate a complete FIRST EPSS query response."""

    status: str
    status_code: int = Field(alias="status-code", strict=True)
    total: int = Field(ge=0, strict=True)
    offset: int = Field(ge=0, strict=True)
    data: list[_Score]


def get_score(cve_id: str) -> EPSSResult:
    """Return a CVE's EPSS score and date, or an explicit absent result."""
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
        raise ValueError("cve_id must be an uppercase CVE identifier")
    url = f"{_API_URL}?{urlencode({'cve': cve_id})}"
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=get_settings().provider_timeout_seconds) as response:
            data = _Response.model_validate(json.load(response))
    except HTTPError as exc:
        raise EPSSError(f"FIRST EPSS request failed with HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise EPSSError("FIRST EPSS request unavailable") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        raise EPSSError("Invalid FIRST EPSS response") from exc
    if data.status != "OK" or data.status_code != 200:
        raise EPSSError("FIRST EPSS reported an unsuccessful response")
    if data.offset != 0 or data.total != len(data.data) or data.total > 1:
        raise EPSSError("Incomplete or ambiguous FIRST EPSS response")
    if data.data and data.data[0].cve != cve_id:
        raise EPSSError("FIRST EPSS returned a different CVE")
    provenance = EvidenceProvenance(
        provider="FIRST EPSS", retrieved_at=datetime.now(UTC), source_url=AnyHttpUrl(url)
    )
    score = data.data[0] if data.data else None
    return EPSSResult(
        cve_id=cve_id,
        score_date=score.date if score else None,
        evidence=(
            EpssEvidence(score=score.epss, percentile=score.percentile, provenance=provenance)
            if score
            else None
        ),
        provenance=provenance,
    )
