"""Ecosystem-neutral inputs for deterministic CI evaluation."""

import json
import re
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import Field, field_validator

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CvssEvidence,
    DependencyRecord,
    DomainModel,
    EpssEvidence,
    EvidenceLookupStatus,
    GateDecision,
    GateStatus,
    KevEvidence,
)

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")


def source_lookup_key(name: str, arguments: dict[str, Any]) -> str:
    """Canonicalize a provider request for per-lookup evidence reporting."""
    return json.dumps({"name": name, "arguments": arguments}, sort_keys=True, separators=(",", ":"))


def candidate_metadata_warning(dependency: DependencyRecord) -> str:
    """Describe a correction to an agent's dependency metadata."""
    identity = f"{dependency.ecosystem}:{dependency.name}:{dependency.version}"
    return (
        f"{identity}: agent-supplied scope or directness differed from "
        "the inventory; trusted inventory metadata was used."
    )


def advisory_cves(advisory: AdvisoryEvidence) -> list[str]:
    """Return all distinct CVE identifiers associated with an advisory."""
    return sorted(
        {
            identifier
            for identifier in (advisory.advisory_id, *advisory.aliases)
            if _CVE.fullmatch(identifier)
        }
    )


class AdvisoryLookup(DomainModel):
    """Distinguish a successful empty advisory lookup from a missing lookup."""

    dependency: DependencyRecord
    advisories: list[AdvisoryEvidence] | None


class FindingSignals(DomainModel):
    """Associate independently collected signals with an advisory."""

    dependency: DependencyRecord
    advisory_id: str = Field(min_length=1)
    cvss: CvssEvidence | None = None
    epss: EpssEvidence | None = None
    kev: KevEvidence | None = None


class SuggestedCandidate(DomainModel):
    """Describe an untrusted version suggestion for one advisory."""

    dependency: DependencyRecord
    advisory_id: str = Field(min_length=1, max_length=256)
    target_version: str = Field(min_length=1, max_length=256)


class GateRecommendation(DomainModel):
    """Capture a workflow's proposed gate outcome and its reasoning."""

    status: GateStatus
    rationale: str = Field(min_length=1, max_length=16000)
    candidates: list[SuggestedCandidate] = Field(default_factory=list, max_length=128)


class CIEvidence(DomainModel):
    """Evidence returned by a trusted workflow, independent of an agent's claims.

    Provider lookup IDs use source_lookup_key with the corresponding tool request.
    """

    commit_sha: str | None = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
    dependencies: list[DependencyRecord] | None
    advisory_lookups: list[AdvisoryLookup] = Field(default_factory=list)
    signals: list[FindingSignals] = Field(default_factory=list)
    source_errors: dict[str, str] = Field(default_factory=dict)
    source_observed_at: dict[str, datetime] = Field(default_factory=dict)
    source_lookups: dict[str, list[EvidenceLookupStatus]] = Field(default_factory=dict)
    recommendation: GateRecommendation | None = None
    recommendation_warnings: list[str] = Field(default_factory=list)

    @field_validator("source_observed_at")
    @classmethod
    def require_aware_timestamps(cls, values: dict[str, datetime]) -> dict[str, datetime]:
        if any(value.utcoffset() is None for value in values.values()):
            raise ValueError("Source observation timestamps must have a timezone")
        return values


class CIEvidenceWorkflow(Protocol):
    """Collect independently tracked evidence for an authorized repository commit."""

    def collect(self, repository: str, commit_sha: str | None) -> CIEvidence:
        """Return evidence or raise an explicit workflow error."""
        ...


class ProposedCandidate(DomainModel):
    """Bind a proposed version to one dependency and advisory."""

    dependency: DependencyRecord
    advisory_id: str = Field(min_length=1)
    target_version: str = Field(min_length=1)
    relies_on_candidate: bool = Field(default=False, strict=True)
    remediation_accepted: bool = Field(default=False, strict=True)


class CIDecision(DomainModel):
    """Return a versioned CI decision."""

    schema_version: Literal["1.0"] = "1.0"
    decision: GateDecision
    recommendation: GateRecommendation | None = None
    guardrail_status: GateStatus | None = None
    recommendation_warnings: list[str] = Field(default_factory=list)
