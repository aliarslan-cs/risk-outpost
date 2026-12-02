"""Validated domain contracts shared by RiskOutpost workflows."""

import re
from datetime import date, datetime
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator, model_validator


def _require_aware_timestamp(value: datetime) -> datetime:
    """Reject timestamps that do not identify a timezone."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value


class DomainModel(BaseModel):
    """Base model that rejects undeclared fields and trims string values."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DependencyScope(StrEnum):
    """Classify a dependency's use in the repository."""

    RUNTIME = "runtime"
    DEVELOPMENT = "development"
    TEST = "test"
    OPTIONAL = "optional"
    UNKNOWN = "unknown"


class DependencyRecord(DomainModel):
    """Describe a normalized direct or transitive dependency."""

    name: str = Field(min_length=1)
    ecosystem: str = Field(min_length=1)
    version: str = Field(min_length=1)
    scope: DependencyScope = DependencyScope.UNKNOWN
    is_direct: bool


class EvidenceProvenance(DomainModel):
    """Identify the origin and retrieval time of evidence."""

    provider: str = Field(min_length=1)
    retrieved_at: datetime
    source_url: AnyHttpUrl | None = None

    @field_validator("retrieved_at")
    @classmethod
    def validate_retrieved_at(cls, value: datetime) -> datetime:
        """Require an unambiguous retrieval timestamp."""
        return _require_aware_timestamp(value)


class EvidenceSourceState(StrEnum):
    """Describe whether a source contributed evidence to a run."""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_REQUESTED = "not_requested"


class CacheMetadata(DomainModel):
    """Describe the provider retrieval and cache state at tool response time."""

    retrieved_at: datetime
    age_seconds: float = Field(ge=0, allow_inf_nan=False)
    cache_hit: bool = Field(strict=True)
    ttl_seconds: int = Field(ge=0, le=86400, strict=True)
    provider_expires_at: datetime | None = None

    @field_validator("retrieved_at", "provider_expires_at")
    @classmethod
    def validate_times(cls, value: datetime | None) -> datetime | None:
        """Require timezone-aware retrieval and provider expiry times."""
        return _require_aware_timestamp(value) if value is not None else None

    @model_validator(mode="after")
    def validate_cache_hit(self) -> Self:
        """Reject a cache hit when caching is disabled."""
        if self.cache_hit and self.ttl_seconds == 0:
            raise ValueError("disabled cache cannot return a hit")
        return self


class EvidenceLookupStatus(DomainModel):
    """Report one independently required provider lookup."""

    lookup: str = Field(min_length=1, max_length=65536)
    state: EvidenceSourceState
    observed_at: datetime | None = None
    cache: CacheMetadata | None = None
    error: str | None = Field(default=None, min_length=1, max_length=1024)

    @field_validator("observed_at")
    @classmethod
    def validate_observed_at(cls, value: datetime | None) -> datetime | None:
        """Require an unambiguous observation time."""
        return _require_aware_timestamp(value) if value is not None else None

    @model_validator(mode="after")
    def validate_details(self) -> Self:
        """Require metadata for available lookups and an error for failures."""
        if self.state is EvidenceSourceState.AVAILABLE:
            if self.observed_at is None or self.cache is None or self.error is not None:
                raise ValueError("available lookup requires observation and cache metadata")
        elif self.state is EvidenceSourceState.UNAVAILABLE:
            if self.error is None:
                raise ValueError("unavailable lookup requires an error")
        else:
            raise ValueError("required lookups must be available or unavailable")
        return self


class EvidenceSourceStatus(DomainModel):
    """Record successful, failed, or intentionally skipped evidence retrieval."""

    provider: str = Field(min_length=1)
    state: EvidenceSourceState
    retrieved_at: datetime | None = None
    error: str | None = Field(default=None, min_length=1)
    lookups: list[EvidenceLookupStatus] = Field(default_factory=list)

    @field_validator("retrieved_at")
    @classmethod
    def validate_retrieved_at(cls, value: datetime | None) -> datetime | None:
        """Require a timezone when a retrieval timestamp is present."""
        return _require_aware_timestamp(value) if value is not None else None

    @model_validator(mode="after")
    def validate_state_details(self) -> Self:
        """Ensure source state agrees with its timestamp and error details."""
        if self.state is EvidenceSourceState.AVAILABLE:
            if self.retrieved_at is None or self.error is not None:
                raise ValueError("available sources require a timestamp and no error")
        elif self.state is EvidenceSourceState.UNAVAILABLE:
            if self.error is None:
                raise ValueError("unavailable sources require an error")
        elif self.retrieved_at is not None or self.error is not None:
            raise ValueError("not-requested sources cannot have retrieval details")
        return self


class AdvisoryRangeEvent(DomainModel):
    """Preserve an ordered advisory range boundary."""

    kind: Literal["introduced", "fixed", "last_affected", "limit"]
    version: str = Field(min_length=1)


class AdvisoryRange(DomainModel):
    """Describe an upstream version range without changing its semantics."""

    type: Literal["ECOSYSTEM", "SEMVER", "GIT"]
    events: list[AdvisoryRangeEvent] = Field(min_length=1)
    repo: str | None = None


class AdvisoryEvidence(DomainModel):
    """Capture affected and fixed versions from an advisory source."""

    advisory_id: str = Field(min_length=1)
    affected_ranges: list[str | AdvisoryRange] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    references: list[AnyHttpUrl] = Field(default_factory=list)
    provenance: EvidenceProvenance

    @model_validator(mode="after")
    def validate_affected_evidence(self) -> Self:
        """Require a range or explicit affected versions."""
        if not self.affected_ranges and not self.affected_versions:
            raise ValueError("advisory requires affected ranges or versions")
        return self


class CvssEvidence(DomainModel):
    """Represent CVSS severity data and its source."""

    score: float = Field(ge=0, le=10)
    vector: str | None = None
    provenance: EvidenceProvenance


class EpssEvidence(DomainModel):
    """Represent an EPSS exploitation probability and its source."""

    score: float = Field(ge=0, le=1)
    percentile: float | None = Field(default=None, ge=0, le=1)
    provenance: EvidenceProvenance


class KevEvidence(DomainModel):
    """Represent whether an advisory is listed in CISA KEV."""

    listed: bool
    date_added: date | None = None
    provenance: EvidenceProvenance


class ReachabilityState(StrEnum):
    """Describe the analyzer's conclusion within its declared scope."""

    REACHABLE = "reachable"
    NOT_FOUND_IN_SCOPE = "not_found_in_scope"
    UNKNOWN = "unknown"


class CallSite(DomainModel):
    """Locate a statically observed dependency call or import."""

    path: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)
    symbol: str | None = Field(default=None, min_length=1)
    scope: DependencyScope = DependencyScope.UNKNOWN


class LibraryUsageEvidence(DomainModel):
    """Report observed library call paths without asserting vulnerability reachability."""

    state: Literal["observed", "unknown"]
    call_paths: list[list[CallSite]] = Field(default_factory=list)
    analysis_scope: str = Field(min_length=1)
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_usage_details(self) -> Self:
        """Require observed paths or an explanation for inconclusive usage."""
        if self.state == "observed" and (
            not self.call_paths or any(not path for path in self.call_paths)
        ):
            raise ValueError("observed usage requires nonempty call paths")
        if self.state == "unknown" and (self.call_paths or not self.limitations):
            raise ValueError("unknown usage requires a limitation and no call paths")
        return self


class ReachabilityEvidence(DomainModel):
    """Record a bounded reachability result and supporting call sites."""

    state: ReachabilityState
    analysis_scope: str = Field(min_length=1)
    analyzer: str = Field(min_length=1)
    analyzer_version: str = Field(min_length=1)
    commit_sha: str | None = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
    call_sites: list[CallSite] = Field(default_factory=list)
    library_usage: LibraryUsageEvidence | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    unknown_reason: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def validate_reachability_details(self) -> Self:
        """Require evidence for reachable findings and a reason for unknown ones."""
        if self.state is ReachabilityState.REACHABLE and not self.call_sites:
            raise ValueError("reachable results require at least one call site")
        if self.state is ReachabilityState.NOT_FOUND_IN_SCOPE and self.call_sites:
            raise ValueError("not_found_in_scope results cannot contain call sites")
        if self.state is ReachabilityState.UNKNOWN and self.unknown_reason is None:
            raise ValueError("unknown results require an explanation")
        if self.state is not ReachabilityState.UNKNOWN and self.unknown_reason is not None:
            raise ValueError("only unknown results can include an unknown reason")
        return self


class ValidationState(StrEnum):
    """Describe the result of a deterministic candidate-version check."""

    VALID = "valid"
    INVALID = "invalid"
    UNKNOWN = "unknown"


class CandidateFix(DomainModel):
    """Describe a proposed version and the evidence validating it."""

    target_version: str = Field(min_length=1)
    registry_status: ValidationState = ValidationState.UNKNOWN
    advisory_status: ValidationState = ValidationState.UNKNOWN
    registry_evidence: EvidenceProvenance | None = None
    advisory_evidence: EvidenceProvenance | None = None
    reason_codes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_supporting_evidence(self) -> Self:
        """Require provenance before either validation can be called valid."""
        if self.registry_status is ValidationState.VALID and self.registry_evidence is None:
            raise ValueError("valid registry checks require provenance")
        if self.advisory_status is ValidationState.VALID and self.advisory_evidence is None:
            raise ValueError("valid advisory checks require provenance")
        return self


class Finding(DomainModel):
    """Combine a dependency, advisory, risk signals, and reachability result."""

    finding_id: str = Field(min_length=1)
    dependency: DependencyRecord
    advisory: AdvisoryEvidence
    cvss: CvssEvidence | None = None
    epss: EpssEvidence | None = None
    kev: KevEvidence | None = None
    reachability: ReachabilityEvidence
    candidate_fix: CandidateFix | None = None


class RunMetadata(DomainModel):
    """Identify a repository analysis and record source completeness."""

    run_id: UUID
    repository: str = Field(min_length=1)
    commit_sha: str | None = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
    started_at: datetime
    policy_version: str = Field(min_length=1)
    analyzer_version: str = Field(min_length=1)
    evidence_sources: list[EvidenceSourceStatus] = Field(default_factory=list)

    @field_validator("started_at")
    @classmethod
    def validate_started_at(cls, value: datetime) -> datetime:
        """Require an unambiguous run start time."""
        return _require_aware_timestamp(value)


class GateStatus(StrEnum):
    """Represent the deterministic build-gate outcome."""

    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


class DecisionReason(DomainModel):
    """Provide a stable machine-readable code and human-readable explanation."""

    code: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")
    message: str = Field(min_length=1)


class RiskAcceptance(DomainModel):
    """Record a narrowly scoped, time-limited acceptance of one finding."""

    finding_id: str = Field(min_length=1, max_length=1024)
    reason: str = Field(min_length=1, max_length=2000)
    expires: date

    @field_validator("expires", mode="before")
    @classmethod
    def require_date(cls, value: object) -> object:
        """Accept only a calendar date, not timestamps or numeric coercions."""
        if type(value) is date or (
            isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)
        ):
            return value
        raise ValueError("expiry must be a YYYY-MM-DD date")


class GateDecision(DomainModel):
    """Return a gate outcome with findings and evidence completeness."""

    status: GateStatus
    reasons: list[DecisionReason] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    accepted_risks: list[RiskAcceptance] = Field(default_factory=list)
    run: RunMetadata
    evidence_complete: bool

    @model_validator(mode="after")
    def validate_decision_details(self) -> Self:
        """Require explanations for non-passing and incomplete decisions."""
        if self.status is not GateStatus.PASS and not self.reasons:
            raise ValueError("WARN and BLOCK decisions require at least one reason")
        unavailable_sources = [
            source
            for source in self.run.evidence_sources
            if source.state is EvidenceSourceState.UNAVAILABLE
        ]
        if self.evidence_complete and unavailable_sources:
            raise ValueError("evidence cannot be complete when a source is unavailable")
        return self
