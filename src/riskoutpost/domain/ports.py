"""Ecosystem-neutral interfaces for dependency analysis and verification."""

from pathlib import Path
from typing import Protocol

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CandidateFix,
    DependencyRecord,
    DomainModel,
    EvidenceProvenance,
    ReachabilityEvidence,
)


class DependencyInventory(Protocol):
    """Read dependencies from an ecosystem-specific project input."""

    def __call__(self, path: Path, /) -> list[DependencyRecord]:
        """Return dependency records or raise an error for unsupported inputs."""
        ...


class RegistryVersionEvidence(DomainModel):
    """Record whether a version exists in a registry and where it was checked."""

    exists: bool
    provenance: EvidenceProvenance


class PackageRegistry(Protocol):
    """Look up package versions using an ecosystem-specific registry."""

    def check_version(self, dependency: DependencyRecord, version: str) -> RegistryVersionEvidence:
        """Check existence with provenance; raise an error if lookup is unavailable."""
        ...


class CandidateVersionValidator(Protocol):
    """Apply ecosystem-specific version and advisory rules to a proposed fix."""

    def validate(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence, target_version: str
    ) -> CandidateFix:
        """Return validation states and evidence, including unknown on incomplete checks."""
        ...


class ReachabilityAnalyzer(Protocol):
    """Analyze dependency reachability without prescribing a language."""

    def analyze(
        self,
        repository: Path,
        commit_sha: str,
        dependency: DependencyRecord,
        advisory: AdvisoryEvidence,
    ) -> ReachabilityEvidence:
        """Return scoped evidence or an explicit unknown when analysis is inconclusive."""
        ...
