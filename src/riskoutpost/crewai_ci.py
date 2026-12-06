"""Adapt tracked CrewAI investigations to the ecosystem-neutral CI evidence port."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from crewai.llms.base_llm import BaseLLM

from riskoutpost.crewai_tools import ScopedMCPTools
from riskoutpost.crewai_workflow import InvestigationResult, ToolEvidence, investigate
from riskoutpost.domain.ci import (
    AdvisoryLookup,
    CIEvidence,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    DependencyRecord,
    DomainModel,
    EvidenceLookupStatus,
    EvidenceSourceState,
)
from riskoutpost.intelligence.mcp_server import OSVResult


class _Inventory(DomainModel):
    dependencies: list[DependencyRecord]


def _key(name: str, arguments: dict[str, Any]) -> tuple[str, str]:
    return name, json.dumps(arguments, sort_keys=True, separators=(",", ":"))


def _available(
    records: dict[tuple[str, str], ToolEvidence],
    name: str,
    arguments: dict[str, Any],
    *,
    allow_inconclusive: bool = False,
) -> dict[str, Any] | None:
    record = records.get(_key(name, arguments))
    allowed = {"available", "inconclusive"} if allow_inconclusive else {"available"}
    if record is None or record.status not in allowed:
        return None
    return record.output


class CrewAICIEvidenceWorkflow:
    """Run a CI investigation against a host-authorized immutable snapshot."""

    def __init__(
        self,
        *,
        repository: str,
        commit_sha: str,
        snapshot_root: Path,
        manifest: str,
        gateway: ScopedMCPTools,
        llm: BaseLLM,
    ) -> None:
        """Bind the workflow to the launcher's authorized snapshot and tools."""
        if gateway.commit_sha != commit_sha:
            raise ValueError("Gateway commit differs from the authorized workflow scope")
        self._repository = repository
        self._commit_sha = commit_sha
        self._snapshot_root = snapshot_root
        self._manifest = manifest
        self._gateway = gateway
        self._llm = llm

    def collect(self, repository: str, commit_sha: str | None) -> CIEvidence:
        """Collect tracked evidence and the coordinator's recommendation."""
        if repository != self._repository or commit_sha != self._commit_sha:
            raise ValueError("CI request differs from the authorized workflow scope")
        result = investigate(
            mode="ci",
            snapshot_root=self._snapshot_root,
            manifest=self._manifest,
            gateway=self._gateway,
            llm=self._llm,
        )
        return self._convert(commit_sha, result)

    @staticmethod
    def _convert(
        commit_sha: str | None, result: InvestigationResult, *, mode: Literal["ci", "triage"] = "ci"
    ) -> CIEvidence:
        """Convert observed tool results without trusting agent assertions."""
        if result.mode != mode:
            raise ValueError(f"{mode} evaluation requires a {mode} investigation")
        records = {
            _key(item.request.name, item.request.arguments): item for item in result.evidence
        }
        if len(records) != len(result.evidence):
            raise ValueError("Workflow returned duplicate tool evidence")
        source_names = {
            "inventory_dependencies": "inventory",
            "query_osv": "OSV",
        }
        source_observed_at: dict[str, datetime] = {}
        source_lookups: dict[str, list[EvidenceLookupStatus]] = {}
        errors: dict[str, str] = {}
        for item in result.evidence:
            source = source_names.get(item.request.name)
            if source and item.status != "available":
                errors[source] = "One or more required tool calls were incomplete."
            if source == "OSV":
                complete = (
                    item.status == "available"
                    and item.output is not None
                    and item.observed_at is not None
                    and item.cache is not None
                )
                if not complete:
                    errors[source] = "One or more required lookups or cache metadata are missing."
                source_lookups.setdefault(source, []).append(
                    EvidenceLookupStatus(
                        lookup=source_lookup_key(item.request.name, item.request.arguments),
                        state=(
                            EvidenceSourceState.AVAILABLE
                            if complete
                            else EvidenceSourceState.UNAVAILABLE
                        ),
                        observed_at=item.observed_at,
                        cache=item.cache,
                        error=(
                            None
                            if complete
                            else (
                                item.error or f"Tool call {item.status} or cache metadata missing"
                            )[:1024]
                        ),
                    )
                )
            if source and item.status == "available" and item.observed_at is not None:
                previous = source_observed_at.get(source)
                source_observed_at[source] = (
                    min(previous, item.observed_at) if previous else item.observed_at
                )
        inventory = _available(records, "inventory_dependencies", {})
        dependencies = _Inventory.model_validate(inventory).dependencies if inventory else None
        lookups: list[AdvisoryLookup] = []
        for dependency in dependencies or []:
            dep = dependency.model_dump(mode="json")
            osv = _available(records, "query_osv", {"dependency": dep})
            advisory_result = OSVResult.model_validate(osv) if osv is not None else None
            advisories = advisory_result.advisories if advisory_result else None
            lookups.append(AdvisoryLookup(dependency=dependency, advisories=advisories))
        return CIEvidence(
            commit_sha=commit_sha,
            dependencies=dependencies,
            advisory_lookups=lookups,
            source_errors=errors,
            source_observed_at=source_observed_at,
            source_lookups=source_lookups,
            recommendation=result.recommendation,
            recommendation_warnings=result.recommendation_warnings,
        )
