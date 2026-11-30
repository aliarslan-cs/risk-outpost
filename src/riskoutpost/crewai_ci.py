"""Adapt tracked CrewAI investigations to the ecosystem-neutral CI evidence port."""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from crewai.llms.base_llm import BaseLLM
from pydantic import Field

from riskoutpost.crewai_tools import ScopedMCPTools
from riskoutpost.crewai_workflow import InvestigationResult, ToolEvidence, investigate
from riskoutpost.domain.ci import AdvisoryLookup, CIEvidence, FindingSignals
from riskoutpost.domain.models import (
    CvssEvidence,
    DependencyRecord,
    DomainModel,
    EpssEvidence,
    EvidenceLookupStatus,
    EvidenceSourceState,
    KevEvidence,
    ReachabilityEvidence,
)
from riskoutpost.intelligence.epss import EPSSResult
from riskoutpost.intelligence.kev import KEVResult
from riskoutpost.intelligence.mcp_server import OSVResult
from riskoutpost.intelligence.nvd import NVDResult

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")


class _Inventory(DomainModel):
    dependencies: list[DependencyRecord] = Field(max_length=128)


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

    def collect(self, repository: str, commit_sha: str) -> CIEvidence:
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
    def _convert(commit_sha: str, result: InvestigationResult) -> CIEvidence:
        """Convert observed tool results without trusting agent assertions."""
        if result.mode != "ci":
            raise ValueError("CI evaluation requires a CI investigation")
        records = {
            _key(item.request.name, item.request.arguments): item for item in result.evidence
        }
        if len(records) != len(result.evidence):
            raise ValueError("Workflow returned duplicate tool evidence")
        source_names = {
            "inventory_dependencies": "inventory",
            "query_osv": "OSV",
            "analyze_python_reachability": "reachability",
            "get_nvd_cvss": "NVD",
            "get_epss_score": "EPSS",
            "get_kev_status": "KEV",
        }
        source_observed_at: dict[str, datetime] = {}
        source_lookups: dict[str, list[EvidenceLookupStatus]] = {}
        errors: dict[str, str] = {}
        for item in result.evidence:
            source = source_names.get(item.request.name)
            if source and item.status != "available":
                errors[source] = "One or more required tool calls were incomplete."
            if source in {"OSV", "NVD", "EPSS", "KEV"}:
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
                        lookup=json.dumps(
                            item.request.model_dump(mode="json"),
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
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
        signals: list[FindingSignals] = []
        if result.limitations:
            errors["workflow"] = "One or more advisory intelligence identifiers are missing."
        for dependency in dependencies or []:
            dep = dependency.model_dump(mode="json")
            osv = _available(records, "query_osv", {"dependency": dep})
            advisory_result = OSVResult.model_validate(osv) if osv is not None else None
            advisories = advisory_result.advisories if advisory_result else None
            lookups.append(AdvisoryLookup(dependency=dependency, advisories=advisories))
            for advisory in advisories or []:
                reach = _available(
                    records,
                    "analyze_python_reachability",
                    {"dependency": dep, "advisory": advisory.model_dump(mode="json")},
                    allow_inconclusive=True,
                )
                reachability = ReachabilityEvidence.model_validate(reach) if reach else None
                cves = sorted(
                    {
                        identifier
                        for identifier in (advisory.advisory_id, *advisory.aliases)
                        if _CVE.fullmatch(identifier)
                    }
                )
                cvss: list[CvssEvidence] = []
                epss: list[EpssEvidence] = []
                kev: list[KevEvidence] = []
                if not cves:
                    for provider in ("NVD", "EPSS", "KEV"):
                        errors[provider] = "An advisory has no CVE identifier."
                for cve in cves:
                    nvd_value = _available(records, "get_nvd_cvss", {"cve_id": cve})
                    epss_value = _available(records, "get_epss_score", {"cve_id": cve})
                    kev_value = _available(records, "get_kev_status", {"cve_id": cve})
                    if nvd_value is None:
                        errors["NVD"] = "One or more NVD lookups are incomplete."
                    else:
                        nvd = NVDResult.model_validate(nvd_value)
                        if nvd.cve_id != cve or not nvd.found or not nvd.metrics:
                            raise ValueError("Invalid NVD evidence for requested CVE")
                        cvss.extend(metric.evidence for metric in nvd.metrics)
                    if epss_value is None:
                        errors["EPSS"] = "One or more EPSS lookups are incomplete."
                    else:
                        epss_result = EPSSResult.model_validate(epss_value)
                        if epss_result.cve_id != cve:
                            raise ValueError("EPSS evidence differs from requested CVE")
                        score = epss_result.evidence
                        if score is not None:
                            epss.append(score)
                        else:
                            errors["EPSS"] = "One or more EPSS lookups are inconclusive."
                    if kev_value is None:
                        errors["KEV"] = "One or more KEV lookups are incomplete."
                    else:
                        kev_result = KEVResult.model_validate(kev_value)
                        if kev_result.cve_id != cve:
                            raise ValueError("KEV evidence differs from requested CVE")
                        kev.append(kev_result.evidence)
                signals.append(
                    FindingSignals(
                        dependency=dependency,
                        advisory_id=advisory.advisory_id,
                        reachability=reachability,
                        cvss=max(cvss, key=lambda item: item.score, default=None),
                        epss=max(epss, key=lambda item: item.score, default=None),
                        kev=next((item for item in kev if item.listed), kev[0] if kev else None),
                    )
                )
        return CIEvidence(
            commit_sha=commit_sha,
            dependencies=dependencies,
            advisory_lookups=lookups,
            signals=signals,
            source_errors=errors,
            source_observed_at=source_observed_at,
            source_lookups=source_lookups,
            recommendation=result.recommendation,
        )
