"""Rank independently observed vulnerabilities for manual CrewAI triage."""

from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import Field

from riskoutpost.ci import evaluate_ci
from riskoutpost.domain.ci import CIDecision, CIEvidenceWorkflow, ProposedCandidate, advisory_cves
from riskoutpost.domain.models import DependencyRecord, DomainModel, Finding, RiskAcceptance
from riskoutpost.domain.policy import PolicyParameters
from riskoutpost.domain.ports import CandidateVersionValidator
from riskoutpost.intelligence.cache import IntelligenceCache
from riskoutpost.intelligence.epss import EPSSError, EPSSResult
from riskoutpost.intelligence.kev import KEVError, KEVResult
from riskoutpost.remediation import RemediationAssessment


class CVEIntelligence(DomainModel):
    """Keep available exploitation signals and explicit per-provider failures."""

    cve_id: str
    epss: EPSSResult | None = None
    kev: KEVResult | None = None
    errors: dict[str, str] = Field(default_factory=dict)


class TriageFinding(DomainModel):
    """Associate one verified finding with its independently obtained signals."""

    finding: Finding
    intelligence: list[CVEIntelligence] = Field(default_factory=list)
    dependency_paths: list[list[DependencyRecord]] = Field(default_factory=list)


class TriageResult(DomainModel):
    """Export a CI decision and ordered triage findings with evidence."""

    schema_version: Literal["2.0", "2.1"] = "2.1"
    manifest: str
    decision: CIDecision
    intelligence_complete: bool
    ranked_findings: list[TriageFinding]
    remediation: list[RemediationAssessment] | None = None


def _priority(item: TriageFinding) -> tuple[int, float, str]:
    """Order known exploitation first, then unknown KEV, then EPSS and ID."""
    signals = item.intelligence
    if any(signal.kev is not None and signal.kev.evidence.listed for signal in signals):
        kev_priority = 0
    elif not signals or any(signal.kev is None for signal in signals):
        kev_priority = 1
    else:
        kev_priority = 2
    scores = [
        signal.epss.evidence.score
        for signal in signals
        if signal.epss is not None and signal.epss.evidence is not None
    ]
    return kev_priority, -max(scores, default=-1), item.finding.finding_id


def run_triage(
    *,
    repository: str,
    commit_sha: str | None,
    manifest: str,
    workflow: CIEvidenceWorkflow,
    validators: Mapping[str, CandidateVersionValidator],
    parameters: PolicyParameters,
    policy_version: str,
    analyzer_version: str,
    cache: IntelligenceCache,
    proposed: Sequence[ProposedCandidate] = (),
    risk_acceptances: Sequence[RiskAcceptance] = (),
    dependency_parents: Mapping[str, set[str]] | None = None,
) -> TriageResult:
    """Evaluate the crew's evidence, then rank findings by verified KEV and EPSS."""
    decision = evaluate_ci(
        repository=repository,
        commit_sha=commit_sha,
        workflow=workflow,
        validators=validators,
        parameters=parameters,
        policy_version=policy_version,
        analyzer_version=analyzer_version,
        proposed=proposed,
        risk_acceptances=risk_acceptances,
        dependency_parents=dependency_parents,
    )
    intelligence: dict[str, CVEIntelligence] = {}
    ranked: list[TriageFinding] = []
    complete = decision.decision.evidence_complete
    for finding in decision.decision.findings:
        cves = advisory_cves(finding.advisory)
        if not cves:
            complete = False
        for cve in cves:
            if cve in intelligence:
                continue
            signal = CVEIntelligence(cve_id=cve)
            try:
                signal.epss = cache.get_score(cve).value
                if signal.epss.cve_id != cve:
                    raise ValueError("EPSS returned a different CVE")
            except EPSSError as exc:
                signal.errors["EPSS"] = str(exc) or type(exc).__name__
            try:
                signal.kev = cache.get_kev(cve).value
                if signal.kev.cve_id != cve:
                    raise ValueError("KEV returned a different CVE")
            except KEVError as exc:
                signal.errors["KEV"] = str(exc) or type(exc).__name__
            if signal.errors or signal.epss is None or signal.epss.evidence is None:
                complete = False
            intelligence[cve] = signal
        ranked.append(TriageFinding(finding=finding, intelligence=[intelligence[c] for c in cves]))
    ranked.sort(key=_priority)
    return TriageResult(
        manifest=manifest,
        decision=decision,
        intelligence_complete=complete,
        ranked_findings=ranked,
    )
