"""Evaluate a repository commit using ecosystem-neutral evidence and policy."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from riskoutpost.domain.ci import (
    CIDecision,
    CIEvidence,
    CIEvidenceWorkflow,
    ProposedCandidate,
    advisory_cves,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    CandidateFix,
    DecisionReason,
    DependencyRecord,
    EvidenceLookupStatus,
    EvidenceSourceState,
    EvidenceSourceStatus,
    Finding,
    GateDecision,
    GateStatus,
    ReachabilityEvidence,
    ReachabilityState,
    RiskAcceptance,
    RunMetadata,
    ValidationState,
)
from riskoutpost.domain.policy import PolicyFinding, PolicyParameters, evaluate_gate
from riskoutpost.domain.ports import CandidateVersionValidator

_UNCACHED_MAX_AGE_SECONDS = 3600


class CIEvaluationError(RuntimeError):
    """Report ambiguous or incompatible CI evidence."""


def _identity(dependency: DependencyRecord) -> tuple[str, str, str]:
    """Identify a dependency consistently across evidence records."""
    return dependency.ecosystem, dependency.name, dependency.version


def evaluate_ci(
    *,
    repository: str,
    commit_sha: str | None,
    workflow: CIEvidenceWorkflow,
    validators: Mapping[str, CandidateVersionValidator],
    parameters: PolicyParameters,
    policy_version: str,
    analyzer_version: str,
    proposed: Sequence[ProposedCandidate] = (),
    risk_acceptances: Sequence[RiskAcceptance] = (),
) -> CIDecision:
    """Evaluate a workflow recommendation against deterministic safety guardrails."""
    started_at = datetime.now(UTC)
    run = RunMetadata(
        run_id=uuid4(),
        repository=repository,
        commit_sha=commit_sha,
        started_at=started_at,
        policy_version=policy_version,
        analyzer_version=analyzer_version,
    )
    evidence = CIEvidence.model_validate(workflow.collect(repository, commit_sha))
    if evidence.commit_sha != run.commit_sha:
        raise CIEvaluationError("Workflow evidence is for a different commit")
    dependencies = evidence.dependencies or []
    identities = [_identity(dependency) for dependency in dependencies]
    if len(set(identities)) != len(identities):
        raise CIEvaluationError("Inventory contains ambiguous dependency identities")
    lookups = {_identity(item.dependency): item for item in evidence.advisory_lookups}
    if len(lookups) != len(evidence.advisory_lookups) or set(lookups) - set(identities):
        raise CIEvaluationError("Advisory lookups do not match the inventory")
    if any(item.dependency != dependencies[identities.index(key)] for key, item in lookups.items()):
        raise CIEvaluationError("Advisory dependency details differ from the inventory")
    signals = {(*_identity(item.dependency), item.advisory_id): item for item in evidence.signals}
    if len(signals) != len(evidence.signals):
        raise CIEvaluationError("Duplicate advisory signals")
    candidates = {(*_identity(item.dependency), item.advisory_id): item for item in proposed}
    if len(candidates) != len(proposed):
        raise CIEvaluationError("Duplicate proposed candidates")
    if evidence.recommendation is not None:
        suggestions: set[tuple[str, str, str, str]] = set()
        for item in evidence.recommendation.candidates:
            suggestion_key = (*_identity(item.dependency), item.advisory_id)
            if suggestion_key in suggestions:
                raise CIEvaluationError("Duplicate suggested candidates")
            suggestions.add(suggestion_key)
            existing = candidates.get(suggestion_key)
            if existing is not None and (
                existing.dependency != item.dependency
                or existing.target_version != item.target_version
            ):
                raise CIEvaluationError("Suggested candidate conflicts with caller proposal")
            if existing is None:
                candidates[suggestion_key] = ProposedCandidate(
                    dependency=item.dependency,
                    advisory_id=item.advisory_id,
                    target_version=item.target_version,
                    relies_on_candidate=True,
                )
    errors = dict(evidence.source_errors)
    if evidence.dependencies is None:
        errors["inventory"] = "Dependency inventory was omitted or failed."
    if any(key not in lookups or lookups[key].advisories is None for key in identities):
        errors["OSV"] = "One or more advisory lookups were omitted or failed."

    policy_findings: list[PolicyFinding] = []
    used_candidates: set[tuple[str, str, str, str]] = set()
    used_signals: set[tuple[str, str, str, str]] = set()
    required_sources = {"inventory"}
    required_lookups: dict[str, set[str]] = {name: set() for name in ("OSV", "NVD", "EPSS", "KEV")}
    if dependencies:
        required_sources.add("OSV")
    for dependency in dependencies:
        required_lookups["OSV"].add(
            source_lookup_key("query_osv", {"dependency": dependency.model_dump(mode="json")})
        )
        key = _identity(dependency)
        lookup = lookups.get(key)
        if lookup is None or lookup.advisories is None:
            continue
        ids = [advisory.advisory_id for advisory in lookup.advisories]
        if len(set(ids)) != len(ids):
            raise CIEvaluationError("Duplicate advisories for a dependency")
        for advisory in lookup.advisories:
            required_sources.update({"reachability", "NVD", "EPSS", "KEV"})
            cves = advisory_cves(advisory)
            if not cves:
                for name in ("NVD", "EPSS", "KEV"):
                    errors[name] = "An advisory has no CVE identifier."
            for cve in cves:
                for name, tool in (
                    ("NVD", "get_nvd_cvss"),
                    ("EPSS", "get_epss_score"),
                    ("KEV", "get_kev_status"),
                ):
                    required_lookups[name].add(source_lookup_key(tool, {"cve_id": cve}))
            finding_key = (*key, advisory.advisory_id)
            signal = signals.get(finding_key)
            if signal is not None:
                if signal.dependency != dependency:
                    raise CIEvaluationError("Signal dependency details differ from the inventory")
                used_signals.add(finding_key)
            reachability = signal.reachability if signal else None
            if reachability is None or reachability.state is ReachabilityState.UNKNOWN:
                errors["reachability"] = "One or more reachability results are incomplete."
            if reachability is None:
                reachability = ReachabilityEvidence(
                    state=ReachabilityState.UNKNOWN,
                    analysis_scope="Required workflow reachability evidence",
                    analyzer="CI workflow",
                    analyzer_version=analyzer_version,
                    commit_sha=commit_sha,
                    unknown_reason="Reachability evidence was omitted or failed",
                )
            if reachability.commit_sha != commit_sha:
                raise CIEvaluationError("Reachability evidence is for a different commit")
            for name, value in (
                ("NVD", signal.cvss if signal else None),
                ("EPSS", signal.epss if signal else None),
                ("KEV", signal.kev if signal else None),
            ):
                if value is None:
                    errors[name] = f"One or more {name} results are missing."
            candidate = None
            proposal = candidates.get(finding_key)
            if proposal is not None:
                if proposal.dependency != dependency:
                    raise CIEvaluationError(
                        "Candidate dependency details differ from the inventory"
                    )
                used_candidates.add(finding_key)
                validator = validators.get(dependency.ecosystem)
                if validator is None:
                    candidate = CandidateFix(
                        target_version=proposal.target_version,
                        reason_codes=["UNSUPPORTED_ECOSYSTEM"],
                    )
                else:
                    candidate = CandidateFix.model_validate(
                        validator.validate(dependency, advisory, proposal.target_version)
                    )
                    if candidate.target_version != proposal.target_version:
                        raise CIEvaluationError("Validator returned a different candidate")
            finding = Finding(
                finding_id=":".join(finding_key),
                dependency=dependency,
                advisory=advisory,
                reachability=reachability,
                cvss=signal.cvss if signal else None,
                epss=signal.epss if signal else None,
                kev=signal.kev if signal else None,
                candidate_fix=candidate,
            )
            verified_fix = (
                candidate is not None
                and candidate.registry_status is ValidationState.VALID
                and candidate.advisory_status is ValidationState.VALID
            )
            policy_findings.append(
                PolicyFinding(
                    finding=finding,
                    verified_fix_available=True if verified_fix else None,
                    relies_on_candidate=(
                        proposal.relies_on_candidate or proposal.remediation_accepted
                        if proposal
                        else False
                    ),
                    remediation_accepted=bool(
                        proposal and proposal.remediation_accepted and verified_fix
                    ),
                )
            )
    if set(signals) - used_signals:
        raise CIEvaluationError("Signals do not match inventoried advisories")
    if set(candidates) - used_candidates:
        raise CIEvaluationError("Proposed candidate does not match an observed advisory")
    required_sources.update(evidence.source_lookups)
    evaluated_lookups: dict[str, list[EvidenceLookupStatus]] = {}
    evaluated_at = datetime.now(UTC)
    for name in required_sources & {"OSV", "NVD", "EPSS", "KEV"}:
        lookups_for_source = evidence.source_lookups.get(name, [])
        if not lookups_for_source:
            errors[name] = "Required per-lookup cache evidence is missing."
        if len({item.lookup for item in lookups_for_source}) != len(lookups_for_source):
            raise CIEvaluationError(f"Duplicate {name} lookup status")
        evaluated_lookups[name] = []
        missing = required_lookups[name] - {item.lookup for item in lookups_for_source}
        for missing_key in sorted(missing):
            errors[name] = "Required per-lookup cache evidence is missing."
            evaluated_lookups[name].append(
                EvidenceLookupStatus(
                    lookup=missing_key,
                    state=EvidenceSourceState.UNAVAILABLE,
                    error="Required per-lookup cache evidence is missing.",
                )
            )
        for lookup_status in lookups_for_source:
            evaluated = lookup_status
            if (
                lookup_status.state is EvidenceSourceState.AVAILABLE
                and lookup_status.cache is not None
                and lookup_status.observed_at is not None
            ):
                elapsed = (evaluated_at - lookup_status.observed_at).total_seconds()
                age = max(
                    lookup_status.cache.age_seconds + max(elapsed, 0),
                    (evaluated_at - lookup_status.cache.retrieved_at).total_seconds(),
                )
                metadata = lookup_status.cache.model_copy(update={"age_seconds": age})
                max_age = metadata.ttl_seconds or _UNCACHED_MAX_AGE_SECONDS
                if (
                    elapsed < 0
                    or metadata.retrieved_at > lookup_status.observed_at
                    or age >= max_age
                    or (name == "KEV" and metadata.provider_expires_at is None)
                    or (
                        metadata.provider_expires_at is not None
                        and evaluated_at > metadata.provider_expires_at
                    )
                ):
                    evaluated = EvidenceLookupStatus(
                        lookup=lookup_status.lookup,
                        state=EvidenceSourceState.UNAVAILABLE,
                        observed_at=lookup_status.observed_at,
                        cache=metadata,
                        error="Cached evidence is stale or has a future observation time.",
                    )
                else:
                    evaluated = lookup_status.model_copy(update={"cache": metadata})
            if evaluated.state is not EvidenceSourceState.AVAILABLE:
                errors[name] = f"One or more {name} lookups are unavailable or stale."
            evaluated_lookups[name].append(evaluated)
    for name in required_sources:
        if name not in errors and name not in evidence.source_observed_at:
            errors[name] = "Source observation time is missing."
    required_sources.update(errors)
    run.evidence_sources = [
        EvidenceSourceStatus(
            provider=name,
            state=(
                EvidenceSourceState.UNAVAILABLE if name in errors else EvidenceSourceState.AVAILABLE
            ),
            retrieved_at=(
                None
                if name in errors
                else min(
                    (
                        item.cache.retrieved_at
                        for item in evaluated_lookups.get(name, [])
                        if item.cache
                    ),
                    default=evidence.source_observed_at[name],
                )
            ),
            error=errors.get(name),
            lookups=evaluated_lookups.get(name, []),
        )
        for name in sorted(required_sources)
    ]
    guardrail = evaluate_gate(
        run,
        policy_findings,
        parameters,
        evidence_complete=not errors,
        risk_acceptances=risk_acceptances,
        reachability_incomplete_only=bool(errors) and set(errors) == {"reachability"},
    )
    recommendation = evidence.recommendation
    if recommendation is None:
        return CIDecision(decision=guardrail)
    severity = {GateStatus.PASS: 0, GateStatus.WARN: 1, GateStatus.BLOCK: 2}
    decision = guardrail
    if recommendation.status != guardrail.status:
        raised = severity[recommendation.status] > severity[guardrail.status]
        reason = DecisionReason(
            code="AGENT_RECOMMENDATION" if raised else "RECOMMENDATION_OVERRIDDEN",
            message=(
                "The coordinator recommended a stricter decision."
                if raised
                else "The coordinator's recommendation was overridden by safety guardrails."
            ),
        )
        decision = GateDecision.model_validate(
            {
                **guardrail.model_dump(),
                "status": recommendation.status if raised else guardrail.status,
                "reasons": [*guardrail.reasons, reason],
            }
        )
    return CIDecision(
        decision=decision, recommendation=recommendation, guardrail_status=guardrail.status
    )
