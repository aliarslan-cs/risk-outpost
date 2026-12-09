"""Evaluate a repository commit using ecosystem-neutral evidence and policy."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from packaging.utils import canonicalize_name

from riskoutpost.domain.ci import (
    CIDecision,
    CIEvidence,
    CIEvidenceWorkflow,
    ProposedCandidate,
    candidate_metadata_warning,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    CandidateFix,
    DependencyRecord,
    EvidenceLookupStatus,
    EvidenceSourceState,
    EvidenceSourceStatus,
    Finding,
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
    dependency_parents: Mapping[str, set[str]] | None = None,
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
    dependency_by_identity = dict(zip(identities, dependencies, strict=True))
    lookups = {_identity(item.dependency): item for item in evidence.advisory_lookups}
    if len(lookups) != len(evidence.advisory_lookups) or set(lookups) - set(identities):
        raise CIEvaluationError("Advisory lookups do not match the inventory")
    if any(item.dependency != dependency_by_identity[key] for key, item in lookups.items()):
        raise CIEvaluationError("Advisory dependency details differ from the inventory")
    signals = {(*_identity(item.dependency), item.advisory_id): item for item in evidence.signals}
    if len(signals) != len(evidence.signals):
        raise CIEvaluationError("Duplicate advisory signals")
    candidates = {(*_identity(item.dependency), item.advisory_id): item for item in proposed}
    if len(candidates) != len(proposed):
        raise CIEvaluationError("Duplicate proposed candidates")
    recommendation = evidence.recommendation
    recommendation_warnings = list(evidence.recommendation_warnings)
    if recommendation is not None:
        suggestions: set[tuple[str, str, str, str]] = set()
        corrected: set[tuple[str, str, str]] = set()
        normalized = []
        for item in recommendation.candidates:
            suggestion_key = (*_identity(item.dependency), item.advisory_id)
            if suggestion_key in suggestions:
                raise CIEvaluationError("Duplicate suggested candidates")
            suggestions.add(suggestion_key)
            identity = _identity(item.dependency)
            trusted_dependency = dependency_by_identity.get(identity)
            if trusted_dependency is None:
                raise CIEvaluationError("Suggested candidate does not match the inventory")
            if item.dependency != trusted_dependency and identity not in corrected:
                warning = candidate_metadata_warning(trusted_dependency)
                if warning not in recommendation_warnings:
                    recommendation_warnings.append(warning)
                corrected.add(identity)
            normalized.append(item.model_copy(update={"dependency": trusted_dependency}))
            existing = candidates.get(suggestion_key)
            if existing is not None and (
                existing.dependency != trusted_dependency
                or existing.target_version != item.target_version
            ):
                raise CIEvaluationError("Suggested candidate conflicts with caller proposal")
            if existing is None:
                candidates[suggestion_key] = ProposedCandidate(
                    dependency=trusted_dependency,
                    advisory_id=item.advisory_id,
                    target_version=item.target_version,
                    relies_on_candidate=True,
                )
        recommendation = recommendation.model_copy(update={"candidates": normalized})
    errors = {
        name: error
        for name, error in evidence.source_errors.items()
        if name in {"inventory", "OSV"}
    }
    if evidence.dependencies is None:
        errors["inventory"] = "Dependency inventory was omitted or failed."
    if any(key not in lookups or lookups[key].advisories is None for key in identities):
        errors["OSV"] = "One or more advisory lookups were omitted or failed."

    policy_findings: list[PolicyFinding] = []
    used_candidates: set[tuple[str, str, str, str]] = set()
    used_signals: set[tuple[str, str, str, str]] = set()
    required_sources = {"inventory"}
    required_lookups: dict[str, set[str]] = {"OSV": set()}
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
            finding_key = (*key, advisory.advisory_id)
            signal = signals.get(finding_key)
            if signal is not None:
                if signal.dependency != dependency:
                    raise CIEvaluationError("Signal dependency details differ from the inventory")
                used_signals.add(finding_key)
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
    evaluated_lookups: dict[str, list[EvidenceLookupStatus]] = {}
    evaluated_at = datetime.now(UTC)
    for name in required_sources & {"OSV"}:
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
    roots: dict[str, list[DependencyRecord]] = {}
    if any(item.package for item in risk_acceptances):
        inventory: dict[str, DependencyRecord] = {
            canonicalize_name(item.name): item for item in dependencies
        }
        if len(inventory) != len(dependencies):
            raise CIEvaluationError("Package risk acceptance requires unambiguous package names")
        for name in inventory:
            pending: list[str] = [name]
            visited: set[str] = set()
            roots[name] = []
            while pending:
                current = pending.pop()
                if current in visited:
                    continue
                visited.add(current)
                if current not in inventory:
                    raise CIEvaluationError(
                        f"Dependency graph references a missing package: {current}"
                    )
                dependency = inventory[current]
                if dependency.is_direct:
                    roots[name].append(dependency)
                pending.extend(sorted((dependency_parents or {}).get(current, set()), reverse=True))
    guardrail = evaluate_gate(
        run,
        policy_findings,
        parameters,
        evidence_complete=not errors,
        risk_acceptances=risk_acceptances,
        dependency_roots=roots,
    )
    if recommendation is None:
        return CIDecision(decision=guardrail)
    return CIDecision(
        decision=guardrail,
        recommendation=recommendation,
        guardrail_status=guardrail.status,
        recommendation_warnings=recommendation_warnings,
    )
