"""Generate evidence-bound remediation proposals without changing project files."""

import posixpath
from pathlib import Path
from tempfile import TemporaryDirectory

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import Field

from riskoutpost.analysis.project_metadata import SnapshotError, _project_file
from riskoutpost.analysis.python_inventory import InventoryError, _root_requirements
from riskoutpost.analysis.python_target import PythonTarget
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    RequirementsResult,
    _parse_files,
    resolve_lockfile_upgrade,
    resolve_project,
    resolve_requirements,
)
from riskoutpost.domain.models import (
    CandidateFix,
    DependencyRecord,
    DomainModel,
    EvidenceProvenance,
    Finding,
    ValidationState,
)
from riskoutpost.domain.policy import documented_fixes
from riskoutpost.domain.ports import CandidateVersionValidator, RegistryVersionEvidence
from riskoutpost.intelligence.pypi import PyPIError, PyPIRegistry


class RemediationProposal(DomainModel):
    """Describe one independently validated, manifest-bound version suggestion."""

    finding_id: str
    direct_dependency: DependencyRecord
    dependency_path: list[DependencyRecord] = Field(min_length=1)
    target_version: str
    affected_manifests: list[str] = Field(min_length=1, max_length=1)
    rationale: str
    advisory_id: str
    advisory_references: list[str]
    registry_evidence: EvidenceProvenance
    advisory_evidence: EvidenceProvenance
    resolved_dependency_version: str | None = None
    candidate_validation: CandidateFix | None = None


class RemediationAssessment(DomainModel):
    """Report proposals and any need for human intervention for one finding."""

    finding_id: str
    proposals: list[RemediationProposal] = Field(default_factory=list)
    human_help: list[str] = Field(default_factory=list)


def _owners(
    repository: Path, commit: str | None, manifest: str, target: PythonTarget
) -> dict[str, list[tuple[str, Requirement]]]:
    """Find declarations using the same parsers as the inventory."""
    declarations: dict[str, list[tuple[str, Requirement]]] = {}
    if Path(manifest).suffix.casefold() in {".txt", ".in"}:
        roots, _, _, _, _, _ = _parse_files(repository, commit, manifest, target)
        for item in roots:
            if item.source is None:
                raise InventoryError("Requirement declaration has no source file")
            name = canonicalize_name(item.requirement.name)
            declarations.setdefault(name, []).append((item.source, item.requirement))
        return declarations
    project = (
        posixpath.join(posixpath.dirname(manifest), "pyproject.toml")
        if Path(manifest).name in {"uv.lock", "poetry.lock"}
        else manifest
    )
    content = _project_file(repository, commit, project)
    if content is None:
        raise InventoryError(f"Declaration file not found: {project}")
    with TemporaryDirectory(prefix="riskoutpost-declarations-") as directory:
        path = Path(directory) / "pyproject.toml"
        path.write_bytes(content)
        project_roots = _root_requirements(path, allow_variants=True)
    for requirement, _ in project_roots:
        if requirement.marker is not None and not requirement.marker.evaluate(
            environment=target.environment
        ):
            continue
        declarations.setdefault(canonicalize_name(requirement.name), []).append(
            (project, requirement)
        )
    return declarations


def generate_remediation(
    *,
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget,
    findings: list[Finding],
    paths: dict[str, list[list[DependencyRecord]]],
    evidence_complete: bool,
    registry: PyPIRegistry,
    validator: CandidateVersionValidator,
) -> list[RemediationAssessment]:
    """Propose only validated upgrades with unambiguous direct declarations."""
    if not findings:
        return []
    try:
        owners = _owners(repository, commit, manifest, target)
        owner_error = None
    except (InventoryError, SnapshotError, OSError) as exc:
        owners = {}
        owner_error = str(exc)
    results: list[RemediationAssessment] = []
    upgrades: dict[tuple[str, str], tuple[str, RegistryVersionEvidence, RequirementsResult]] = {}
    for finding in findings:
        assessment = RemediationAssessment(finding_id=finding.finding_id)
        results.append(assessment)
        if not evidence_complete:
            assessment.human_help.append(
                "Required scan evidence is incomplete; a human must review."
            )
            continue
        fixes, limitation = documented_fixes(finding)
        if not fixes:
            assessment.human_help.append(
                f"No interpretable documented fix: {limitation or 'no fix is documented'}; "
                "a human must review."
            )
            continue
        finding_paths = paths.get(canonicalize_name(finding.dependency.name), [])
        if not finding_paths:
            assessment.human_help.append(
                "Cannot trace the finding to a direct dependency; a human must help."
            )
            continue
        for path in finding_paths:
            root = path[0]
            declared = owners.get(canonicalize_name(root.name), [])
            if owner_error or len(declared) != 1:
                detail = f" ({owner_error})" if owner_error else ""
                assessment.human_help.append(
                    f"Cannot identify one declaration for {root.name}{detail}; a human must help."
                )
                continue
            owner, requirement = declared[0]
            if not requirement.specifier.contains(root.version, prereleases=True):
                assessment.human_help.append(
                    f"The declaration for {root.name} no longer matches the scan; "
                    "a human must help."
                )
                continue
            if len(path) == 1:
                _propose_direct(assessment, finding, path, owner, fixes, validator)
            else:
                _propose_indirect(
                    assessment,
                    finding,
                    path,
                    owner,
                    repository,
                    commit,
                    manifest,
                    target,
                    registry,
                    validator,
                    upgrades,
                )
    return results


def _propose_direct(
    assessment: RemediationAssessment,
    finding: Finding,
    path: list[DependencyRecord],
    owner: str,
    fixes: list[str],
    validator: CandidateVersionValidator,
) -> None:
    """Validate documented fix boundaries before suggesting a direct upgrade."""
    root = path[0]
    reasons: list[str] = []
    for version in reversed(fixes):
        candidate = CandidateFix.model_validate(validator.validate(root, finding.advisory, version))
        if candidate.target_version != version:
            raise ValueError("Validator returned a different candidate")
        if (
            candidate.registry_status is ValidationState.VALID
            and candidate.advisory_status is ValidationState.VALID
            and candidate.registry_evidence is not None
            and candidate.advisory_evidence is not None
        ):
            assessment.proposals.append(
                RemediationProposal(
                    finding_id=finding.finding_id,
                    direct_dependency=root,
                    dependency_path=path,
                    target_version=version,
                    affected_manifests=[owner],
                    rationale="The registry and advisory validate this documented fix.",
                    advisory_id=finding.advisory.advisory_id,
                    advisory_references=[str(url) for url in finding.advisory.references],
                    registry_evidence=candidate.registry_evidence,
                    advisory_evidence=candidate.advisory_evidence,
                    candidate_validation=candidate,
                )
            )
            return
        reasons.extend(candidate.reason_codes)
    assessment.human_help.append(
        f"No documented version passed the registry and advisory checks for {root.name}"
        f" ({', '.join(sorted(set(reasons))) or 'validation incomplete'}); a human must help."
    )


def _propose_indirect(
    assessment: RemediationAssessment,
    finding: Finding,
    path: list[DependencyRecord],
    owner: str,
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget,
    registry: PyPIRegistry,
    validator: CandidateVersionValidator,
    upgrades: dict[tuple[str, str], tuple[str, RegistryVersionEvidence, RequirementsResult]],
) -> None:
    """Simulate a direct upgrade and verify the resulting transitive dependency."""
    root = path[0]
    try:
        key = (canonicalize_name(root.name), root.version)
        if key not in upgrades:
            version = registry.latest_available_version(root.name)
            if Version(version) <= Version(root.version):
                raise InventoryError("no newer direct release is available")
            registry_check = registry.check_version(root, version)
            if not registry_check.exists:
                raise InventoryError("the direct release was not found in the registry")
            upgrade = (root.name, version)
            if Path(manifest).name in {"uv.lock", "poetry.lock"}:
                resolved = resolve_lockfile_upgrade(repository, commit, manifest, target, upgrade)
            elif Path(manifest).name == "pyproject.toml":
                resolved = resolve_project(repository, commit, manifest, target, upgrade=upgrade)
            else:
                resolved = resolve_requirements(
                    repository, commit, manifest, target, upgrade=upgrade
                )
            if not any(
                item.is_direct
                and canonicalize_name(item.name) == canonicalize_name(root.name)
                and Version(item.version) == Version(version)
                for item in resolved.dependencies
            ):
                raise InventoryError("the proposed direct release was not resolved")
            upgrades[key] = (version, registry_check, resolved)
        version, registry_check, resolved = upgrades[key]
    except (PyPIError, InventoryError, RequirementsResolutionError, InvalidVersion, OSError) as exc:
        assessment.human_help.append(
            f"Cannot verify an upgrade of {root.name}: {exc}; a human must help."
        )
        return
    affected = next(
        (
            item
            for item in resolved.dependencies
            if canonicalize_name(item.name) == canonicalize_name(finding.dependency.name)
        ),
        None,
    )
    validation = None
    if affected is not None:
        validation = CandidateFix.model_validate(
            validator.validate(finding.dependency, finding.advisory, affected.version)
        )
        if (
            validation.target_version != affected.version
            or validation.registry_status is not ValidationState.VALID
            or validation.advisory_status is not ValidationState.VALID
        ):
            assessment.human_help.append(
                f"The upgrade of {root.name} did not pass registry and advisory checks for "
                f"{finding.dependency.name}; a human must help."
            )
            return
    assessment.proposals.append(
        RemediationProposal(
            finding_id=finding.finding_id,
            direct_dependency=root,
            dependency_path=path,
            target_version=version,
            affected_manifests=[owner],
            rationale=(
                f"Re-resolution with this direct upgrade "
                f"{'removes' if affected is None else 'validates'} "
                f"the affected {finding.dependency.name} dependency."
            ),
            advisory_id=finding.advisory.advisory_id,
            advisory_references=[str(url) for url in finding.advisory.references],
            registry_evidence=registry_check.provenance,
            advisory_evidence=finding.advisory.provenance,
            resolved_dependency_version=affected.version if affected is not None else None,
            candidate_validation=validation,
        )
    )
