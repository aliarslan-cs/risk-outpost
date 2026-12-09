"""Command-line interface for RiskOutpost CI evaluation."""

import argparse
import json
import re
import sys
from collections import deque
from pathlib import Path
from typing import Any, TextIO

import yaml  # type: ignore[import-untyped]
from packaging.utils import canonicalize_name
from packaging.version import Version

from riskoutpost.analysis.inventory import inventory_with_parents
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import PythonTarget, python_target
from riskoutpost.analysis.python_version_validation import (
    PyPICandidateVersionValidator,
    advisory_version_status,
)
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    RequirementsResult,
    resolve_lockfile_upgrade,
    resolve_project,
    resolve_requirements,
)
from riskoutpost.ci import evaluate_ci
from riskoutpost.crewai_local import LocalAgentTools, LocalCrewAICIEvidenceWorkflow
from riskoutpost.crewai_workflow import create_gemini_llm
from riskoutpost.domain.ci import CIDecision, CIEvidenceWorkflow
from riskoutpost.domain.models import (
    DependencyRecord,
    EvidenceSourceState,
    Finding,
    GateStatus,
    ValidationState,
)
from riskoutpost.domain.policy import PolicyParameters, documented_fixes, proposed_fix_version
from riskoutpost.intelligence.cache import IntelligenceCache
from riskoutpost.intelligence.pypi import PyPIError, PyPIRegistry
from riskoutpost.local_ci import (
    ANALYZER_VERSION,
    POLICY_VERSION,
    LocalCIEvidenceWorkflow,
    build_proposed_candidates,
    inventory_at_commit,
    resolve_manifest,
    resolve_manifest_at_commit,
)
from riskoutpost.remediation import generate_remediation
from riskoutpost.riskignore import load_risk_acceptances
from riskoutpost.settings import get_settings
from riskoutpost.triage import run_triage

_EXIT_CODES = {GateStatus.PASS: 0, GateStatus.WARN: 0, GateStatus.BLOCK: 3}


def _policy_parameters(policy_file: str | None) -> PolicyParameters:
    """Load policy overrides from a JSON or YAML mapping over environment defaults."""
    settings = get_settings()
    values = {
        "epss_threshold": settings.epss_threshold,
        "strict_unknown_evidence": settings.strict_unknown_evidence,
        "major_version_policy": settings.major_version_policy,
        "test_failure_policy": settings.test_failure_policy,
    }
    if policy_file:
        try:
            overrides = yaml.safe_load(Path(policy_file).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ValueError(f"Cannot read policy file: {exc}") from exc
        if not isinstance(overrides, dict) or not all(isinstance(k, str) for k in overrides):
            raise ValueError("Policy file must contain a mapping of policy settings")
        values.update(overrides)
    return PolicyParameters.model_validate(values)


def _format_human_readable(decision_dict: dict) -> str:
    """Format a CI decision for people reading terminal output."""
    decision = decision_dict["decision"]
    status = decision["status"]

    lines = [
        "RiskOutpost CI Evaluation",
        "========================",
        "",
        f"Status: {status}",
        f"Evidence complete: {'yes' if decision['evidence_complete'] else 'no'}",
        f"Schema Version: {decision_dict['schema_version']}",
        "",
        f"Decision Reasons ({len(decision['reasons'])} total):",
    ]

    if decision["reasons"]:
        for reason in decision["reasons"]:
            lines.append(f"  - [{reason['code']}] {reason['message']}")
    else:
        lines.append("  (no reasons)")

    recommendation = decision_dict.get("recommendation")
    if recommendation:
        lines.extend(
            ["", f"CrewAI recommendation: {recommendation['status']}", recommendation["rationale"]]
        )
    for warning in decision_dict.get("recommendation_warnings", []):
        lines.append(f"Warning: {warning}")
    return "\n".join(lines)


def _dependency_paths(
    target: str, dependencies: list[DependencyRecord], parents: dict[str, set[str]]
) -> list[list[DependencyRecord]]:
    """Find one shortest dependency path from each direct root to a package."""
    inventory: dict[str, DependencyRecord] = {
        canonicalize_name(item.name): item for item in dependencies
    }
    pending: deque[tuple[str, list[str]]] = deque([(target, [target])])
    seen: set[str] = set()
    paths: list[list[DependencyRecord]] = []
    while pending:
        name, path = pending.popleft()
        if name in seen:
            continue
        seen.add(name)
        if name not in inventory:
            raise ValueError(f"Dependency graph references a missing package: {name}")
        if inventory[name].is_direct:
            paths.append([inventory[item] for item in reversed(path)])
        for parent in sorted(parents.get(name, set())):
            if parent not in seen:
                pending.append((parent, [*path, parent]))
    return paths


def _json_report(
    decision: CIDecision,
    registry: PyPIRegistry | None,
    dependencies: list[DependencyRecord],
    parents: dict[str, set[str]],
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget,
) -> dict[str, Any]:
    """Group findings and omit detailed run and failure data from the report."""
    report = decision.model_dump(mode="json", exclude={"decision": {"run", "findings"}})
    if not report["recommendation_warnings"]:
        del report["recommendation_warnings"]
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in decision.decision.findings:
        dependency = finding.dependency
        key = (dependency.ecosystem, dependency.name, dependency.version)
        groups.setdefault(key, []).append(finding)
    report["schema_version"] = "4.0"
    grouped_report: dict[str, dict[str, Any]] = {
        canonicalize_name(item.name): {
            "dependency": item.model_dump(mode="json"),
            "vulnerabilities": [],
        }
        for item in dependencies
        if item.is_direct
    }
    latest_versions: dict[str, str | None] = {}
    upgrades: dict[str, RequirementsResult | None] = {}

    def latest(name: str) -> str | None:
        """Look up each package's latest stable release once per report."""
        name = canonicalize_name(name)
        if name not in latest_versions:
            if registry is None:
                return None
            _progress(f"Looking up latest available PyPI release: {name}")
            try:
                latest_versions[name] = registry.latest_available_version(name)
            except PyPIError as exc:
                _progress(f"PyPI latest version lookup failed for {name}: {exc}")
                latest_versions[name] = None
        return latest_versions[name]

    def root_fix(
        path: list[DependencyRecord], findings: list[Finding]
    ) -> tuple[str | None, bool, str | None]:
        """Resolve the latest direct upgrade and check the affected dependency."""
        root = path[0]
        if len(path) == 1:
            version, covers_all = proposed_fix_version(findings)
            return version, covers_all, None
        if registry is None:
            return None, False, None
        candidate = latest(root.name)
        if candidate is None:
            return None, False, None
        if Version(candidate) <= Version(root.version):
            _progress(f"No newer direct release available to verify for {root.name}")
            return None, False, None
        key = canonicalize_name(root.name)
        if key not in upgrades:
            _progress(f"Checking direct upgrade: {root.name} {candidate}")
            try:
                if Path(manifest).name in {"uv.lock", "poetry.lock"}:
                    upgrades[key] = resolve_lockfile_upgrade(
                        repository, commit, manifest, target, (root.name, candidate)
                    )
                elif Path(manifest).name == "pyproject.toml":
                    upgrades[key] = resolve_project(
                        repository, commit, manifest, target, upgrade=(root.name, candidate)
                    )
                else:
                    upgrades[key] = resolve_requirements(
                        repository, commit, manifest, target, upgrade=(root.name, candidate)
                    )
            except (InventoryError, RequirementsResolutionError) as exc:
                _progress(f"Cannot resolve direct upgrade {root.name} {candidate}: {exc}")
                upgrades[key] = None
        resolved = upgrades[key]
        if resolved is None:
            return None, False, None
        vulnerable = next(
            (item for item in resolved.dependencies if item.name == path[-1].name), None
        )
        if vulnerable is None:
            return candidate, True, None
        fixed = [(finding, documented_fixes(finding)[0]) for finding in findings]
        fixable = [(finding, versions) for finding, versions in fixed if versions]
        if not fixable:
            _progress(f"No documented fix can be verified for {path[-1].name} via {root.name}")
            return None, False, None
        selected = Version(vulnerable.version)
        if all(
            (
                advisory_version_status(finding.advisory, selected)[0] is ValidationState.VALID
                if finding.advisory.affected_ranges
                else str(selected) in versions
            )
            for finding, versions in fixable
        ):
            return candidate, len(fixable) == len(findings), vulnerable.version
        _progress(
            f"Direct upgrade {root.name} {candidate} does not resolve known fixes for "
            f"{path[-1].name}"
        )
        return None, False, None

    # Attribute each affected package to every direct root that brings it in.
    for findings in groups.values():
        affected = findings[0].dependency
        dependency_report = affected.model_dump(mode="json")
        version, covers_all = proposed_fix_version(findings)
        dependency_report["proposed_fix_version"] = version
        dependency_report["proposed_fix_covers_all_findings"] = covers_all
        paths = _dependency_paths(canonicalize_name(affected.name), dependencies, parents)
        if not paths:
            raise ValueError(f"No direct dependency path for {affected.name} {affected.version}")
        if registry is not None:
            dependency_report["latest_available_version"] = latest(affected.name)
        for path in paths:
            direct_fix, covers_findings, resolved_version = root_fix(path, findings)
            root = canonicalize_name(path[0].name)
            grouped_report[root]["vulnerabilities"].append(
                {
                    "type": "direct" if len(path) == 1 else "indirect",
                    "dependency": dependency_report,
                    "path": [{"name": item.name, "version": item.version} for item in path],
                    "direct_dependency_name": path[0].name,
                    "direct_dependency_proposed_fix_version": direct_fix,
                    "resolved_dependency_version": resolved_version,
                    "covers_all_findings": covers_findings,
                    "findings": [
                        finding.model_dump(mode="json", exclude={"dependency"})
                        for finding in findings
                    ],
                }
            )

    affected_groups = [group for group in grouped_report.values() if group["vulnerabilities"]]
    for group in affected_groups:
        vulnerabilities = group["vulnerabilities"]
        proposals = {item["direct_dependency_proposed_fix_version"] for item in vulnerabilities}
        proposal = next(iter(proposals)) if len(proposals) == 1 else None
        group["dependency"]["proposed_fix_version"] = proposal
        group["dependency"]["proposed_fix_covers_all_findings"] = bool(proposal) and all(
            item["covers_all_findings"] for item in vulnerabilities
        )
        if registry is not None:
            group["dependency"]["latest_available_version"] = latest(group["dependency"]["name"])
    report["decision"]["dependencies"] = affected_groups
    report["decision"]["reasons"] = [
        reason
        for reason in report["decision"]["reasons"]
        if reason["code"] != "EVIDENCE_INCOMPLETE"
    ]
    return report


def _parse_proposed_versions(versions_str: str | None) -> list[tuple[str, str, str, str]]:
    """Parse comma-separated proposed versions as (ecosystem, name, advisory_id, target_version)."""
    if not versions_str:
        return []

    proposed: list[tuple[str, str, str, str]] = []
    for item in versions_str.split(","):
        parts = item.strip().split(":")
        if len(parts) != 4:
            raise ValueError(
                f"Invalid proposed version format: {item}. "
                "Expected ecosystem:name:advisory_id:target_version"
            )
        if any(not part.strip() for part in parts):
            raise ValueError(f"Proposed version fields must not be empty: {item}")
        parts = [part.strip() for part in parts]
        proposed.append((parts[0], parts[1], parts[2], parts[3]))
    return proposed


def _progress(message: str) -> None:
    """Write progress to stderr without contaminating the report on stdout."""
    print(f"RiskOutpost: {message}", file=sys.stderr, flush=True)


def _log_evidence_failures(decision: CIDecision) -> None:
    """Write unavailable source details to stderr."""
    for source in decision.decision.run.evidence_sources:
        if source.state is EvidenceSourceState.UNAVAILABLE:
            _progress(f"{source.provider} unavailable: {source.error}")
            for lookup in source.lookups:
                if lookup.state is EvidenceSourceState.UNAVAILABLE:
                    _progress(f"{source.provider} lookup {lookup.lookup}: {lookup.error}")


def check_command(args: argparse.Namespace, output: TextIO | None = None) -> int:
    """Run a local CI evaluation or manual triage and return its gate exit code."""
    if output is None:
        output = sys.stdout
    repository = Path(args.repository).resolve()
    if not repository.is_dir():
        output.write(f"error: repository path does not exist: {args.repository}\n")
        return 2
    if args.ecosystem != "PyPI":
        output.write(f"error: unsupported ecosystem: {args.ecosystem}\n")
        return 2
    if args.commit and not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.commit):
        output.write("error: commit must be 40 or 64 lowercase hex characters\n")
        return 2
    if args.no_ai and args.allow_repository_content:
        output.write("error: --allow-repository-content requires CrewAI\n")
        return 2
    llm = None if args.no_ai else create_gemini_llm(get_settings())
    try:
        target = python_target(args.python_version)
        if args.commit:
            selected = resolve_manifest_at_commit(repository, args.commit, args.manifest)
        else:
            manifest = resolve_manifest(repository, args.manifest)
            selected = manifest.relative_to(repository).as_posix()
        _progress(f"Selected manifest: {selected}")
        parameters = _policy_parameters(args.policy_file)
        acceptances = load_risk_acceptances(repository, args.commit)
        proposals = _parse_proposed_versions(args.proposed)
        inventory_warnings: list[str] = []
        parents: dict[str, set[str]] = {}
        if (
            Path(selected).suffix.casefold() in {".txt", ".in"}
            or Path(selected).name == "pyproject.toml"
        ):
            is_project = Path(selected).name == "pyproject.toml"
            label = "project dependencies" if is_project else "requirements"
            _progress(f"Resolving {label} for Python {target.version} on this platform")
            resolver = resolve_project if is_project else resolve_requirements
            resolved = resolver(repository, args.commit, selected, target, progress=_progress)
            dependencies = resolved.dependencies
            parents = resolved.parents
            if resolved.assumed:
                inventory_warnings.append(
                    f"{'Project dependencies' if is_project else 'Requirements'} were resolved "
                    "for the scanner environment; selected versions may differ from the "
                    "installed deployment."
                )
        elif args.commit:
            dependencies = inventory_at_commit(
                repository, args.commit, args.manifest, args.ecosystem, parents=parents
            )
        else:
            dependencies, parents = inventory_with_parents(
                repository / selected, ecosystem=args.ecosystem
            )
        _progress(f"Resolved {len(dependencies)} dependencies")
        if args.python_version:
            inventory_warnings.append(
                f"Scan targets CPython {target.version}"
                + (" (patch version 0 was assumed)" if target.patch_assumed else "")
                + " using the scanner's operating system and architecture, "
                "which may differ from the deployment" + "."
            )
        candidates = (
            build_proposed_candidates(
                dependencies,
                args.ecosystem,
                proposals,
            )
            if proposals
            else []
        )
    except (ValueError, FileNotFoundError) as exc:
        output.write(f"error: {exc}\n")
        return 2
    except RequirementsResolutionError as exc:
        output.write(f"error: {exc}\n")
        return 1

    cache = IntelligenceCache()
    workflow: CIEvidenceWorkflow
    if args.no_ai:
        workflow = LocalCIEvidenceWorkflow(
            repository=repository, dependencies=dependencies, cache=cache, progress=_progress
        )
    else:
        assert llm is not None
        gateway = LocalAgentTools(
            repository,
            args.commit,
            dependencies,
            cache,
            allow_repository_content=args.allow_repository_content,
        )
        workflow = LocalCrewAICIEvidenceWorkflow(
            repository,
            args.commit,
            selected,
            dependencies,
            gateway,
            llm,
            mode="triage" if args.command == "triage" else "ci",
        )
        _progress("Starting CrewAI investigation")
    registry = PyPIRegistry()
    if args.command == "triage":
        validator = PyPICandidateVersionValidator(registry)
        triage = run_triage(
            repository=str(repository),
            commit_sha=args.commit,
            manifest=selected,
            workflow=workflow,
            validators={"PyPI": validator},
            parameters=parameters,
            policy_version=POLICY_VERSION,
            analyzer_version=ANALYZER_VERSION,
            cache=cache,
            proposed=candidates,
            risk_acceptances=acceptances,
            dependency_parents=parents,
        )
        paths: dict[str, list[list[DependencyRecord]]] = {
            canonicalize_name(item.finding.dependency.name): _dependency_paths(
                canonicalize_name(item.finding.dependency.name), dependencies, parents
            )
            for item in triage.ranked_findings
        }
        for item in triage.ranked_findings:
            item.dependency_paths = paths[canonicalize_name(item.finding.dependency.name)]
        triage.remediation = generate_remediation(
            repository=repository,
            commit=args.commit,
            manifest=selected,
            target=target,
            findings=[item.finding for item in triage.ranked_findings],
            paths=paths,
            evidence_complete=triage.decision.decision.evidence_complete,
            registry=registry,
            validator=validator,
        )
        for warning in inventory_warnings:
            _progress(f"Inventory warning: {warning}")
        _log_evidence_failures(triage.decision)
        if not triage.intelligence_complete:
            _progress("Triage exploitation intelligence is incomplete; see the report")
        output.write(triage.model_dump_json(indent=2) + "\n")
        _progress(f"Triage complete: {triage.decision.decision.status.value}")
        return _EXIT_CODES[triage.decision.decision.status]
    decision = evaluate_ci(
        repository=str(repository),
        commit_sha=args.commit,
        workflow=workflow,
        validators={"PyPI": PyPICandidateVersionValidator(registry)},
        parameters=parameters,
        policy_version=POLICY_VERSION,
        analyzer_version=ANALYZER_VERSION,
        proposed=candidates,
        risk_acceptances=acceptances,
        dependency_parents=parents,
    )
    for warning in inventory_warnings:
        _progress(f"Inventory warning: {warning}")
    _log_evidence_failures(decision)
    result = _json_report(
        decision,
        registry if args.json else None,
        dependencies,
        parents,
        repository,
        args.commit,
        selected,
        target,
    )
    _progress(f"Evaluation complete: {decision.decision.status.value}")
    if args.json:
        output.write(json.dumps(result, indent=2) + "\n")
    else:
        output.write(_format_human_readable(result) + "\n")
    return _EXIT_CODES[decision.decision.status]


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser."""
    parser = argparse.ArgumentParser(
        prog="riskoutpost",
        description="RiskOutpost: Assess dependency risk before it reaches production.",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # check command
    check = subparsers.add_parser(
        "check",
        help="Evaluate a local project directory for dependency risks",
    )
    check.add_argument(
        "repository",
        type=str,
        help="Project directory, absolute or relative to the current directory",
    )
    check.add_argument(
        "--commit",
        help="Optional full Git commit SHA; inventories committed manifests",
    )
    check.add_argument(
        "--ecosystem",
        type=str,
        default="PyPI",
        help="Package ecosystem to check (default: PyPI)",
    )
    check.add_argument(
        "--manifest",
        type=str,
        help="Specific manifest file to analyze (default: auto-detect)",
    )
    check.add_argument(
        "--proposed",
        type=str,
        help=(
            "Proposed version upgrades as comma-separated "
            "ecosystem:name:advisory_id:target_version entries"
        ),
    )
    check.add_argument(
        "--policy-file",
        type=str,
        help="Policy configuration file (YAML or JSON)",
    )
    check.add_argument(
        "--python-version",
        help="Target CPython version (MAJOR.MINOR[.PATCH]); defaults to the scanner interpreter",
    )
    check.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format",
    )
    check.add_argument(
        "--no-ai",
        action="store_true",
        help="Use the deterministic scanner without CrewAI or a model",
    )
    check.add_argument(
        "--allow-repository-content",
        action="store_true",
        help="Allow the model to read Python source files from the selected repository",
    )
    check.set_defaults(func=check_command)

    triage = subparsers.add_parser(
        "triage", help="Run manual CrewAI triage and export ranked findings as JSON"
    )
    triage.add_argument("repository", help="Project directory to investigate")
    triage.add_argument("--commit", help="Optional full Git commit SHA")
    triage.add_argument("--manifest", help="Specific manifest file to analyze")
    triage.add_argument("--policy-file", help="JSON or YAML policy configuration")
    triage.add_argument("--python-version", help="Target CPython version (MAJOR.MINOR[.PATCH])")
    triage.add_argument(
        "--allow-repository-content",
        action="store_true",
        help="Allow the model to read Python source files from the selected repository",
    )
    triage.set_defaults(func=check_command, ecosystem="PyPI", proposed=None, no_ai=False, json=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if not hasattr(args, "func"):
        parser.print_help()
        return 0

    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as e:
        sys.stderr.write(f"error: {e}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"fatal error: {e}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
