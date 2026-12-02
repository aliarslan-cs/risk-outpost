"""Command-line interface for RiskOutpost CI evaluation."""

import argparse
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TextIO

import yaml  # type: ignore[import-untyped]

from riskoutpost.analysis.cli_reachability import CLIReachabilityAnalyzer
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.python_version_validation import PyPICandidateVersionValidator
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    resolve_requirements,
)
from riskoutpost.analysis.vulnerable_locations import load_location_mappings
from riskoutpost.ci import evaluate_ci
from riskoutpost.domain.models import GateStatus
from riskoutpost.domain.policy import PolicyParameters
from riskoutpost.intelligence.cache import IntelligenceCache
from riskoutpost.intelligence.pypi import PyPIRegistry
from riskoutpost.local_ci import (
    ANALYZER_VERSION,
    POLICY_VERSION,
    LocalCIEvidenceWorkflow,
    build_proposed_candidates,
    inventory_at_commit,
    resolve_manifest,
    resolve_manifest_at_commit,
)
from riskoutpost.riskignore import load_risk_acceptances
from riskoutpost.settings import get_settings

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
        f"Schema Version: {decision_dict['schema_version']}",
        "",
        f"Decision Reasons ({len(decision['reasons'])} total):",
    ]

    if decision["reasons"]:
        for reason in decision["reasons"]:
            lines.append(f"  - [{reason['code']}] {reason['message']}")
    else:
        lines.append("  (no reasons)")

    seen: set[tuple[str, str]] = set()
    for finding in decision.get("findings", []):
        dependency = finding["dependency"]
        identity = (dependency["name"], dependency["version"])
        usage = finding["reachability"].get("library_usage")
        if usage is None or identity in seen:
            continue
        seen.add(identity)
        lines.extend(["", f"Library usage: {identity[0]} {identity[1]} ({usage['state']})"])
        for path in usage["call_paths"]:
            lines.append("  - " + " -> ".join(
                f"{site['path']}:{site['line']} ({site['symbol']})" for site in path
            ))
        for limitation in usage["limitations"]:
            lines.append(f"  - Limitation: {limitation}")
        if finding["reachability"]["state"] == "unknown":
            for site in finding["reachability"]["call_sites"]:
                lines.append(
                    f"  - Reference: {site['path']}:{site['line']} ({site['symbol']})"
                )

    return "\n".join(lines)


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


def check_command(args: argparse.Namespace, output: TextIO = sys.stdout) -> int:
    """Run the CI evaluation for a local project and return its gate exit code."""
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
    try:
        wheelhouse = Path(args.wheelhouse).resolve() if args.wheelhouse else None
        target = python_target(args.python_version)
        if wheelhouse is not None and not wheelhouse.is_dir():
            raise ValueError("Wheelhouse must be an existing directory")
        if args.commit:
            selected = resolve_manifest_at_commit(repository, args.commit, args.manifest)
        else:
            manifest = resolve_manifest(repository, args.manifest)
            selected = manifest.relative_to(repository).as_posix()
        _progress(f"Selected manifest: {selected}")
        parameters = _policy_parameters(args.policy_file)
        acceptances = load_risk_acceptances(repository, args.commit)
        mappings = load_location_mappings(repository, args.commit)
        proposals = _parse_proposed_versions(args.proposed)
        source_wheels = None
        inventory_warning = None
        if Path(selected).suffix.casefold() in {".txt", ".in"}:
            _progress(f"Resolving requirements for Python {target.version} on this platform")
            resolved = resolve_requirements(
                repository, args.commit, selected, wheelhouse, target, progress=_progress
            )
            dependencies = resolved.dependencies
            source_wheels = resolved.wheels
            if resolved.assumed:
                inventory_warning = (
                    "Requirements were resolved for the scanner environment; selected versions "
                    "may differ from the installed deployment."
                )
        elif args.commit:
            dependencies = inventory_at_commit(
                repository, args.commit, args.manifest, args.ecosystem
            )
        else:
            dependencies = inventory_dependencies(repository / selected, ecosystem=args.ecosystem)
        _progress(f"Resolved {len(dependencies)} dependencies")
        if args.python_version:
            inventory_warning = (
                f"Scan targets CPython {target.version} on the scanner's platform, "
                "which was not verified against the installed deployment"
                + ("; patch version 0 was assumed" if target.patch_assumed else "")
                + "."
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

    with TemporaryDirectory(prefix="riskoutpost-snapshot-") as directory:
        analyzer = CLIReachabilityAnalyzer(
            repository, args.commit, dependencies, args.manifest, mappings, Path(directory),
            wheelhouse, source_wheels,
            target.tags if args.python_version else None,
            _progress,
        )
        workflow = LocalCIEvidenceWorkflow(
            repository=repository,
            dependencies=dependencies,
            cache=IntelligenceCache(),
            analyzer=analyzer,
            inventory_warning=inventory_warning,
            progress=_progress,
        )
        decision = evaluate_ci(
            repository=str(repository),
            commit_sha=args.commit,
            workflow=workflow,
            validators={"PyPI": PyPICandidateVersionValidator(PyPIRegistry())},
            parameters=parameters,
            policy_version=POLICY_VERSION,
            analyzer_version=ANALYZER_VERSION,
            proposed=candidates,
            risk_acceptances=acceptances,
        )
    result = decision.model_dump(mode="json")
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
        help="Optional full Git commit SHA; inventories and scans committed files",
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
        "--wheelhouse",
        help="Use locked wheels from this directory instead of downloading them from PyPI",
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
    check.set_defaults(func=check_command)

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
