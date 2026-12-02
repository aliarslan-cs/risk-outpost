"""Command-line interface for RiskOutpost CI evaluation."""

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO


def _format_human_readable(decision_dict: dict) -> str:
    """Format CI decision as human-readable output."""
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
            lines.append(f"  - {reason}")
    else:
        lines.append("  (no reasons)")
    
    if decision_dict.get("recommendation"):
        rec = decision_dict["recommendation"]
        lines.extend([
            "",
            f"Workflow Recommendation: {rec['status']}",
            f"Rationale: {rec['rationale']}",
        ])
        if rec.get("candidates"):
            lines.append(f"Suggested Candidates ({len(rec['candidates'])} total):")
            for candidate in rec["candidates"]:
                dep = candidate["dependency"]
                lines.append(
                    f"  - {dep['ecosystem']}:{dep['name']}"
                    f" {dep['version']} -> {candidate['target_version']}"
                    f" for {candidate['advisory_id']}"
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
        proposed.append((parts[0], parts[1], parts[2], parts[3]))
    return proposed


def check_command(args: argparse.Namespace, output: TextIO = sys.stdout) -> int:
    """Execute the check command and return the appropriate exit code."""
    # TODO: Implement full check command with actual workflow integration
    # This is a skeleton that validates arguments and shows the structure
    
    if not Path(args.repository).exists():
        output.write(f"error: repository path does not exist: {args.repository}\n")
        return 2
    
    if args.ecosystem and args.ecosystem not in ("PyPI",):
        output.write(f"error: unsupported ecosystem: {args.ecosystem}\n")
        return 2
    
    # Validate proposed versions format if provided
    if args.proposed:
        try:
            _parse_proposed_versions(args.proposed)
        except ValueError as e:
            output.write(f"error: {e}\n")
            return 2
    
    # TODO: Implement actual CI evaluation with CrewAI workflow
    # For now, this is a placeholder implementation
    output.write(
        json.dumps({
            "schema_version": "1.0",
            "decision": {
                "status": "PASS",
                "reasons": []
            }
        })
        if args.json
        else "RiskOutpost CI Evaluation\n"
        "========================\n"
        "\nStatus: PASS\n"
        "Schema Version: 1.0\n"
    )
    
    return 0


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
        help="Evaluate a repository commit for dependency risks",
    )
    check.add_argument(
        "repository",
        type=str,
        help="Path to the repository directory",
    )
    check.add_argument(
        "--commit",
        type=str,
        required=True,
        help="Commit SHA to evaluate (40 or 64 hex characters)",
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
