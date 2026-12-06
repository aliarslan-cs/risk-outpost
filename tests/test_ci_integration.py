"""Exercise the CLI, evidence workflow and policy together without network access."""

import io
import json
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

import pytest

from riskoutpost import cli
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.python_target import PythonTarget
from riskoutpost.analysis.requirements_resolution import RequirementsResult
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CandidateFix,
    EvidenceProvenance,
    ValidationState,
)
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.intelligence.cache import CachedResult


class OfflineCache:
    """Provide deterministic advisory results and explicit provider failures."""

    ttl_seconds = 3600

    def __init__(self, *, advisory: bool = False, unavailable: bool = False) -> None:
        """Configure the OSV response for one check."""
        self.advisory = advisory
        self.unavailable = unavailable

    def query_advisories(self, dependency: object) -> CachedResult[list[AdvisoryEvidence]]:
        """Return the chosen advisory response or report OSV unavailable."""
        if self.unavailable:
            raise osv.OSVError("offline fixture")
        now = datetime.now(UTC)
        advisories = (
            [
                AdvisoryEvidence(
                    advisory_id="CVE-2025-1234",
                    affected_versions=["1.0"],
                    provenance=EvidenceProvenance(provider="fixture", retrieved_at=now),
                )
            ]
            if self.advisory
            else []
        )
        return CachedResult(value=advisories, retrieved_at=now, age_seconds=0, cache_hit=False)

    def get_cvss(self, cve: str) -> object:
        """Report NVD unavailable without contacting the network."""
        raise nvd.NVDError("offline fixture")

    def get_score(self, cve: str) -> object:
        """Report EPSS unavailable without contacting the network."""
        raise epss.EPSSError("offline fixture")

    def get_kev(self, cve: str) -> object:
        """Report KEV unavailable without contacting the network."""
        raise kev.KEVError("offline fixture")


class InvalidValidator:
    """Supply an invalid candidate result without contacting the registry."""

    def validate(self, dependency: object, advisory: object, version: str) -> CandidateFix:
        """Reject the proposed version."""
        return CandidateFix(target_version=version, registry_status=ValidationState.INVALID)


@pytest.mark.parametrize(
    ("scenario", "expected_status", "expected_exit", "reason"),
    [
        ("pass", "PASS", 0, None),
        ("warn", "WARN", 0, "NO_KNOWN_FIX"),
        ("block", "BLOCK", 3, None),
        ("invalid_candidate", "WARN", 0, "NO_KNOWN_FIX"),
        ("unavailable", "WARN", 0, None),
    ],
)
def test_real_cli_pipeline_and_read_only_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    expected_status: str,
    expected_exit: int,
    reason: str | None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify real policy outcomes, output schema, exit codes and unchanged project files."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (project / "app.py").write_text("import example\n", encoding="utf-8")
    cache = OfflineCache(
        advisory=scenario in {"warn", "invalid_candidate"},
        unavailable=scenario in {"block", "unavailable"},
    )
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: cache)
    monkeypatch.setattr(cli, "PyPICandidateVersionValidator", lambda registry: InvalidValidator())
    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", lambda self, name: "3.0")

    def offline_requirements(
        repository: Path,
        commit: str | None,
        manifest: str,
        target: PythonTarget | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> RequirementsResult:
        """Return the fixture's exact inventory without network access."""
        return RequirementsResult(inventory_dependencies(repository / manifest), False)

    monkeypatch.setattr(cli, "resolve_requirements", offline_requirements)

    def deny_external_effects(*args: object, **kwargs: object) -> None:
        """Fail if evaluation opens a connection or starts an external command."""
        raise AssertionError("Unexpected external side effect")

    monkeypatch.setattr(socket.socket, "connect", deny_external_effects)
    monkeypatch.setattr(subprocess, "Popen", deny_external_effects)
    arguments = ["check", str(project), "--json", "--no-ai"]
    if scenario == "block":
        policy = tmp_path / "policy.yml"
        policy.write_text("strict_unknown_evidence: true\n", encoding="utf-8")
        arguments.extend(["--policy-file", str(policy)])
    if scenario == "invalid_candidate":
        arguments.extend(["--proposed", "PyPI:example:CVE-2025-1234:2.0"])
    before = {path.relative_to(project): path.read_bytes() for path in project.rglob("*")}

    output = io.StringIO()
    exit_code = cli.check_command(cli.create_parser().parse_args(arguments), output)

    report = json.loads(output.getvalue())
    decision = report["decision"]
    assert report["schema_version"] == "4.0"
    assert exit_code == expected_exit
    assert decision["status"] == expected_status
    if reason is not None:
        assert reason in {item["code"] for item in decision["reasons"]}
    if scenario in {"warn", "invalid_candidate"}:
        group = decision["dependencies"][0]
        assert group["dependency"]["name"] == "example"
        assert group["vulnerabilities"][0]["findings"][0]["advisory"]["advisory_id"] == (
            "CVE-2025-1234"
        )
    if scenario == "unavailable":
        assert not decision["evidence_complete"]
        assert "offline fixture" in capsys.readouterr().err
    assert "run" not in decision
    after = {path.relative_to(project): path.read_bytes() for path in project.rglob("*")}
    assert after == before
