"""Tests for the check command wired to the real CI evaluation pipeline."""

import io
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

import pytest

from riskoutpost import cli
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.python_target import PythonTarget
from riskoutpost.analysis.requirements_resolution import RequirementsResult
from riskoutpost.cli import check_command, create_parser
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CvssEvidence,
    DependencyRecord,
    EpssEvidence,
    EvidenceProvenance,
    GateStatus,
    KevEvidence,
)
from riskoutpost.intelligence import epss, kev, nvd, osv, pypi
from riskoutpost.intelligence.cache import CachedResult


@pytest.fixture(autouse=True)
def offline_cve_records(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep CLI inventory tests offline."""
    cache_base = str(tmp_path.parent / f"{tmp_path.name}-cache")
    monkeypatch.setenv("LOCALAPPDATA", cache_base)
    monkeypatch.setenv("XDG_CACHE_HOME", cache_base)

    def offline_requirements(
        repository: Path,
        commit: str | None,
        manifest: str,
        target: PythonTarget | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> RequirementsResult:
        """Preserve existing pinned-inventory fixtures without provider requests."""
        if commit is not None:
            dependencies = cli.inventory_at_commit(repository, commit, manifest, "PyPI")
        else:
            dependencies = inventory_dependencies(repository / manifest)
        return RequirementsResult(dependencies, False)

    monkeypatch.setattr(cli, "resolve_requirements", offline_requirements)
    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", lambda self, name: "3.0")


class FakeCache:
    """Offline stand-in for IntelligenceCache; CVE lookups always fail as unavailable."""

    ttl_seconds = 3600

    def __init__(
        self, *, osv_fails: bool = False, advisories: list[AdvisoryEvidence] | None = None
    ) -> None:
        """Choose whether OSV fails and which advisories it returns."""
        self._osv_fails = osv_fails
        self._advisories = advisories or []
        self.queried: list[DependencyRecord] = []

    def query_advisories(
        self, dependency: DependencyRecord
    ) -> CachedResult[list[AdvisoryEvidence]]:
        """Return the configured advisories, or raise a provider error when configured to fail."""
        self.queried.append(dependency)
        if self._osv_fails:
            raise osv.OSVError("osv unavailable")
        return CachedResult(
            value=list(self._advisories),
            retrieved_at=datetime.now(UTC),
            age_seconds=0.0,
            cache_hit=True,
        )

    def get_cvss(self, cve_id: str) -> object:
        """Simulate an unavailable NVD lookup."""
        raise nvd.NVDError("nvd unavailable")

    def get_score(self, cve_id: str) -> object:
        """Simulate an unavailable EPSS lookup."""
        raise epss.EPSSError("epss unavailable")

    def get_kev(self, cve_id: str) -> object:
        """Simulate an unavailable KEV lookup."""
        raise kev.KEVError("kev unavailable")


class CompleteFakeCache(FakeCache):
    """Provide fresh offline intelligence for an advisory."""

    def get_cvss(self, cve_id: str) -> CachedResult[nvd.NVDResult]:
        """Return a CVSS record."""
        now = datetime.now(UTC)
        provenance = EvidenceProvenance(provider="fixture", retrieved_at=now)
        result = nvd.NVDResult(
            cve_id=cve_id,
            found=True,
            metrics=[
                nvd.NVDMetric(
                    version="3.1",
                    source="fixture",
                    metric_type="Primary",
                    evidence=CvssEvidence(score=5, provenance=provenance),
                )
            ],
            provenance=provenance,
        )
        return CachedResult(value=result, retrieved_at=now, age_seconds=0, cache_hit=False)

    def get_score(self, cve_id: str) -> CachedResult[epss.EPSSResult]:
        """Return an EPSS score."""
        now = datetime.now(UTC)
        provenance = EvidenceProvenance(provider="fixture", retrieved_at=now)
        result = epss.EPSSResult(
            cve_id=cve_id,
            score_date=now.date(),
            evidence=EpssEvidence(score=0.01, provenance=provenance),
            provenance=provenance,
        )
        return CachedResult(value=result, retrieved_at=now, age_seconds=0, cache_hit=False)

    def get_kev(self, cve_id: str) -> CachedResult[kev.KEVResult]:
        """Return a fresh KEV non-match."""
        now = datetime.now(UTC)
        provenance = EvidenceProvenance(provider="fixture", retrieved_at=now)
        result = kev.KEVResult(
            cve_id=cve_id,
            catalog_version="1",
            catalog_released_at=now,
            evidence=KevEvidence(listed=False, provenance=provenance),
        )
        return CachedResult(value=result, retrieved_at=now, age_seconds=0, cache_hit=False)


def _advisory(advisory_id: str) -> AdvisoryEvidence:
    """Build an advisory whose alias is a CVE shared with other advisories."""
    return AdvisoryEvidence(
        advisory_id=advisory_id,
        affected_versions=["1.0"],
        aliases=["CVE-2020-0001"],
        provenance=EvidenceProvenance(provider="OSV", retrieved_at=datetime.now(UTC)),
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Create a non-Git PyPI project with one pinned dependency."""
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def offline_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the network-backed cache with a fake that returns no advisories."""
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache())


def run_check(argv: list[str]) -> tuple[int, str]:
    """Run the check command through the real parser and capture its output."""
    args = create_parser().parse_args(["check", *argv])
    output = io.StringIO()
    return check_command(args, output), output.getvalue()


def test_clean_project_passes_and_writes_nothing(project: Path, offline_cache: None) -> None:
    """A dependency with no advisories passes, and the check leaves the repo unchanged."""
    before = sorted(path.name for path in project.iterdir())

    code, output = run_check([str(project), "--json"])

    result = json.loads(output)
    assert code == 0
    assert result["schema_version"] == "3.0"
    assert result["decision"]["status"] == GateStatus.PASS.value
    assert result["decision"]["dependencies"] == []
    assert "findings" not in result["decision"]
    assert "run" not in result["decision"]
    assert sorted(path.name for path in project.iterdir()) == before


def test_human_output_contains_status_line(project: Path, offline_cache: None) -> None:
    """Human output keeps the 'Status:' line that the action parses."""
    code, output = run_check([str(project)])

    assert code == 0
    assert "Status: PASS" in output
    assert "Evidence complete: yes" in output


def test_human_output_indicates_incomplete_evidence(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Make an evidence-only warning understandable without a generic reason."""
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(osv_fails=True))

    code, output = run_check([str(project)])

    assert code == 0
    assert "Status: WARN" in output
    assert "Evidence complete: no" in output
    assert "EVIDENCE_INCOMPLETE" not in output


def test_provider_failure_downgrades_to_warn(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Warn on unavailable evidence and log its details without adding run data."""
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(osv_fails=True))

    code, output = run_check([str(project), "--json"])

    assert code == 0
    decision = json.loads(output)["decision"]
    assert decision["status"] == GateStatus.WARN.value
    assert not decision["evidence_complete"]
    assert decision["reasons"] == []
    assert "run" not in decision
    assert "osv unavailable" not in output
    stderr = capsys.readouterr().err
    assert "OSV unavailable" in stderr
    assert "example" in stderr
    assert "osv unavailable" in stderr


def test_inventory_failure_details_are_logged_not_reported(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Retain the incomplete warning while moving inventory details to stderr."""
    dependency = DependencyRecord(
        name="example", ecosystem="PyPI", version="1.0", is_direct=True
    )
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([dependency], True)
    )
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache())

    code, output = run_check([str(project), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    assert not decision["evidence_complete"]
    assert decision["reasons"] == []
    assert "scanner environment" not in output
    assert "scanner environment" in capsys.readouterr().err


def test_incomplete_evidence_does_not_hide_vulnerability_reasons(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep actionable vulnerability reasons when inventory evidence is incomplete."""
    dependency = DependencyRecord(
        name="example", ecosystem="PyPI", version="1.0", is_direct=True
    )
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([dependency], True)
    )
    advisory = _advisory("GHSA-one").model_copy(update={"fixed_versions": ["2.0"]})
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[advisory]))

    code, output = run_check([str(project), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 3
    assert not decision["evidence_complete"]
    assert [reason["code"] for reason in decision["reasons"]] == ["FIX_AVAILABLE"]
    assert decision["dependencies"][0]["dependency"]["proposed_fix_version"] == "2.0"
    assert decision["dependencies"][0]["dependency"]["proposed_fix_covers_all_findings"] is True


def test_shared_cve_across_advisories_completes(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two advisories sharing a CVE do not duplicate its lookup; the run completes with WARN."""
    advisories = [_advisory("GHSA-one"), _advisory("GHSA-two")]
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=advisories))

    code, output = run_check([str(project), "--json"])

    assert code == 0
    assert json.loads(output)["decision"]["status"] == GateStatus.WARN.value


def test_json_marks_a_fix_as_partial_when_an_advisory_has_no_fix(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expose a documented fix without implying it resolves an unfixed advisory."""
    advisories = [
        _advisory("GHSA-fixed").model_copy(update={"fixed_versions": ["2.0"]}),
        _advisory("GHSA-unfixed"),
    ]
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=advisories))

    code, output = run_check([str(project), "--json"])

    dependency = json.loads(output)["decision"]["dependencies"][0]["dependency"]
    assert code == 3
    assert dependency["proposed_fix_version"] == "2.0"
    assert dependency["proposed_fix_covers_all_findings"] is False


def test_json_groups_findings_by_dependency_and_version(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep multiple advisories together while separating distinct dependency versions."""
    dependencies = [
        DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True),
        DependencyRecord(name="other", ecosystem="PyPI", version="1.0", is_direct=False),
        DependencyRecord(name="example", ecosystem="PyPI", version="2.0", is_direct=False),
    ]
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult(dependencies, False)
    )
    advisories = [_advisory("GHSA-one"), _advisory("GHSA-two")]
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=advisories))
    lookups: list[str] = []

    def latest(self: pypi.PyPIRegistry, name: str) -> str:
        """Track registry queries and provide a stable release."""
        lookups.append(name)
        return "3.0"

    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", latest)

    code, output = run_check([str(project), "--json"])

    decision = json.loads(output)["decision"]
    groups = decision["dependencies"]
    assert code == 0
    assert [(group["dependency"]["name"], group["dependency"]["version"]) for group in groups] == [
        ("example", "1.0"),
        ("other", "1.0"),
        ("example", "2.0"),
    ]
    for group in groups:
        assert group["dependency"]["proposed_fix_version"] is None
        assert group["dependency"]["proposed_fix_covers_all_findings"] is False
        assert group["dependency"]["latest_available_version"] == "3.0"
        assert [item["advisory"]["advisory_id"] for item in group["findings"]] == [
            "GHSA-one",
            "GHSA-two",
        ]
        assert all("dependency" not in item and item["finding_id"] for item in group["findings"])
    assert not groups[1]["dependency"]["is_direct"]
    assert lookups == ["example", "other"]
    assert "run" not in decision


def test_failed_latest_lookup_is_logged_without_changing_gate(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep the advisory result while making registry lookup failures visible."""
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[_advisory("GHSA-one")])
    )

    def unavailable(self: pypi.PyPIRegistry, name: str) -> str:
        """Simulate an unavailable PyPI registry."""
        raise pypi.PyPIError("registry unavailable")

    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", unavailable)
    code, output = run_check([str(project), "--json"])
    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    assert decision["evidence_complete"]
    assert decision["dependencies"][0]["dependency"]["latest_available_version"] is None
    assert "registry unavailable" not in output
    assert "registry unavailable" in capsys.readouterr().err


def test_block_status_maps_to_exit_code_three(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A BLOCK decision from the pipeline returns a non-zero exit code."""
    body = {
        "schema_version": "1.0",
        "decision": {"status": "BLOCK", "reasons": [], "evidence_complete": True},
    }
    blocked = SimpleNamespace(
        decision=SimpleNamespace(
            status=GateStatus.BLOCK, findings=[], run=SimpleNamespace(evidence_sources=[])
        ),
        model_dump=lambda mode, exclude: body,
    )
    monkeypatch.setattr(cli, "evaluate_ci", lambda **_: blocked)

    code, output = run_check([str(project)])

    assert code == 3
    assert "Status: BLOCK" in output


@pytest.mark.parametrize(
    "argv",
    [
        ["/nonexistent/path"],
        ["{repo}", "--ecosystem", "Invalid"],
        ["{repo}", "--manifest", "missing.txt"],
        ["{repo}", "--proposed", "PyPI:absent:CVE-2025-1:2.0"],
    ],
    ids=["missing-repo", "bad-ecosystem", "missing-manifest", "unmatched-proposal"],
)
def test_invalid_input_returns_exit_two(
    project: Path, offline_cache: None, argv: list[str]
) -> None:
    """Input problems are reported as usage errors before any evaluation runs."""
    resolved = [str(project) if arg == "{repo}" else arg for arg in argv]

    code, output = run_check(resolved)

    assert code == 2
    assert output.startswith("error:")


def test_manifest_outside_repository_is_rejected(project: Path, offline_cache: None) -> None:
    """A manifest path that escapes the repository is refused."""
    code, output = run_check([str(project), "--manifest", "../outside.txt"])

    assert code == 2
    assert "error:" in output


def test_inventory_uses_current_project_files(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI inventories the supplied directory's current manifest."""
    cache = FakeCache()
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: cache)
    (project / "requirements.txt").write_text("other==2.0\n", encoding="utf-8")
    code, output = run_check([str(project), "--json"])
    assert code == 0
    assert json.loads(output)["decision"]["status"] == "PASS"
    assert [dependency.name for dependency in cache.queried] == ["other"]


def test_optional_commit_uses_committed_manifest(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Commit mode ignores subsequent changes to the working-tree manifest."""
    cache = FakeCache()
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: cache)
    for args in (
        ["init", "-q"],
        ["config", "user.email", "test@example.invalid"],
        ["config", "user.name", "Test"],
        ["add", "requirements.txt"],
        ["commit", "-qm", "test"],
    ):
        subprocess.run(["git", "-C", str(project), *args], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
    ).strip()
    (project / "requirements.txt").write_text("other==2.0\n", encoding="utf-8")
    code, output = run_check([str(project), "--commit", commit, "--json"])
    assert code == 0
    assert json.loads(output)["decision"]["status"] == "PASS"
    assert [dependency.name for dependency in cache.queried] == ["example"]


def test_unavailable_commit_is_rejected(project: Path, offline_cache: None) -> None:
    """Commit mode does not silently fall back to the local directory."""
    code, output = run_check([str(project), "--commit", "a" * 40])
    assert code == 2
    assert "error:" in output


def test_policy_file_can_block_incomplete_evidence(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Strict policy produces a real BLOCK when a provider fails."""
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(osv_fails=True))
    policy = project / "policy.yml"
    policy.write_text("strict_unknown_evidence: true\n", encoding="utf-8")
    code, output = run_check([str(project), "--policy-file", str(policy), "--json"])
    assert code == 3
    assert json.loads(output)["decision"]["status"] == "BLOCK"


def test_local_risk_acceptance_is_reported_without_hiding_evidence(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI reports an accepted finding and retains its advisory evidence."""
    (project / ".riskignore").write_text(
        "risks:\n- finding_id: PyPI:example:1.0:GHSA-one\n"
        "  reason: Temporary mitigation\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[_advisory("GHSA-one")])
    )
    code, output = run_check([str(project), "--json"])
    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["accepted_risks"][0]["reason"] == "Temporary mitigation"
    assert decision["dependencies"][0]["findings"][0]["advisory"]["advisory_id"] == "GHSA-one"


def test_expired_riskignore_is_an_input_error(project: Path, offline_cache: None) -> None:
    """An expired entry fails rather than suppressing any finding."""
    (project / ".riskignore").write_text(
        "risks:\n- finding_id: x\n  reason: old\n  expires: 2000-01-01\n",
        encoding="utf-8",
    )
    code, output = run_check([str(project)])
    assert code == 2
    assert "expired" in output
