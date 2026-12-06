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
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    RequirementsResult,
)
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
    args = create_parser().parse_args(["check", *argv, "--no-ai"])
    output = io.StringIO()
    return check_command(args, output), output.getvalue()


def test_clean_project_passes_and_writes_nothing(project: Path, offline_cache: None) -> None:
    """A dependency with no advisories passes, and the check leaves the repo unchanged."""
    before = sorted(path.name for path in project.iterdir())

    code, output = run_check([str(project), "--json"])

    result = json.loads(output)
    assert code == 0
    assert result["schema_version"] == "4.0"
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
    assert decision["dependencies"] == []
    assert "run" not in decision
    assert "osv unavailable" not in output
    stderr = capsys.readouterr().err
    assert "OSV unavailable" in stderr
    assert "example" in stderr
    assert "osv unavailable" in stderr


def test_inventory_assumptions_are_logged_without_affecting_pass(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Log resolution assumptions without treating a successful inventory as unavailable."""
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True)
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([dependency], True)
    )
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache())

    code, output = run_check([str(project), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "PASS"
    assert decision["evidence_complete"]
    assert decision["reasons"] == []
    assert "scanner environment" not in output
    assert "Inventory warning: Requirements were resolved for the scanner environment" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize(
    ("version", "target", "patch_assumed"),
    [("3.12", "3.12.0", True), ("3.12.7", "3.12.7", False)],
)
def test_target_version_logs_inventory_warning(
    project: Path,
    offline_cache: None,
    capsys: pytest.CaptureFixture[str],
    version: str,
    target: str,
    patch_assumed: bool,
) -> None:
    """Distinguish target assumptions from an unavailable inventory."""
    code, output = run_check([str(project), "--python-version", version, "--json"])

    assert code == 0
    decision = json.loads(output)["decision"]
    assert decision["status"] == "PASS"
    assert decision["evidence_complete"]
    stderr = capsys.readouterr().err
    assert f"Inventory warning: Scan targets CPython {target}" in stderr
    assert (
        "using the scanner's operating system and architecture, "
        "which may differ from the deployment."
    ) in stderr
    assert "inventory unavailable" not in stderr
    assert ("patch version 0 was assumed" in stderr) is patch_assumed


@pytest.mark.parametrize("provider_fails", [False, True])
def test_inventory_assumptions_preserve_strict_evidence_policy(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    provider_fails: bool,
) -> None:
    """Keep actual provider failures blocking while logging both inventory assumptions."""
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([dependency], True)
    )
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(osv_fails=provider_fails))
    policy = project / "policy.yaml"
    policy.write_text("strict_unknown_evidence: true\n", encoding="utf-8")

    code, output = run_check(
        [str(project), "--python-version", "3.12.0", "--policy-file", str(policy), "--json"]
    )

    decision = json.loads(output)["decision"]
    assert code == (3 if provider_fails else 0)
    assert decision["status"] == ("BLOCK" if provider_fails else "PASS")
    assert decision["evidence_complete"] is not provider_fails
    stderr = capsys.readouterr().err
    assert "Inventory warning: Requirements were resolved" in stderr
    assert "Inventory warning: Scan targets CPython 3.12.0" in stderr
    assert ("OSV unavailable" in stderr) is provider_fails


def test_inventory_assumptions_do_not_hide_vulnerability_reasons(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep blocking vulnerability reasons when inventory assumptions are present."""
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True)
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([dependency], True)
    )
    advisory = _advisory("GHSA-one").model_copy(update={"fixed_versions": ["2.0"]})
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[advisory]))

    code, output = run_check([str(project), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 3
    assert decision["evidence_complete"]
    assert [reason["code"] for reason in decision["reasons"]] == ["FIX_AVAILABLE"]
    assert decision["dependencies"][0]["dependency"]["proposed_fix_version"] == "2.0"
    assert decision["dependencies"][0]["dependency"]["proposed_fix_covers_all_findings"] is True
    vulnerability = decision["dependencies"][0]["vulnerabilities"][0]
    assert vulnerability["direct_dependency_name"] == "example"
    assert vulnerability["direct_dependency_proposed_fix_version"] == "2.0"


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


@pytest.mark.parametrize("outcome", ["fixed", "partial", "removed", "unavailable", "lookup"])
def test_indirect_finding_reports_paths_and_verified_direct_upgrade(
    project: Path, monkeypatch: pytest.MonkeyPatch, outcome: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Trace shared transitives and only propose root upgrades that resolve the finding."""
    roots = [
        DependencyRecord(name="first", ecosystem="PyPI", version="1", is_direct=True),
        DependencyRecord(name="second", ecosystem="PyPI", version="1", is_direct=True),
        DependencyRecord(name="clean", ecosystem="PyPI", version="1", is_direct=True),
    ]
    child = DependencyRecord(name="child", ecosystem="PyPI", version="1", is_direct=False)
    parents = {"child": {"first", "second"}}
    simulated: list[str] = []

    def resolve(
        repository: Path,
        commit: str | None,
        manifest: str,
        target: PythonTarget | None = None,
        progress: Callable[[str], None] | None = None,
        *,
        upgrade: tuple[str, str] | None = None,
    ) -> RequirementsResult:
        """Return the inventory or one simulated direct upgrade."""
        if upgrade is None:
            return RequirementsResult([*roots, child], False, parents)
        simulated.append(upgrade[0])
        if upgrade[0] == "second" and outcome == "unavailable":
            raise RequirementsResolutionError("metadata unavailable")
        if upgrade[0] == "second" and outcome == "removed":
            return RequirementsResult(roots, False)
        version = "2" if upgrade[0] == "second" else "1"
        changed = child.model_copy(update={"version": version})
        return RequirementsResult([*roots, changed], False, parents)

    class ChildCache(FakeCache):
        """Return a fixable advisory only for the transitive dependency."""

        def query_advisories(
            self, dependency: DependencyRecord
        ) -> CachedResult[list[AdvisoryEvidence]]:
            """Produce advisory evidence for the selected package."""
            advisory = _advisory("GHSA-child").model_copy(update={"fixed_versions": ["2"]})
            self._advisories = (
                [advisory, _advisory("GHSA-unfixed")]
                if dependency.name == "child" and outcome == "partial"
                else [advisory]
                if dependency.name == "child"
                else []
            )
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "resolve_requirements", resolve)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: ChildCache())
    if outcome == "lookup":

        def latest(self: pypi.PyPIRegistry, name: str) -> str:
            """Fail the second root's registry lookup explicitly."""
            if name == "second":
                raise pypi.PyPIError("registry unavailable")
            return "3.0"

        monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", latest)
    code, output = run_check([str(project), "--json"])

    groups = json.loads(output)["decision"]["dependencies"]
    paths = [group["vulnerabilities"][0] for group in groups if group["vulnerabilities"]]
    assert code == 3
    assert [[item["name"] for item in entry["path"]] for entry in paths] == [
        ["first", "child"],
        ["second", "child"],
    ]
    assert [group["dependency"]["name"] for group in groups] == ["first", "second"]
    assert [entry["direct_dependency_name"] for entry in paths] == ["first", "second"]
    assert all(
        entry["type"] == "indirect" and entry["dependency"]["name"] == "child" for entry in paths
    )
    assert paths[0]["direct_dependency_proposed_fix_version"] is None
    assert paths[1]["direct_dependency_proposed_fix_version"] == (
        None if outcome in {"unavailable", "lookup"} else "3.0"
    )
    assert paths[1]["resolved_dependency_version"] == (
        "2" if outcome in {"fixed", "partial"} else None
    )
    assert paths[1]["covers_all_findings"] is (outcome in {"fixed", "removed"})
    assert (
        groups[1]["dependency"]["proposed_fix_version"]
        == paths[1]["direct_dependency_proposed_fix_version"]
    )
    if outcome == "unavailable":
        assert "metadata unavailable" in capsys.readouterr().err
    if outcome == "lookup":
        stderr = capsys.readouterr().err
        assert "registry unavailable" in stderr
        assert "No newer direct release available to verify for second" not in stderr
    assert simulated == (["first"] if outcome == "lookup" else ["first", "second"])


def test_dependency_paths_find_shortest_routes_through_cycles() -> None:
    """Trace each direct root without looping through cyclic dependencies."""
    dependencies = [
        DependencyRecord(name=name, ecosystem="PyPI", version="1", is_direct=name in {"a", "b"})
        for name in ("a", "b", "middle", "child")
    ]
    parents = {"child": {"a", "middle"}, "middle": {"b", "child"}}
    paths = cli._dependency_paths("child", dependencies, parents)
    assert [[item.name for item in path] for path in paths] == [
        ["a", "child"],
        ["b", "middle", "child"],
    ]


@pytest.mark.parametrize(("direct_fix", "aggregate"), [("2", None), ("3.0", "3.0")])
def test_direct_proposal_requires_matching_vulnerability_fixes(
    project: Path, monkeypatch: pytest.MonkeyPatch, direct_fix: str, aggregate: str | None
) -> None:
    """Only present a common proposal when every vulnerability proposes the same upgrade."""
    root = DependencyRecord(name="root", ecosystem="PyPI", version="1", is_direct=True)
    child = DependencyRecord(name="child", ecosystem="PyPI", version="1", is_direct=False)
    parents = {"child": {"root"}}

    def resolve(*args: object, **kwargs: object) -> RequirementsResult:
        """Resolve the child to its fixed version only for the simulated upgrade."""
        resolved_child = (
            child.model_copy(update={"version": "2"}) if kwargs.get("upgrade") else child
        )
        return RequirementsResult([root, resolved_child], False, parents)

    monkeypatch.setattr(cli, "resolve_requirements", resolve)

    class FixedCache(FakeCache):
        """Return separate documented fixes for the root and its child."""

        def query_advisories(
            self, dependency: DependencyRecord
        ) -> CachedResult[list[AdvisoryEvidence]]:
            """Produce a fix boundary for the requested dependency."""
            version = direct_fix if dependency.name == "root" else "2"
            self._advisories = [
                _advisory("GHSA-fixed").model_copy(update={"fixed_versions": [version]})
            ]
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FixedCache())

    code, output = run_check([str(project), "--json"])

    group = json.loads(output)["decision"]["dependencies"][0]
    assert code == 3
    assert group["dependency"]["proposed_fix_version"] == aggregate
    assert group["dependency"]["proposed_fix_covers_all_findings"] is (aggregate is not None)
    assert {
        item["type"]: item["direct_dependency_proposed_fix_version"]
        for item in group["vulnerabilities"]
    } == {"direct": direct_fix, "indirect": "3.0"}


def test_unattributed_indirect_finding_is_not_silently_dropped(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail explicitly when a reported indirect finding has no direct dependency path."""
    child = DependencyRecord(name="child", ecosystem="PyPI", version="1", is_direct=False)
    monkeypatch.setattr(
        cli, "resolve_requirements", lambda *args, **kwargs: RequirementsResult([child], False)
    )
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[_advisory("GHSA-child")])
    )
    with pytest.raises(ValueError, match="No direct dependency path for child"):
        run_check([str(project), "--json"])


@pytest.mark.parametrize("lock_name", ["uv.lock", "poetry.lock"])
def test_lockfile_indirect_finding_uses_project_upgrade_simulation(
    project: Path, monkeypatch: pytest.MonkeyPatch, lock_name: str
) -> None:
    """Use the lockfile upgrade simulation for an indirect finding."""
    root = DependencyRecord(name="root", ecosystem="PyPI", version="1", is_direct=True)
    child = DependencyRecord(name="child", ecosystem="PyPI", version="1", is_direct=False)
    monkeypatch.setattr(cli, "resolve_manifest", lambda *args: project / lock_name)
    monkeypatch.setattr(
        cli, "inventory_with_parents", lambda *args, **kwargs: ([root, child], {"child": {"root"}})
    )
    calls: list[tuple[str, str]] = []

    def simulate(
        repository: Path,
        commit: str | None,
        manifest: str,
        target: PythonTarget,
        upgrade: tuple[str, str],
    ) -> RequirementsResult:
        """Return a fixed indirect dependency for the candidate upgrade."""
        assert manifest == lock_name
        calls.append(upgrade)
        return RequirementsResult([root, child.model_copy(update={"version": "2"})], False)

    class ChildCache(FakeCache):
        """Return a fixed advisory for the indirect dependency."""

        def query_advisories(
            self, dependency: DependencyRecord
        ) -> CachedResult[list[AdvisoryEvidence]]:
            """Produce advisory evidence for the selected package."""
            self._advisories = (
                [_advisory("GHSA-child").model_copy(update={"fixed_versions": ["2"]})]
                if dependency.name == "child"
                else []
            )
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "resolve_lockfile_upgrade", simulate)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: ChildCache())
    code, output = run_check([str(project), "--json"])
    path = json.loads(output)["decision"]["dependencies"][0]["vulnerabilities"][0]
    assert code == 3
    assert path["direct_dependency_proposed_fix_version"] == "3.0"
    assert path["resolved_dependency_version"] == "2"
    assert calls == [("root", "3.0")]


def test_json_groups_direct_and_indirect_findings_by_direct_dependency(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep all advisory evidence under each direct root, including shared transitives."""
    dependencies = [
        DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True),
        DependencyRecord(name="other", ecosystem="PyPI", version="1.0", is_direct=True),
        DependencyRecord(name="child", ecosystem="PyPI", version="2.0", is_direct=False),
    ]
    parents = {"child": {"example", "other"}}
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda *args, **kwargs: RequirementsResult(dependencies, False, parents),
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
    assert [group["dependency"]["name"] for group in groups] == ["example", "other"]
    for group in groups:
        assert group["dependency"]["proposed_fix_version"] is None
        assert group["dependency"]["proposed_fix_covers_all_findings"] is False
        assert group["dependency"]["latest_available_version"] == "3.0"
        vulnerabilities = group["vulnerabilities"]
        assert {item["type"] for item in vulnerabilities} == {"direct", "indirect"}
        assert {item["dependency"]["name"] for item in vulnerabilities} == {
            group["dependency"]["name"],
            "child",
        }
        for vulnerability in vulnerabilities:
            assert [item["advisory"]["advisory_id"] for item in vulnerability["findings"]] == [
                "GHSA-one",
                "GHSA-two",
            ]
            assert all(item["finding_id"] for item in vulnerability["findings"])
    assert set(lookups) == {"example", "other", "child"}
    assert len(lookups) == 3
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
        "recommendation_warnings": [],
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
        cli,
        "IntelligenceCache",
        lambda **_: FakeCache(
            advisories=[_advisory("GHSA-one").model_copy(update={"fixed_versions": ["2"]})]
        ),
    )
    code, output = run_check([str(project), "--json"])
    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    assert decision["accepted_risks"][0]["reason"] == "Temporary mitigation"
    assert (
        decision["dependencies"][0]["vulnerabilities"][0]["findings"][0]["advisory"]["advisory_id"]
        == "GHSA-one"
    )


def test_expired_riskignore_is_an_input_error(project: Path, offline_cache: None) -> None:
    """An expired entry fails rather than suppressing any finding."""
    (project / ".riskignore").write_text(
        "risks:\n- finding_id: x\n  reason: old\n  expires: 2000-01-01\n",
        encoding="utf-8",
    )
    code, output = run_check([str(project)])
    assert code == 2
    assert "expired" in output
