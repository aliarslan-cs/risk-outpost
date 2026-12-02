"""Tests for the check command wired to the real CI evaluation pipeline."""

import hashlib
import io
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Callable
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from riskoutpost import cli
from riskoutpost.analysis import cli_python_snapshot, requirements_resolution, vulnerable_locations
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.python_target import PythonTarget
from riskoutpost.analysis.requirements_resolution import RequirementsResult, resolve_requirements
from riskoutpost.cli import check_command, create_parser
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CvssEvidence,
    EpssEvidence,
    EvidenceProvenance,
    GateStatus,
    KevEvidence,
)
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.intelligence.cache import CachedResult


@pytest.fixture(autouse=True)
def offline_cve_records(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep CLI tests offline and isolate the per-user wheel cache."""
    cache_base = str(tmp_path.parent / f"{tmp_path.name}-cache")
    monkeypatch.setenv("LOCALAPPDATA", cache_base)
    monkeypatch.setenv("XDG_CACHE_HOME", cache_base)

    def offline_requirements(
        repository: Path, commit: str | None, manifest: str, wheelhouse: Path | None,
        target: PythonTarget | None = None, progress: Callable[[str], None] | None = None,
    ) -> RequirementsResult:
        """Preserve existing pinned-inventory fixtures without provider requests."""
        if commit is not None:
            dependencies = cli.inventory_at_commit(repository, commit, manifest, "PyPI")
        else:
            dependencies = inventory_dependencies(repository / manifest)
        return RequirementsResult(dependencies, {}, False)

    monkeypatch.setattr(cli, "resolve_requirements", offline_requirements)

    def unavailable(cve: str) -> dict:
        """Report an unavailable CVE record."""
        raise vulnerable_locations.CVELocationError(f"CVE record {cve} unavailable")

    monkeypatch.setattr(vulnerable_locations, "_cve_record", unavailable)


class FakeCache:
    """Offline stand-in for IntelligenceCache; CVE lookups always fail as unavailable."""

    ttl_seconds = 3600

    def __init__(
        self, *, osv_fails: bool = False, advisories: list[AdvisoryEvidence] | None = None
    ) -> None:
        """Choose whether OSV fails and which advisories it returns."""
        self._osv_fails = osv_fails
        self._advisories = advisories or []

    def query_advisories(self, dependency: object) -> CachedResult[list[AdvisoryEvidence]]:
        """Return the configured advisories, or raise a provider error when configured to fail."""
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
    assert result["schema_version"] == "1.0"
    assert result["decision"]["status"] == GateStatus.PASS.value
    assert result["decision"]["run"]["commit_sha"] is None
    assert sorted(path.name for path in project.iterdir()) == before


def test_human_output_contains_status_line(project: Path, offline_cache: None) -> None:
    """Human output keeps the 'Status:' line that the action parses."""
    code, output = run_check([str(project)])

    assert code == 0
    assert "Status: PASS" in output


def test_provider_failure_downgrades_to_warn(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unavailable advisory source is incomplete evidence, so the gate warns."""
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(osv_fails=True))

    code, output = run_check([str(project), "--json"])

    assert code == 0
    assert json.loads(output)["decision"]["status"] == GateStatus.WARN.value


def test_shared_cve_across_advisories_completes(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two advisories sharing a CVE do not duplicate its lookup; the run completes with WARN."""
    advisories = [_advisory("GHSA-one"), _advisory("GHSA-two")]
    monkeypatch.setattr(cli, "IntelligenceCache", lambda **_: FakeCache(advisories=advisories))

    code, output = run_check([str(project), "--json"])

    assert code == 0
    assert json.loads(output)["decision"]["status"] == GateStatus.WARN.value


def test_block_status_maps_to_exit_code_three(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A BLOCK decision from the pipeline returns a non-zero exit code."""
    body = {"schema_version": "1.0", "decision": {"status": "BLOCK", "reasons": []}}
    blocked = SimpleNamespace(
        decision=SimpleNamespace(status=GateStatus.BLOCK),
        model_dump=lambda mode: body,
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


def test_inventory_uses_current_project_files(project: Path, offline_cache: None) -> None:
    """The CLI inventories the supplied directory's current manifest."""
    (project / "requirements.txt").write_text("other==2.0\n", encoding="utf-8")
    code, output = run_check([str(project), "--json"])
    assert code == 0
    sources = json.loads(output)["decision"]["run"]["evidence_sources"]
    osv_source = next(item for item in sources if item["provider"] == "OSV")
    request = json.loads(osv_source["lookups"][0]["lookup"])
    assert request["arguments"]["dependency"]["name"] == "other"


def test_optional_commit_uses_committed_manifest(project: Path, offline_cache: None) -> None:
    """Commit mode ignores subsequent changes to the working-tree manifest."""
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
    decision = json.loads(output)["decision"]
    sources = decision["run"]["evidence_sources"]
    osv_source = next(item for item in sources if item["provider"] == "OSV")
    request = json.loads(osv_source["lookups"][0]["lookup"])
    assert code == 0
    assert decision["run"]["commit_sha"] == commit
    assert request["arguments"]["dependency"]["name"] == "example"


def test_unavailable_commit_is_rejected(project: Path, offline_cache: None) -> None:
    """Commit mode does not silently fall back to the local directory."""
    code, output = run_check([str(project), "--commit", "a" * 40])
    assert code == 2
    assert "error:" in output


def test_relative_project_path_scans_local_source(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Relative non-Git directories retain observed call sites without claiming reachability."""
    (project / "app.py").write_text("import example\nexample.run()\n", encoding="utf-8")
    monkeypatch.chdir(project.parent)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda **_: FakeCache(advisories=[_advisory("GHSA-one")])
    )
    code, output = run_check([project.name, "--json"])
    report = json.loads(output)["decision"]
    assert code == 0
    reachability = report["findings"][0]["reachability"]
    assert reachability["state"] == "unknown"
    assert reachability["commit_sha"] is None
    assert any(site["path"] == "app.py" for site in reachability["call_sites"])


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


@pytest.mark.parametrize("as_json", [False, True])
def test_unknown_reachability_warns_and_explains_finding_in_strict_mode(
    project: Path, monkeypatch: pytest.MonkeyPatch, as_json: bool
) -> None:
    """Show the advisory and inconclusive reachability without blocking on it."""
    monkeypatch.setattr(
        cli,
        "IntelligenceCache",
        lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")]),
    )
    policy = project / "policy.yml"
    policy.write_text("strict_unknown_evidence: true\n", encoding="utf-8")
    args = [str(project), "--policy-file", str(policy)]
    if as_json:
        args.append("--json")
    code, output = run_check(args)
    assert code == 0
    assert "GHSA-one" in output
    assert "vulnerability detected" in output
    assert "cannot determine reachability" in output
    if as_json:
        decision = json.loads(output)["decision"]
        assert decision["status"] == "WARN"
        assert not decision["evidence_complete"]
        assert decision["findings"][0]["reachability"]["state"] == "unknown"
    else:
        assert "Status: WARN" in output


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
    assert decision["findings"][0]["advisory"]["advisory_id"] == "GHSA-one"


def test_expired_riskignore_is_an_input_error(project: Path, offline_cache: None) -> None:
    """An expired entry fails rather than suppressing any finding."""
    (project / ".riskignore").write_text(
        "risks:\n- finding_id: x\n  reason: old\n  expires: 2000-01-01\n",
        encoding="utf-8",
    )
    code, output = run_check([str(project)])
    assert code == 2
    assert "expired" in output


def _verified_project(project: Path, wheelhouse: Path) -> None:
    """Build a locked, hash-verifiable wheel and a project calling it inside a function."""
    wheelhouse.mkdir()
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    with ZipFile(wheel, "w", ZIP_DEFLATED) as archive:
        archive.writestr("example.py", "def vulnerable():\n    pass\n")
        archive.writestr(
            "example-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: example\nVersion: 1.0\n\n",
        )
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (project / "requirements.txt").unlink()
    (project / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1.0"\ndependencies = ["example==1.0"]\n',
        encoding="utf-8",
    )
    (project / "uv.lock").write_text(
        'version = 1\n[[package]]\nname = "example"\nversion = "1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [{{ url = "https://files.pythonhosted.org/{wheel.name}", '
        f'hash = "sha256:{digest}" }}]\n',
        encoding="utf-8",
    )
    (project / "app.py").write_text(
        "import example\n\ndef unused_entry():\n    example.vulnerable()\n", encoding="utf-8"
    )
    (project / "another_file.py").write_text("pass\n", encoding="utf-8")


def _mapping(project: Path) -> None:
    """Provide one reviewed project-specific vulnerable function."""
    (project / ".riskoutpost.yml").write_text(
        "vulnerable_functions:\n"
        "- advisory: GHSA-one\n"
        "  package: example\n"
        "  version: '1.0'\n"
        "  function: example.vulnerable\n"
        "  provenance: advisory review\n",
        encoding="utf-8",
    )


def _cve_with_routine(cve: str) -> dict:
    """Build a structured CVE record with an exact PyPI version and routine."""
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "affected": [{
                    "collectionURL": "https://pypi.org",
                    "packageName": "example",
                    "versions": [{"version": "1.0", "status": "affected"}],
                    "programRoutines": [{"name": "example.vulnerable"}],
                }]
            }
        },
    }


@pytest.mark.parametrize(
    ("committed", "automatic"), [(False, False), (True, True), (True, False)]
)
def test_real_pycg_blocks_from_all_project_functions(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    committed: bool, automatic: bool,
) -> None:
    """Analyze verified source and block paths inside otherwise uninvoked project functions."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    if automatic:
        monkeypatch.setattr(vulnerable_locations, "_cve_record", _cve_with_routine)
    else:
        _mapping(project)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )
    args = [str(project), "--wheelhouse", str(wheelhouse), "--json"]
    if committed:
        for git_args in (
            ["init", "-q"], ["config", "user.email", "test@example.invalid"],
            ["config", "user.name", "Test"], ["add", "."], ["commit", "-qm", "snapshot"],
        ):
            subprocess.run(["git", "-C", str(project), *git_args], check=True)
        commit = subprocess.check_output(
            ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
        ).strip()
        (project / "app.py").write_text("pass\n", encoding="utf-8")
        (project / "uv.lock").write_text("invalid worktree lock\n", encoding="utf-8")
        if not automatic:
            (project / ".riskoutpost.yml").write_text("invalid worktree config\n", encoding="utf-8")
        args.extend(["--commit", commit])
    before = {path.name: path.read_bytes() for path in project.iterdir() if path.is_file()}

    code, output = run_check(args)

    decision = json.loads(output)["decision"]
    assert code == 3, output
    assert decision["status"] == "BLOCK"
    reachability = decision["findings"][0]["reachability"]
    assert reachability["analyzer"] == "PyCG"
    assert reachability["state"] == "reachable"
    assert reachability["call_sites"][0]["path"] == "app.py"
    assert reachability["call_sites"][-1]["symbol"] == "example.vulnerable"
    assert {path.name: path.read_bytes() for path in project.iterdir() if path.is_file()} == before


@pytest.mark.parametrize("committed", [False, True])
@pytest.mark.parametrize("mapped", [False, True])
def test_cli_excludes_test_development_and_environment_sources(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    committed: bool, mapped: bool,
) -> None:
    """Keep excluded-only vulnerable calls out of PyCG and unknown-reference results."""
    wheelhouse = tmp_path_factory.mktemp("production-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "app.py").write_text("pass\n", encoding="utf-8")
    excluded = [
        "tests/test_app.py", "src/pkg/test_api.py", "src/pkg/api_test.py",
        "src/pkg/tests.py", "src/pkg/api_tests.py", "src/pkg/conftest.py",
        "src/pkg/testing/helper.py", "scripts/deploy.py", "examples/demo.py",
        ".venv/lib/installed.py", "venv/lib/installed.py", "env/lib/installed.py",
        "__pycache__/cached.py", ".pytest_cache/ignored.py", "build/generated.py",
    ]
    for name in excluded:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("import example\nexample.vulnerable()\n", encoding="utf-8")
    production = project / "src" / "pkg" / "main.py"
    production.write_text("pass\n", encoding="utf-8")
    if mapped:
        _mapping(project)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )
    args = [str(project), "--wheelhouse", str(wheelhouse), "--json"]
    commit = None
    if committed:
        for git_args in (
            ["init", "-q"], ["config", "user.email", "test@example.invalid"],
            ["config", "user.name", "Test"], ["add", "-f", "."],
            ["commit", "-qm", "snapshot"],
        ):
            subprocess.run(["git", "-C", str(project), *git_args], check=True)
        commit = subprocess.check_output(
            ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
        ).strip()
        args.extend(["--commit", commit])

    snapshot = tmp_path_factory.mktemp("production-snapshot")
    entries = cli_python_snapshot._copy_project(project, commit, snapshot)
    assert {entry.path for entry in entries} == {
        "app.py", "another_file.py", "src/pkg/main.py"
    }
    code, output = run_check(args)
    assert code == 0, output
    decision = json.loads(output)["decision"]
    assert decision["status"] == "WARN"
    reachability = decision["findings"][0]["reachability"]
    assert reachability["state"] == "unknown"
    assert not reachability["call_sites"]
    assert "CLI excludes conventional test, development and environment paths" in (
        reachability["analysis_scope"]
    )


def test_cli_scans_nested_production_sources(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep nested production files eligible for real PyCG reachability."""
    wheelhouse = tmp_path_factory.mktemp("nested-production-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    _mapping(project)
    (project / "app.py").write_text("pass\n", encoding="utf-8")
    nested = project / "src" / "package" / "main.py"
    nested.parent.mkdir(parents=True)
    nested.write_text(
        "import example\n\ndef run():\n    example.vulnerable()\n", encoding="utf-8"
    )
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 3, output
    reachability = json.loads(output)["decision"]["findings"][0]["reachability"]
    assert reachability["call_sites"][0]["path"] == "src/package/main.py"


def test_src_import_root_collision_is_reported_as_unknown(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject ambiguous import roots rather than overwrite project source."""
    wheelhouse = tmp_path_factory.mktemp("src-collision-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    _mapping(project)
    nested = project / "src" / "app.py"
    nested.parent.mkdir()
    nested.write_text("pass\n", encoding="utf-8")
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0, output
    result = json.loads(output)["decision"]["findings"][0]["reachability"]
    assert result["state"] == "unknown"
    assert "src import root overlaps" in result["unknown_reason"]
    assert result["library_usage"]["state"] == "unknown"
    assert "src import root overlaps" in result["library_usage"]["limitations"][0]


def test_pypi_download_uses_locked_hash_without_sending_source(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fetch the selected wheel using only the public package identity."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    _mapping(project)
    mapping = project / ".riskoutpost.yml"
    mapping.write_text(
        mapping.read_text(encoding="utf-8").replace("GHSA-one", "CVE-2020-0001"),
        encoding="utf-8",
    )
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    url = f"https://files.pythonhosted.org/{wheel.name}"
    requests: list[str] = []

    def fetch(request_url: str, limit: int) -> bytes:
        """Return PyPI metadata and wheel bytes without network access."""
        requests.append(request_url)
        if request_url == "https://pypi.org/pypi/example/1.0/json":
            return json.dumps({
                "info": {"name": "example", "version": "1.0"},
                "urls": [{"filename": wheel.name, "url": url}],
            }).encode()
        assert request_url == url
        return wheel.read_bytes()

    monkeypatch.setattr(cli_python_snapshot, "_fetch", fetch)
    monkeypatch.setattr(
        cli,
        "IntelligenceCache",
        lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one"), _advisory("GHSA-two")]),
    )
    code, output = run_check([str(project), "--json"])
    assert code == 3, output
    assert len(json.loads(output)["decision"]["findings"]) == 2
    assert requests == ["https://pypi.org/pypi/example/1.0/json", url]
    cached = cli_python_snapshot._cache_path(hashlib.sha256(wheel.read_bytes()).hexdigest())
    assert cached.read_bytes() == wheel.read_bytes()

    requests.clear()
    code, output = run_check([str(project), "--json"])
    assert code == 3, output
    assert requests == []

    cached.write_bytes(b"corrupted")
    code, output = run_check([str(project), "--json"])
    assert code == 0
    decision = json.loads(output)["decision"]
    assert decision["status"] == "WARN"
    reason = decision["findings"][0]["reachability"]["unknown_reason"]
    assert "Cached wheel failed SHA-256" in reason
    assert requests == []
    assert cached.read_bytes() == b"corrupted"


def test_requirements_pypi_wheel_reaches_vulnerability_and_reuses_cache(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Resolve a pinned requirement via PyPI and run real PyCG with a reused wheel."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    _mapping(project)
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    wheel_url = f"https://files.pythonhosted.org/{wheel.name}"
    calls: list[str] = []

    def fetch(url: str, limit: int) -> bytes:
        """Serve fake public package metadata and wheel bytes offline."""
        calls.append(url)
        if url == "https://pypi.org/pypi/example/1.0/json":
            return json.dumps({
                "info": {"name": "example", "version": "1.0"},
                "urls": [{
                    "filename": wheel.name, "url": wheel_url,
                    "digests": {"sha256": digest}, "yanked": False,
                }],
            }).encode()
        assert url == wheel_url
        return wheel.read_bytes()

    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )
    code, output = run_check([str(project), "--json"])
    assert code == 3, output
    reachability = json.loads(output)["decision"]["findings"][0]["reachability"]
    assert reachability["state"] == "reachable"
    assert "installed artifact is not verified" in reachability["analysis_scope"]
    assert calls == ["https://pypi.org/pypi/example/1.0/json", wheel_url]

    calls.clear()
    code, output = run_check([str(project), "--json"])
    assert code == 3, output
    assert calls == ["https://pypi.org/pypi/example/1.0/json"]


def test_wheel_with_vendored_metadata_supports_reachability(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Analyze verified source even when the wheel contains vendored metadata."""
    wheelhouse = tmp_path_factory.mktemp("vendored-metadata-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    _mapping(project)
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    with ZipFile(wheel, "a") as archive:
        archive.writestr(
            "example/_vendor/other-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: other\nVersion: 2.0\n\n",
        )
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 3, output
    assert json.loads(output)["decision"]["findings"][0]["reachability"]["state"] == "reachable"


def test_target_python_wheel_is_used_for_real_reachability(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Analyze a wheel for a different Python version without installing that interpreter."""
    wheelhouse = tmp_path_factory.mktemp("target-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    _mapping(project)
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    wheel.rename(wheelhouse / "example-1.0-cp38-none-any.whl")
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([
        str(project), "--wheelhouse", str(wheelhouse), "--python-version", "3.8", "--json"
    ])

    assert code == 3, output
    decision = json.loads(output)["decision"]
    assert decision["findings"][0]["reachability"]["state"] == "reachable"
    assert any("CPython 3.8.0" in reason["message"] for reason in decision["reasons"])
    assert any("patch version 0 was assumed" in reason["message"] for reason in decision["reasons"])


def test_unpinned_requirements_warn_even_when_no_vulnerability_is_found(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Make environment-dependent resolution visible without hiding clean advisory results."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example>=1\n", encoding="utf-8")
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: FakeCache())

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    assert not decision["evidence_complete"]
    assert any("scanner environment" in reason["message"] for reason in decision["reasons"])


def test_json_report_keeps_progress_on_stderr(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Show resolution and advisory progress without changing the JSON report."""
    wheelhouse = tmp_path_factory.mktemp("progress-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: FakeCache())

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0
    assert json.loads(output)["decision"]["status"] == "PASS"
    captured = capsys.readouterr()
    assert not captured.out
    assert "Selected manifest: requirements.txt" in captured.err
    assert "Resolving dependency: example" in captured.err
    assert "Checking advisories 1/1: example 1.0" in captured.err
    assert "Evaluation complete: PASS" in captured.err


@pytest.mark.parametrize("committed", [False, True])
def test_requirements_transitive_reachability_blocks(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    committed: bool,
) -> None:
    """Resolve transitive requirements and analyze their reachable vulnerable function."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("-r packages.txt\n", encoding="utf-8")
    (project / "packages.txt").write_text("bridge>=2\n", encoding="utf-8")
    _mapping(project)
    bridge = wheelhouse / "bridge-2.0-py3-none-any.whl"
    with ZipFile(bridge, "w", ZIP_DEFLATED) as archive:
        archive.writestr("bridge.py", "import example\n\ndef relay():\n    example.vulnerable()\n")
        archive.writestr(
            "bridge-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: bridge\nVersion: 2.0\nRequires-Dist: example==1.0\n\n",
        )
    (project / "app.py").write_text("import bridge\nbridge.relay()\n", encoding="utf-8")

    class DependencyCache(CompleteFakeCache):
        """Report an advisory only for the transitive example package."""

        def query_advisories(self, dependency: object) -> CachedResult[list[AdvisoryEvidence]]:
            """Filter offline advisory results by package."""
            if getattr(dependency, "name") != "example":
                return CachedResult(value=[], retrieved_at=datetime.now(UTC), age_seconds=0,
                                    cache_hit=False)
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: DependencyCache(advisories=[_advisory("GHSA-one")])
    )
    args = [str(project), "--wheelhouse", str(wheelhouse), "--json"]
    if committed:
        for git_args in (
            ["init", "-q"], ["config", "user.email", "test@example.invalid"],
            ["config", "user.name", "Test"], ["add", "."], ["commit", "-qm", "snapshot"],
        ):
            subprocess.run(["git", "-C", str(project), *git_args], check=True)
        commit = subprocess.check_output(
            ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
        ).strip()
        (project / "packages.txt").write_text("example==999\n", encoding="utf-8")
        (project / "app.py").write_text("pass\n", encoding="utf-8")
        args.extend(["--commit", commit])
    code, output = run_check(args)
    assert code == 3, output
    decision = json.loads(output)["decision"]
    finding = decision["findings"][0]
    assert finding["dependency"]["name"] == "example"
    assert not finding["dependency"]["is_direct"]
    assert finding["reachability"]["state"] == "reachable"
    assert [site["symbol"] for site in finding["reachability"]["call_sites"]] == [
        "bridge.relay", "example.vulnerable", "example.vulnerable"
    ]
    assert any("scanner environment" in reason["message"] for reason in decision["reasons"])


@pytest.mark.parametrize("committed", [False, True])
@pytest.mark.parametrize("mapped", [False, True])
def test_advisory_reports_indirect_library_usage_in_src_layout(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    committed: bool, mapped: bool,
) -> None:
    """Report transitive library usage and require a mapping before blocking."""
    wheelhouse = tmp_path_factory.mktemp("unmapped-usage-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("bridge==2.0\n", encoding="utf-8")
    bridge = wheelhouse / "bridge-2.0-py3-none-any.whl"
    with ZipFile(bridge, "w", ZIP_DEFLATED) as archive:
        archive.writestr("bridge.py", "import example\n\ndef relay():\n    example.vulnerable()\n")
        archive.writestr(
            "bridge-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: bridge\nVersion: 2.0\nRequires-Dist: example==1.0\n\n",
        )
    (project / "app.py").write_text("pass\n", encoding="utf-8")
    package = project / "src" / "sample"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "helper.py").write_text(
        "import bridge\n\ndef invoke():\n    bridge.relay()\n", encoding="utf-8"
    )
    (package / "main.py").write_text(
        "from sample import helper\n\ndef run():\n    helper.invoke()\n", encoding="utf-8"
    )
    if mapped:
        _mapping(project)

    class DependencyCache(CompleteFakeCache):
        """Report an advisory only for the indirect example package."""

        def query_advisories(self, dependency: object) -> CachedResult[list[AdvisoryEvidence]]:
            """Filter offline advisory results by package."""
            if getattr(dependency, "name") != "example":
                return CachedResult(value=[], retrieved_at=datetime.now(UTC), age_seconds=0,
                                    cache_hit=False)
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: DependencyCache(advisories=[_advisory("GHSA-one")])
    )
    args = [str(project), "--wheelhouse", str(wheelhouse), "--json"]
    if committed:
        for git_args in (
            ["init", "-q"], ["config", "user.email", "test@example.invalid"],
            ["config", "user.name", "Test"], ["add", "."], ["commit", "-qm", "snapshot"],
        ):
            subprocess.run(["git", "-C", str(project), *git_args], check=True)
        commit = subprocess.check_output(
            ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
        ).strip()
        (package / "helper.py").write_text("pass\n", encoding="utf-8")
        args.extend(["--commit", commit])

    code, output = run_check(args)

    assert code == (3 if mapped else 0), output
    decision = json.loads(output)["decision"]
    assert decision["status"] == ("BLOCK" if mapped else "WARN")
    reachability = decision["findings"][0]["reachability"]
    assert reachability["state"] == ("reachable" if mapped else "unknown")
    if not mapped:
        assert "mapping" in reachability["unknown_reason"]
    usage = reachability["library_usage"]
    assert usage["state"] == "observed"
    assert any(
        path[0]["path"] == "src/sample/main.py"
        and [site["symbol"] for site in path] == [
            "sample.helper.invoke", "bridge.relay", "example.vulnerable", "example.vulnerable"
        ]
        for path in usage["call_paths"]
    ), usage


def test_unmapped_advisory_reports_multiple_direct_calls_without_blocking(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Show direct library call sites without treating them as vulnerable calls."""
    wheelhouse = tmp_path_factory.mktemp("direct-usage-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (project / "app.py").write_text(
        "import example\n\ndef first():\n    example.vulnerable()\n\n"
        "def second():\n    example.vulnerable()\n", encoding="utf-8"
    )
    (project / "another_file.py").write_text(
        "import example\n\ndef third():\n    example.vulnerable()\n", encoding="utf-8"
    )
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0, output
    decision = json.loads(output)["decision"]
    reachability = decision["findings"][0]["reachability"]
    assert decision["status"] == "WARN"
    assert reachability["state"] == "unknown"
    usage = reachability["library_usage"]
    assert usage["state"] == "observed"
    assert {
        (path[0]["path"], path[0]["line"])
        for path in usage["call_paths"]
    } == {("app.py", 4), ("app.py", 7), ("another_file.py", 4)}
    assert "Library usage: example 1.0 (observed)" in cli._format_human_readable(
        json.loads(output)
    )


def test_import_without_call_does_not_claim_observed_library_usage(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep an import as a reference rather than inventing a library call path."""
    wheelhouse = tmp_path_factory.mktemp("import-only-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (project / "app.py").write_text("from example import vulnerable\n", encoding="utf-8")
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0, output
    result = json.loads(output)["decision"]["findings"][0]["reachability"]
    assert result["state"] == "unknown"
    assert result["library_usage"]["state"] == "unknown"
    assert result["library_usage"]["call_paths"] == []
    assert any("from example import vulnerable" == site["symbol"] for site in result["call_sites"])
    assert "Reference: app.py:1" in cli._format_human_readable(json.loads(output))


def test_unresolved_call_does_not_hide_an_observed_library_path(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Retain a verified possible path while identifying incomplete graph coverage."""
    wheelhouse = tmp_path_factory.mktemp("partial-usage-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (project / "app.py").write_text(
        "import example\n\ndef run():\n    unknown.call()\n    example.vulnerable()\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0, output
    result = json.loads(output)["decision"]["findings"][0]["reachability"]
    assert result["state"] == "unknown"
    assert result["library_usage"]["state"] == "observed"
    assert "Some calls could not be resolved" in result["library_usage"]["limitations"]


def test_unparseable_dependency_template_does_not_hide_usage(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report partial usage even when a wheel contains an unimported Python template."""
    wheelhouse = tmp_path_factory.mktemp("template-usage-wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    (project / "uv.lock").unlink()
    (project / "pyproject.toml").unlink()
    (project / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    _mapping(project)
    with ZipFile(wheelhouse / "example-1.0-py3-none-any.whl", "a") as archive:
        archive.writestr("example/templates/template.py", "class {{name}}:\n    pass\n")
    monkeypatch.setattr(cli, "resolve_requirements", resolve_requirements)
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    assert code == 0, output
    decision = json.loads(output)["decision"]
    result = decision["findings"][0]["reachability"]
    assert decision["status"] == "WARN"
    assert result["state"] == "unknown"
    assert "invalid Python source" in result["unknown_reason"]
    assert result["library_usage"]["state"] == "observed"
    assert "1 snapshot Python source file(s) could not be parsed" in (
        result["library_usage"]["limitations"]
    )


def test_transitive_project_call_path_blocks(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Find a path through one verified dependency to a different vulnerable dependency."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    _mapping(project)
    bridge = wheelhouse / "bridge-2.0-py3-none-any.whl"
    with ZipFile(bridge, "w", ZIP_DEFLATED) as archive:
        archive.writestr("bridge.py", "import example\n\ndef relay():\n    example.vulnerable()\n")
        archive.writestr(
            "bridge-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: bridge\nVersion: 2.0\n\n",
        )
    digest = hashlib.sha256(bridge.read_bytes()).hexdigest()
    with (project / "uv.lock").open("a", encoding="utf-8") as lock:
        lock.write(
            '[[package]]\nname = "bridge"\nversion = "2.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            'dependencies = [{ name = "example" }]\n'
            f'wheels = [{{ url = "https://files.pythonhosted.org/{bridge.name}", '
            f'hash = "sha256:{digest}" }}]\n'
        )
    (project / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1.0"\ndependencies = ["bridge==2.0"]\n',
        encoding="utf-8",
    )
    (project / "app.py").write_text("import bridge\nbridge.relay()\n", encoding="utf-8")

    class DependencyCache(CompleteFakeCache):
        """Only report the vulnerability on the transitive dependency."""

        def query_advisories(self, dependency: object) -> CachedResult[list[AdvisoryEvidence]]:
            """Filter offline advisory results by package."""
            if getattr(dependency, "name") != "example":
                return CachedResult(value=[], retrieved_at=datetime.now(UTC), age_seconds=0,
                                    cache_hit=False)
            return super().query_advisories(dependency)

    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: DependencyCache(advisories=[_advisory("GHSA-one")])
    )
    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])
    assert code == 3, output
    sites = json.loads(output)["decision"]["findings"][0]["reachability"]["call_sites"]
    assert [site["symbol"] for site in sites] == [
        "bridge.relay", "example.vulnerable", "example.vulnerable"
    ]


@pytest.mark.parametrize(
    ("member", "reason"),
    [
        ("../outside.py", "unsafe path"),
        ("example/native.pyd", "unsupported native"),
    ],
)
def test_unsafe_locked_wheel_warns(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    member: str, reason: str,
) -> None:
    """Reject unsafe or native wheel content even when its lockfile hash matches."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    _mapping(project)
    wheel = wheelhouse / "example-1.0-py3-none-any.whl"
    old_digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    with ZipFile(wheel, "a") as archive:
        archive.writestr(member, "not executed")
    new_digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    lock = project / "uv.lock"
    lock.write_text(
        lock.read_text(encoding="utf-8").replace(old_digest, new_digest), encoding="utf-8"
    )
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )
    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])
    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    assert reason in decision["findings"][0]["reachability"]["unknown_reason"]
    assert not (project.parent / "outside.py").exists()


@pytest.mark.parametrize("problem", ["mapping", "hash", "dynamic", "wrong_source"])
def test_unknown_mapping_or_source_warns(
    project: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
    problem: str,
) -> None:
    """Never claim reachability when a mapping or matching locked source is unavailable."""
    wheelhouse = tmp_path_factory.mktemp("wheelhouse")
    wheelhouse.rmdir()
    _verified_project(project, wheelhouse)
    if problem != "mapping":
        _mapping(project)
    if problem == "hash":
        with (wheelhouse / "example-1.0-py3-none-any.whl").open("ab") as stream:
            stream.write(b"changed")
    elif problem == "dynamic":
        (project / "another_file.py").write_text("eval('1')\n", encoding="utf-8")
    elif problem == "wrong_source":
        config = project / ".riskoutpost.yml"
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                "example.vulnerable", "fake_module.vulnerable"
            ),
            encoding="utf-8",
        )
        (project / "fake_module.py").write_text("def vulnerable():\n    pass\n", encoding="utf-8")
        (project / "app.py").write_text(
            "import fake_module\nfake_module.vulnerable()\n", encoding="utf-8"
        )
    monkeypatch.setattr(
        cli, "IntelligenceCache", lambda: CompleteFakeCache(advisories=[_advisory("GHSA-one")])
    )

    code, output = run_check([str(project), "--wheelhouse", str(wheelhouse), "--json"])

    decision = json.loads(output)["decision"]
    assert code == 0
    assert decision["status"] == "WARN"
    reachability = decision["findings"][0]["reachability"]
    assert reachability["state"] == "unknown"
    expected = {
        "mapping": "mapping", "hash": "SHA-256",
        "dynamic": "dynamic", "wrong_source": "No path found",
    }
    assert expected[problem] in reachability["unknown_reason"]


def test_invalid_project_mapping_is_rejected(project: Path, offline_cache: None) -> None:
    """Malformed project mappings fail as input errors even when no advisories are found."""
    (project / ".riskoutpost.yml").write_text(
        "vulnerable_functions:\n- advisory: GHSA-one\n", encoding="utf-8"
    )
    code, output = run_check([str(project)])
    assert code == 2
    assert "error:" in output
