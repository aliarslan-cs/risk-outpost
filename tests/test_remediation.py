"""Verify manifest-bound remediation proposals and explicit review requests."""

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.python_version_validation import PyPICandidateVersionValidator
from riskoutpost.analysis.requirements_resolution import RequirementsResult
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    AdvisoryRangeEvent,
    DependencyRecord,
    EvidenceProvenance,
    Finding,
)
from riskoutpost.domain.ports import RegistryVersionEvidence
from riskoutpost.intelligence.pypi import PyPIRegistry
from riskoutpost.remediation import generate_remediation

PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=datetime(2026, 1, 1, tzinfo=UTC))
ROOT = DependencyRecord(name="root", ecosystem="PyPI", version="1", is_direct=True)
CHILD = DependencyRecord(name="child", ecosystem="PyPI", version="1", is_direct=False)


class FixtureRegistry(PyPIRegistry):
    """Provide deterministic registry results without network access."""

    def __init__(self, exists: bool = True) -> None:
        """Set whether the requested version exists."""
        self.exists = exists

    def check_version(self, dependency: DependencyRecord, version: str) -> RegistryVersionEvidence:
        """Return synthetic registry provenance."""
        return RegistryVersionEvidence(exists=self.exists, provenance=PROVENANCE)

    def latest_available_version(self, name: str) -> str:
        """Return the synthetic latest direct release."""
        return "2"


def finding(dependency: DependencyRecord = ROOT, *, unsupported: bool = False) -> Finding:
    """Create an advisory with one documented fix."""
    ranges = (
        ["<2"]
        if unsupported
        else [
            AdvisoryRange(
                type="ECOSYSTEM",
                events=[
                    AdvisoryRangeEvent(kind="introduced", version="0"),
                    AdvisoryRangeEvent(kind="fixed", version="2"),
                ],
            )
        ]
    )
    return Finding(
        finding_id=f"PyPI:{dependency.name}:1:TEST-1",
        dependency=dependency,
        advisory=AdvisoryEvidence(
            advisory_id="TEST-1",
            affected_ranges=ranges,
            fixed_versions=["2"],
            references=["https://example.org/advisory"],
            provenance=PROVENANCE,
        ),
    )


def assess(
    repository: Path,
    item: Finding,
    paths: list[list[DependencyRecord]],
    *,
    registry: FixtureRegistry | None = None,
    commit: str | None = None,
    manifest: str = "requirements.txt",
    evidence_complete: bool = True,
):
    """Run proposal generation against synthetic evidence."""
    registry = registry or FixtureRegistry()
    return generate_remediation(
        repository=repository,
        commit=commit,
        manifest=manifest,
        target=python_target("3.12"),
        findings=[item],
        paths={item.dependency.name: paths},
        evidence_complete=evidence_complete,
        registry=registry,
        validator=PyPICandidateVersionValidator(registry),
    )[0]


def test_direct_fix_uses_included_declaration_and_verified_evidence(tmp_path: Path) -> None:
    """Bind the proposal to the included file, not its parent requirements file."""
    (tmp_path / "requirements.txt").write_text("-r deps.in\n", encoding="utf-8")
    (tmp_path / "deps.in").write_text("root==1\n", encoding="utf-8")
    result = assess(tmp_path, finding(), [[ROOT]])
    assert not result.human_help
    proposal = result.proposals[0]
    assert proposal.affected_manifests == ["deps.in"]
    assert proposal.target_version == "2"
    assert proposal.finding_id == result.finding_id
    assert proposal.advisory_references == ["https://example.org/advisory"]
    assert proposal.registry_evidence == PROVENANCE
    assert proposal.candidate_validation is not None
    assert (tmp_path / "deps.in").read_text(encoding="utf-8") == "root==1\n"


@pytest.mark.parametrize("scenario", ["duplicate", "missing", "stale"])
def test_untraceable_declaration_requires_human_help(tmp_path: Path, scenario: str) -> None:
    """Do not suggest edits when the owning declaration is unclear or stale."""
    contents = {"duplicate": "root==1\nroot==1\n", "missing": "other==1\n", "stale": "root==3\n"}
    (tmp_path / "requirements.txt").write_text(contents[scenario], encoding="utf-8")
    result = assess(tmp_path, finding(), [[ROOT]])
    assert result.proposals == []
    assert "human must help" in result.human_help[0]


def test_multiple_declaring_files_require_human_help(tmp_path: Path) -> None:
    """Reject declarations that occur in more than one requirements file."""
    (tmp_path / "requirements.txt").write_text("-r a.in\n-r b.in\n", encoding="utf-8")
    (tmp_path / "a.in").write_text("root==1\n", encoding="utf-8")
    (tmp_path / "b.in").write_text("root==1\n", encoding="utf-8")
    result = assess(tmp_path, finding(), [[ROOT]])
    assert not result.proposals
    assert "human must help" in result.human_help[0]


def test_missing_dependency_path_requires_human_help(tmp_path: Path) -> None:
    """Report when no direct root can be traced for a finding."""
    (tmp_path / "requirements.txt").write_text("root==1\n", encoding="utf-8")
    result = assess(tmp_path, finding(CHILD), [])
    assert not result.proposals
    assert "human must help" in result.human_help[0]


@pytest.mark.parametrize("scenario", ["missing_version", "unsupported", "incomplete"])
def test_unverified_fixes_are_not_proposed(tmp_path: Path, scenario: str) -> None:
    """Reject missing releases, unsupported advisories and incomplete scan evidence."""
    (tmp_path / "requirements.txt").write_text("root==1\n", encoding="utf-8")
    result = assess(
        tmp_path,
        finding(unsupported=scenario == "unsupported"),
        [[ROOT]],
        registry=FixtureRegistry(exists=scenario != "missing_version"),
        evidence_complete=scenario != "incomplete",
    )
    assert not result.proposals
    assert "human" in result.human_help[0]


@pytest.mark.parametrize("resolved_version", ["2", None, "1"])
def test_indirect_upgrade_requires_verified_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resolved_version: str | None
) -> None:
    """Only propose an indirect fix when resolution removes or validates the child."""
    (tmp_path / "requirements.txt").write_text("root==1\n", encoding="utf-8")

    def resolve(*args: object, **kwargs: object) -> RequirementsResult:
        """Return a synthetic re-resolved graph."""
        dependencies = [ROOT.model_copy(update={"version": "2"})]
        if resolved_version is not None:
            dependencies.append(CHILD.model_copy(update={"version": resolved_version}))
        return RequirementsResult(dependencies, False)

    monkeypatch.setattr("riskoutpost.remediation.resolve_requirements", resolve)
    result = assess(tmp_path, finding(CHILD), [[ROOT, CHILD]])
    if resolved_version == "1":
        assert not result.proposals
        assert "human" in result.human_help[0]
    else:
        assert not result.human_help
        assert result.proposals[0].target_version == "2"
        assert result.proposals[0].resolved_dependency_version == resolved_version


def test_indirect_root_missing_from_registry_is_not_proposed(tmp_path: Path) -> None:
    """Do not resolve or propose a direct release missing from the registry."""
    (tmp_path / "requirements.txt").write_text("root==1\n", encoding="utf-8")
    result = assess(tmp_path, finding(CHILD), [[ROOT, CHILD]], registry=FixtureRegistry(False))
    assert not result.proposals
    assert "human must help" in result.human_help[0]


def test_indirect_findings_share_a_single_upgrade_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Avoid repeatedly resolving the same direct upgrade for multiple advisories."""
    (tmp_path / "requirements.txt").write_text("root==1\n", encoding="utf-8")
    calls = 0

    def resolve(*args: object, **kwargs: object) -> RequirementsResult:
        """Return one upgraded graph and count resolver calls."""
        nonlocal calls
        calls += 1
        return RequirementsResult(
            [ROOT.model_copy(update={"version": "2"}), CHILD.model_copy(update={"version": "2"})],
            False,
        )

    monkeypatch.setattr("riskoutpost.remediation.resolve_requirements", resolve)
    registry = FixtureRegistry()
    first = finding(CHILD)
    second = first.model_copy(
        update={
            "finding_id": "PyPI:child:1:TEST-2",
            "advisory": first.advisory.model_copy(update={"advisory_id": "TEST-2"}),
        }
    )
    results = generate_remediation(
        repository=tmp_path,
        commit=None,
        manifest="requirements.txt",
        target=python_target("3.12"),
        findings=[first, second],
        paths={"child": [[ROOT, CHILD]]},
        evidence_complete=True,
        registry=registry,
        validator=PyPICandidateVersionValidator(registry),
    )
    assert len(results) == 2 and all(result.proposals for result in results)
    assert calls == 1


def test_commit_mode_uses_committed_declaration_not_worktree(tmp_path: Path) -> None:
    """Locate the declaration from the scanned commit rather than modified files."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "requirements.txt").write_text("-r deps.in\n", encoding="utf-8")
    (tmp_path / "deps.in").write_text("root==1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "requirements.txt", "deps.in"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
        check=True,
    )
    commit = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    (tmp_path / "deps.in").write_text("other==1\n", encoding="utf-8")
    result = assess(tmp_path, finding(), [[ROOT]], commit=commit)
    assert result.proposals[0].affected_manifests == ["deps.in"]


def test_lockfile_proposal_points_to_project_declaration(tmp_path: Path) -> None:
    """Attribute lockfile findings to the adjacent project declaration."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="fixture"\nversion="1"\ndependencies=["root==1"]\n', encoding="utf-8"
    )
    result = assess(tmp_path, finding(), [[ROOT]], manifest="uv.lock")
    assert result.proposals[0].affected_manifests == ["pyproject.toml"]


def test_project_extras_support_indirect_upgrade_simulation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Trace an extra-bearing declaration and re-resolve its direct upgrade."""
    (tmp_path / "pyproject.toml").write_text(
        "[project]\ndependencies = [\"root[feature]>=1,<2; python_version >= '3.12'\"]\n",
        encoding="utf-8",
    )
    called: list[str] = []

    def resolve(repository, commit, manifest, target, *, upgrade):
        called.append(manifest)
        assert upgrade == ("root", "2")
        return RequirementsResult(
            [ROOT.model_copy(update={"version": "2"}), CHILD.model_copy(update={"version": "2"})],
            False,
        )

    monkeypatch.setattr("riskoutpost.remediation.resolve_project", resolve)
    result = assess(tmp_path, finding(CHILD), [[ROOT, CHILD]], manifest="pyproject.toml")
    assert called == ["pyproject.toml"]
    assert result.proposals[0].target_version == "2"
    assert result.proposals[0].affected_manifests == ["pyproject.toml"]
