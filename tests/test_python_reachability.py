"""Tests for conservative commit-pinned Python reachability analysis."""

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from riskoutpost.analysis.python_reachability import PythonReachabilityAnalyzer
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    DependencyRecord,
    DependencyScope,
    EvidenceProvenance,
    ReachabilityState,
)


def git(root: Path, *args: str) -> str:
    """Run Git to construct and inspect a disposable test checkout."""
    return (
        subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        .stdout.decode("utf-8")
        .strip()
    )


@pytest.fixture
def repository(tmp_path: Path) -> tuple[Path, str]:
    """Create a committed repository with production and test Python files."""
    git(tmp_path, "init")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        "import requests as http\n\nhttp.get('https://example.invalid')\n", encoding="utf-8"
    )
    (tmp_path / "tests" / "test_app.py").write_text(
        "from requests import get as fetch\n\nfetch('https://example.invalid')\n", encoding="utf-8"
    )
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "fixture")
    return tmp_path, git(tmp_path, "rev-parse", "HEAD")


def dependency(*, ecosystem: str = "PyPI") -> DependencyRecord:
    """Build the dependency targeted by the analyzer."""
    return DependencyRecord(
        name="requests",
        ecosystem=ecosystem,
        version="2.31.0",
        scope=DependencyScope.RUNTIME,
        is_direct=True,
    )


def advisory() -> AdvisoryEvidence:
    """Build minimal advisory evidence for the analyzer contract."""
    return AdvisoryEvidence(
        advisory_id="CVE-2026-0001",
        affected_versions=["2.31.0"],
        provenance=EvidenceProvenance(
            provider="OSV.dev", retrieved_at=datetime(2026, 1, 1, tzinfo=UTC)
        ),
    )


def test_reports_committed_imports_calls_and_path_scopes(
    repository: tuple[Path, str],
) -> None:
    """Find aliases and distinguish production from test-path evidence."""
    root, commit = repository
    before = git(root, "status", "--porcelain")

    result = PythonReachabilityAnalyzer().analyze(root, commit, dependency(), advisory())

    assert result.state is ReachabilityState.UNKNOWN
    assert "vulnerable location" in result.unknown_reason
    assert result.commit_sha == commit
    assert {(site.path, site.scope) for site in result.call_sites} == {
        ("src/app.py", DependencyScope.RUNTIME),
        ("tests/test_app.py", DependencyScope.TEST),
    }
    assert any(site.symbol == "requests.get" for site in result.call_sites)
    assert git(root, "status", "--porcelain") == before
    assert git(root, "rev-parse", "HEAD") == commit


def test_missing_match_and_uncommitted_import_remain_unknown(
    repository: tuple[Path, str],
) -> None:
    """Never infer absence from the checkout or from a heuristic import scan."""
    root, _ = repository
    (root / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("assert True\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-m", "remove dependency import")
    commit = git(root, "rev-parse", "HEAD")
    (root / "untracked.py").write_text("import requests\n", encoding="utf-8")

    result = PythonReachabilityAnalyzer().analyze(root, commit, dependency(), advisory())

    assert result.state is ReachabilityState.UNKNOWN
    assert result.unknown_reason is not None
    assert "absence is not established" in result.unknown_reason


def test_unsupported_ecosystem_and_unavailable_commit_are_unknown(
    repository: tuple[Path, str],
) -> None:
    """Keep unsupported analyses explicit instead of returning a negative finding."""
    root, commit = repository
    analyzer = PythonReachabilityAnalyzer()

    unsupported = analyzer.analyze(root, commit, dependency(ecosystem="npm"), advisory())
    unavailable = analyzer.analyze(root, "0" * 40, dependency(), advisory())

    assert unsupported.state is ReachabilityState.UNKNOWN
    assert "Only PyPI" in unsupported.unknown_reason
    assert unavailable.state is ReachabilityState.UNKNOWN
    assert "not available" in unavailable.unknown_reason


def test_invalid_commit_sha_is_rejected(repository: tuple[Path, str]) -> None:
    """Reject malformed commit identity instead of fabricating evidence."""
    root, _ = repository

    with pytest.raises(ValueError, match="full lowercase commit SHA"):
        PythonReachabilityAnalyzer().analyze(root, "not-a-sha", dependency(), advisory())


def test_oversized_python_blob_makes_analysis_unknown(repository: tuple[Path, str]) -> None:
    """Do not treat a scan that exceeds the source limit as complete."""
    root, _ = repository
    (root / "src" / "app.py").write_text("pass\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("pass\n", encoding="utf-8")
    (root / "src" / "large.py").write_text("#" + "x" * (1024 * 1024), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-m", "add oversized source")
    commit = git(root, "rev-parse", "HEAD")

    result = PythonReachabilityAnalyzer().analyze(root, commit, dependency(), advisory())

    assert result.state is ReachabilityState.UNKNOWN
    assert "could not be analyzed completely" in result.unknown_reason


def test_unresolved_dynamic_import_makes_analysis_unknown(
    repository: tuple[Path, str],
) -> None:
    """Do not treat unresolved importlib calls as evidence of absence."""
    root, _ = repository
    (root / "src" / "app.py").write_text(
        "import importlib\n\nimportlib.import_module(module_name)\n", encoding="utf-8"
    )
    (root / "tests" / "test_app.py").write_text("pass\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-m", "add dynamic import")
    commit = git(root, "rev-parse", "HEAD")

    result = PythonReachabilityAnalyzer().analyze(root, commit, dependency(), advisory())

    assert result.state is ReachabilityState.UNKNOWN
    assert "could not be analyzed completely" in result.unknown_reason
