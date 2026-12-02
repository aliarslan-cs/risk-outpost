"""Integration tests for vulnerability-level Python call paths."""

import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from riskoutpost.analysis import python_call_graph
from riskoutpost.analysis.mcp_server import create_server
from riskoutpost.analysis.python_call_graph import (
    PythonCallGraphAnalyzer,
    PythonEntryPoint,
    TrustedPythonSnapshot,
    VulnerableSymbol,
)
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    DependencyRecord,
    DependencyScope,
    EvidenceProvenance,
    ReachabilityState,
)
from riskoutpost.domain.ports import ReachabilityAnalyzer


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def snapshot(tmp_path: Path) -> TrustedPythonSnapshot:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "Test")
    (repo / "app.py").write_text("import requests\nrequests.get()\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "fixture")
    commit = git(repo, "rev-parse", "HEAD")

    source = tmp_path / "snapshot"
    source.mkdir()
    (source / "app.py").write_text("import requests\nrequests.get()\n", encoding="utf-8")
    (source / "requests.py").write_text(
        "import xyz\n\ndef get():\n    xyz.functionabc()\n", encoding="utf-8"
    )
    (source / "xyz.py").write_text(
        "import abc_demo\n\ndef functionabc():\n    abc_demo.vulnerable_fn()\n",
        encoding="utf-8",
    )
    (source / "abc_demo.py").write_text("def vulnerable_fn():\n    pass\n", encoding="utf-8")
    return TrustedPythonSnapshot(
        repository=repo,
        commit_sha=commit,
        source_root=source,
        entry_points=(PythonEntryPoint("app.py", DependencyScope.RUNTIME),),
        packages=(("requests", "1.0"), ("xyz", "2.0"), ("abc-demo", "3.0")),
        vulnerable_symbols=(
            VulnerableSymbol("DIRECT-1", "requests", "1.0", "requests.get", "reviewed mapping"),
            VulnerableSymbol(
                "INDIRECT-1", "abc-demo", "3.0", "abc_demo.vulnerable_fn", "reviewed mapping"
            ),
        ),
        complete_advisory_mappings=(
            ("DIRECT-1", "requests", "1.0"),
            ("INDIRECT-1", "abc-demo", "3.0"),
        ),
    )


def dependency(name: str, version: str, direct: bool) -> DependencyRecord:
    return DependencyRecord(name=name, ecosystem="PyPI", version=version, is_direct=direct)


def advisory(name: str, version: str) -> AdvisoryEvidence:
    return AdvisoryEvidence(
        advisory_id=name,
        affected_versions=[version],
        provenance=EvidenceProvenance(
            provider="fixture", retrieved_at=datetime(2026, 1, 1, tzinfo=UTC)
        ),
    )


def commit_entrypoint(
    snapshot: TrustedPythonSnapshot, path: str, content: str
) -> TrustedPythonSnapshot:
    (snapshot.repository / path).write_text(content, encoding="utf-8")
    (snapshot.source_root / path).write_text(content, encoding="utf-8")
    git(snapshot.repository, "add", path)
    git(snapshot.repository, "commit", "-m", "update entry point")
    return replace(snapshot, commit_sha=git(snapshot.repository, "rev-parse", "HEAD"))


@pytest.mark.parametrize(
    ("name", "version", "direct", "advisory_id", "expected"),
    [
        ("requests", "1.0", True, "DIRECT-1", ["requests.get", "requests.get"]),
        (
            "abc-demo",
            "3.0",
            False,
            "INDIRECT-1",
            [
                "requests.get",
                "xyz.functionabc",
                "abc_demo.vulnerable_fn",
                "abc_demo.vulnerable_fn",
            ],
        ),
    ],
)
def test_direct_and_multihop_vulnerabilities_are_reachable(
    snapshot: TrustedPythonSnapshot,
    name: str,
    version: str,
    direct: bool,
    advisory_id: str,
    expected: list[str],
) -> None:
    analyzer: ReachabilityAnalyzer = PythonCallGraphAnalyzer(snapshot)
    before = git(snapshot.repository, "status", "--porcelain")
    sources_before = {path.name: path.read_bytes() for path in snapshot.source_root.iterdir()}
    result = analyzer.analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency(name, version, direct),
        advisory(advisory_id, version),
    )

    assert result.state is ReachabilityState.REACHABLE
    assert [site.symbol for site in result.call_sites] == expected
    assert all(site.scope is DependencyScope.RUNTIME for site in result.call_sites)
    assert result.call_sites[-1].path == ("requests.py" if direct else "abc_demo.py")
    assert git(snapshot.repository, "status", "--porcelain") == before
    assert {
        path.name: path.read_bytes() for path in snapshot.source_root.iterdir()
    } == sources_before


@pytest.mark.parametrize("direct", [True, False])
def test_unreachable_vulnerability_in_complete_subset(
    snapshot: TrustedPythonSnapshot, direct: bool
) -> None:
    """Prove absence only when all source is within the restricted closed subset."""
    if direct:
        snapshot = commit_entrypoint(snapshot, "app.py", "import xyz\nxyz.functionabc()\n")
        name, version, advisory_id = "requests", "1.0", "DIRECT-1"
    else:
        (snapshot.source_root / "requests.py").write_text(
            "import xyz\n\ndef get():\n    pass\n", encoding="utf-8"
        )
        name, version, advisory_id = "abc-demo", "3.0", "INDIRECT-1"
    result = PythonCallGraphAnalyzer(snapshot).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency(name, version, direct),
        advisory(advisory_id, version),
    )
    assert result.state is ReachabilityState.NOT_FOUND_IN_SCOPE
    assert "straight-line" in result.analysis_scope


def test_incomplete_reviewed_mapping_prevents_negative(snapshot: TrustedPythonSnapshot) -> None:
    (snapshot.source_root / "requests.py").write_text(
        "import xyz\n\ndef get():\n    pass\n", encoding="utf-8"
    )
    incomplete = replace(snapshot, complete_advisory_mappings=())
    result = PythonCallGraphAnalyzer(incomplete).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("abc-demo", "3.0", False),
        advisory("INDIRECT-1", "3.0"),
    )
    assert result.state is ReachabilityState.UNKNOWN


def test_import_time_calls_cannot_be_reported_as_unreachable(
    snapshot: TrustedPythonSnapshot,
) -> None:
    (snapshot.source_root / "requests.py").write_text(
        "import xyz\n\ndef get():\n    pass\n", encoding="utf-8"
    )
    (snapshot.source_root / "xyz.py").write_text(
        "import abc_demo\nabc_demo.vulnerable_fn()\n", encoding="utf-8"
    )
    result = PythonCallGraphAnalyzer(snapshot).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("abc-demo", "3.0", False),
        advisory("INDIRECT-1", "3.0"),
    )
    assert result.state is not ReachabilityState.NOT_FOUND_IN_SCOPE


def test_unsupported_python_cannot_prove_absence(snapshot: TrustedPythonSnapshot) -> None:
    (snapshot.source_root / "requests.py").write_text(
        "import xyz\n\ndef get():\n    if False:\n        xyz.functionabc()\n", encoding="utf-8"
    )
    result = PythonCallGraphAnalyzer(snapshot).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("abc-demo", "3.0", False),
        advisory("INDIRECT-1", "3.0"),
    )
    assert result.state is ReachabilityState.UNKNOWN


def test_incomplete_analysis_and_missing_mapping_are_unknown(
    snapshot: TrustedPythonSnapshot,
) -> None:
    """No call graph or incomplete inputs can establish a negative result."""
    (snapshot.source_root / "requests.py").write_text(
        "import xyz\n\ndef get():\n    getattr(xyz, name)()\n", encoding="utf-8"
    )
    analyzer = PythonCallGraphAnalyzer(snapshot)
    incomplete = analyzer.analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("abc-demo", "3.0", False),
        advisory("INDIRECT-1", "3.0"),
    )
    missing = analyzer.analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("abc-demo", "3.0", False),
        advisory("NO-MAPPING", "3.0"),
    )
    assert incomplete.state is ReachabilityState.UNKNOWN
    assert missing.state is ReachabilityState.UNKNOWN
    assert "reviewed vulnerable symbol" in missing.unknown_reason


@pytest.mark.parametrize("scope", [DependencyScope.TEST, DependencyScope.DEVELOPMENT])
def test_snapshot_scope_and_nonruntime_entry_points(
    snapshot: TrustedPythonSnapshot, scope: DependencyScope
) -> None:
    """Keep commit mismatch unknown and retain the entry point's scope."""
    test_snapshot = replace(snapshot, entry_points=(PythonEntryPoint("app.py", scope),))
    analyzer = PythonCallGraphAnalyzer(test_snapshot)
    result = analyzer.analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    mismatch = analyzer.analyze(
        snapshot.repository,
        "0" * 40,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    assert result.state is ReachabilityState.REACHABLE
    assert all(site.scope is scope for site in result.call_sites)
    assert mismatch.state is ReachabilityState.UNKNOWN


def test_version_and_snapshot_path_mismatches_are_unknown(
    snapshot: TrustedPythonSnapshot,
) -> None:
    analyzer = PythonCallGraphAnalyzer(snapshot)
    wrong_version = analyzer.analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "9.0", True),
        advisory("DIRECT-1", "9.0"),
    )
    bad_entry = replace(
        snapshot, entry_points=(PythonEntryPoint("../app.py", DependencyScope.RUNTIME),)
    )
    traversal = PythonCallGraphAnalyzer(bad_entry).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    assert wrong_version.state is ReachabilityState.UNKNOWN
    assert traversal.state is ReachabilityState.UNKNOWN


def test_invalid_or_ambiguous_reviewed_inputs_are_unknown(snapshot: TrustedPythonSnapshot) -> None:
    bad_mapping = replace(
        snapshot,
        vulnerable_symbols=(
            *snapshot.vulnerable_symbols,
            VulnerableSymbol("DIRECT-1", "requests", "1.0", "requests.other", ""),
        ),
    )
    ambiguous_packages = replace(snapshot, packages=(*snapshot.packages, ("requests", "2.0")))
    for configured in (bad_mapping, ambiguous_packages):
        result = PythonCallGraphAnalyzer(configured).analyze(
            snapshot.repository,
            snapshot.commit_sha,
            dependency("requests", "1.0", True),
            advisory("DIRECT-1", "1.0"),
        )
        assert result.state is ReachabilityState.UNKNOWN


def test_runtime_path_takes_precedence_over_test_path(snapshot: TrustedPythonSnapshot) -> None:
    snapshot = commit_entrypoint(snapshot, "test_app.py", "import requests\nrequests.get()\n")
    configured = replace(
        snapshot,
        entry_points=(
            PythonEntryPoint("test_app.py", DependencyScope.TEST),
            PythonEntryPoint("app.py", DependencyScope.RUNTIME),
        ),
    )
    result = PythonCallGraphAnalyzer(configured).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    assert result.state is ReachabilityState.REACHABLE
    assert result.call_sites[0].path == "app.py"
    assert result.call_sites[0].scope is DependencyScope.RUNTIME


def test_dynamic_import_makes_even_observed_path_unknown(snapshot: TrustedPythonSnapshot) -> None:
    snapshot = commit_entrypoint(
        snapshot, "app.py", "import importlib\nimport requests\nrequests.get()\n"
    )
    result = PythonCallGraphAnalyzer(snapshot).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    assert result.state is ReachabilityState.UNKNOWN
    assert "dynamic import" in result.unknown_reason


def test_analyzer_failure_is_unknown(
    snapshot: TrustedPythonSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failed(root: Path, entry: str) -> python_call_graph._Graph:
        raise python_call_graph._AnalysisError("PyCG timed out")

    monkeypatch.setattr(python_call_graph, "_run_pycg", failed)
    result = PythonCallGraphAnalyzer(snapshot).analyze(
        snapshot.repository,
        snapshot.commit_sha,
        dependency("requests", "1.0", True),
        advisory("DIRECT-1", "1.0"),
    )
    assert result.state is ReachabilityState.UNKNOWN
    assert result.unknown_reason == "PyCG timed out"


@pytest.mark.parametrize(
    ("program", "expected"),
    [
        ("import time; time.sleep(10)", "timed out"),
        ("print('x' * 100000)", "size limit"),
    ],
)
def test_analyzer_subprocess_is_bounded(
    snapshot: TrustedPythonSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    program: str,
    expected: str,
) -> None:
    original = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []

    def spawn(*args: object, **kwargs: Any) -> subprocess.Popen[bytes]:
        child = original([sys.executable, "-I", "-c", program], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(python_call_graph.subprocess, "Popen", spawn)
    monkeypatch.setattr(python_call_graph, "_TIMEOUT", 1)
    monkeypatch.setattr(python_call_graph, "_MAX_OUTPUT", 1024)
    with pytest.raises(python_call_graph._AnalysisError, match=expected):
        python_call_graph._run_pycg(snapshot.source_root, "app.py")
    assert len(children) == 1
    assert children[0].poll() is not None


def test_usage_graph_cache_limit_reports_incomplete_analysis(
    snapshot: TrustedPythonSnapshot, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Make graph cache exhaustion explicit instead of claiming no library usage."""
    monkeypatch.setattr(python_call_graph, "_MAX_CACHED_USAGE_GRAPHS", 1)
    snapshot = replace(snapshot, package_files=(("requests", "requests.py"),))

    usage = python_call_graph.ProjectLibraryUsageAnalyzer(snapshot).analyze(
        dependency("requests", "1.0", True)
    )

    assert usage.state == "unknown"
    assert "Project-wide usage graph cache limit exceeded" in usage.limitations


def test_mcp_exposes_fixed_scope_multihop_analysis(snapshot: TrustedPythonSnapshot) -> None:
    async def check() -> None:
        async with create_connected_server_and_client_session(create_server(snapshot)) as session:
            tools = await session.list_tools()
            assert [tool.name for tool in tools.tools] == ["analyze_python_reachability"]
            assert tools.tools[0].annotations.readOnlyHint is True
            arguments = {
                "dependency": dependency("abc-demo", "3.0", False).model_dump(mode="json"),
                "advisory": advisory("INDIRECT-1", "3.0").model_dump(mode="json"),
            }
            response = await session.call_tool("analyze_python_reachability", arguments)
            assert not response.isError
            assert response.structuredContent["state"] == "reachable"
            assert response.structuredContent["call_sites"][-1]["path"] == "abc_demo.py"
            denied = await session.call_tool(
                "analyze_python_reachability", {**arguments, "commit_sha": "0" * 40}
            )
            assert denied.isError
            assert (await session.call_tool("write_file", {})).isError

    anyio.run(check)
