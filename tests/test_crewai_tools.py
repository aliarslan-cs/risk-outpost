"""Offline tests for fixed-scope CrewAI MCP adapters."""

import json
import subprocess
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import create_autospec

import anyio
import pytest
from anyio.from_thread import start_blocking_portal
from crewai import Agent
from crewai.llms.base_llm import BaseLLM
from mcp import ClientSession
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import Tool

from riskoutpost.analysis.mcp_server import create_server as create_analysis_server
from riskoutpost.analysis.python_call_graph import TrustedPythonSnapshot
from riskoutpost.ci import evaluate_ci
from riskoutpost.crewai_ci import CrewAICIEvidenceWorkflow
from riskoutpost.crewai_tools import MCPToolError, ScopedMCPTools
from riskoutpost.crewai_workflow import (
    Explanation,
    InvestigationResult,
    RequiredToolCall,
    ToolEvidence,
    _Ledger,
    _RecordedTool,
)
from riskoutpost.domain.models import DependencyRecord, EvidenceSourceState, GateStatus
from riskoutpost.domain.policy import PolicyParameters
from riskoutpost.intelligence import cache, osv
from riskoutpost.intelligence.mcp_server import get_intelligence_cache
from riskoutpost.intelligence.mcp_server import server as intelligence_server
from riskoutpost.repository.access import RepositoryAccess, RepositoryScope
from riskoutpost.repository.mcp_server import create_server

COMMIT = "a" * 40
CVE = "CVE-2021-44228"
INTELLIGENCE = {"query_osv", "get_nvd_cvss", "get_epss_score", "get_kev_status"}
REPOSITORY = {"read_local_file", "list_local_directory", "read_remote_path", "get_remote_commit"}
ANALYSIS = {"analyze_python_reachability"}


class OfflineLLM(BaseLLM):
    def call(self, *args: Any, **kwargs: Any) -> str:
        raise AssertionError("The test must not call an LLM")


def fake_server(
    names: set[str], response: dict[str, Any], *, delay: float = 0, fail: bool = False
) -> Server:
    server: Server = Server("test")

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(name=name, inputSchema={"type": "object", "additionalProperties": True})
            for name in sorted(names)
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        await anyio.sleep(delay)
        if fail:
            raise RuntimeError("fixture failure")
        return response

    return server


@asynccontextmanager
async def open_sessions(servers: list[Server]) -> AsyncIterator[list[ClientSession]]:
    async with AsyncExitStack() as stack:
        sessions = []
        for server in servers:
            session = await stack.enter_async_context(
                create_connected_server_and_client_session(server)
            )
            sessions.append(session)
        yield sessions


def test_approved_tools_work_with_real_crewai_and_mock_mcp() -> None:
    servers = [
        fake_server(INTELLIGENCE, {"advisories": []}),
        fake_server(REPOSITORY, {}),
        fake_server(ANALYSIS, {}),
    ]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
                max_calls=1,
            )
            agent = Agent(
                role="offline analyst",
                goal="inspect evidence",
                backstory="offline test",
                llm=OfflineLLM(model="fixture"),
                tools=gateway.tools(),
            )
            assert {tool.name for tool in agent.tools} == INTELLIGENCE | ANALYSIS
            osv = next(tool for tool in agent.tools if tool.name == "query_osv")
            output = osv.to_structured_tool().invoke(
                {
                    "dependency": {
                        "name": "example",
                        "ecosystem": "PyPI",
                        "version": "1",
                        "is_direct": True,
                    }
                }
            )
            assert json.loads(output) == {"advisories": []}
            with pytest.raises(MCPToolError, match="budget"):
                gateway.call(
                    "query_osv",
                    {
                        "dependency": {
                            "name": "a",
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        }
                    },
                )
            with pytest.raises(MCPToolError, match="not allowed"):
                gateway.call("read_local_file", {"path": "app.py"})
            with pytest.raises(MCPToolError, match="not allowed"):
                gateway.call("write_file", {})
            with pytest.raises(MCPToolError, match="input exceeds"):
                gateway.call(
                    "analyze_python_reachability",
                    {
                        "dependency": {
                            "name": "x" * 70000,
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        },
                        "advisory": {
                            "advisory_id": "TEST-1",
                            "affected_versions": ["1"],
                            "provenance": {
                                "provider": "fixture",
                                "retrieved_at": "2026-01-01T00:00:00Z",
                            },
                        },
                    },
                )
        finally:
            manager.__exit__(None, None, None)


def test_repository_tools_preserve_scope_when_explicitly_enabled(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Test")
    (tmp_path / "app.py").write_text("print('fixture')\n", encoding="utf-8")
    git("add", "app.py")
    git("commit", "-m", "fixture")
    commit = git("rev-parse", "HEAD")
    access = RepositoryAccess(
        RepositoryScope(tmp_path, "example", "repo", commit),
        create_autospec(ClientSession, instance=True),
    )
    servers = [
        fake_server(INTELLIGENCE, {}),
        create_server(access),
        create_analysis_server(
            TrustedPythonSnapshot(
                repository=tmp_path,
                commit_sha=commit,
                source_root=tmp_path,
                entry_points=(),
                packages=(),
                vulnerable_symbols=(),
            )
        ),
    ]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=commit,
                include_repository_content=True,
            )
            assert REPOSITORY <= {tool.name for tool in gateway.tools()}
            assert (
                json.loads(gateway.call("read_local_file", {"path": "app.py"}))["commit"] == commit
            )
            with pytest.raises(MCPToolError):
                gateway.call("read_local_file", {"path": "../app.py"})
            with pytest.raises(MCPToolError, match="arguments"):
                gateway.call("read_local_file", {"path": "app.py", "commit": "b" * 40})
            evidence = json.loads(
                gateway.call(
                    "analyze_python_reachability",
                    {
                        "dependency": {
                            "name": "example",
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        },
                        "advisory": {
                            "advisory_id": "TEST-1",
                            "affected_versions": ["1"],
                            "provenance": {
                                "provider": "fixture",
                                "retrieved_at": "2026-01-01T00:00:00Z",
                            },
                        },
                    },
                )
            )
            assert evidence["state"] == "unknown"
            assert evidence["commit_sha"] == commit
        finally:
            manager.__exit__(None, None, None)


@pytest.mark.parametrize("response", [{"advisories": "wrong"}, {"advisories": ["x" * 1100000]}])
def test_malformed_and_oversized_results_are_rejected(response: dict[str, Any]) -> None:
    servers = [
        fake_server(INTELLIGENCE, response),
        fake_server(REPOSITORY, {}),
        fake_server(ANALYSIS, {}),
    ]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
            )
            with pytest.raises(MCPToolError):
                gateway.call(
                    "query_osv",
                    {
                        "dependency": {
                            "name": "a",
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        }
                    },
                )
        finally:
            manager.__exit__(None, None, None)


def test_tool_timeout_and_unexpected_server_are_explicit() -> None:
    servers = [
        fake_server(INTELLIGENCE, {"advisories": []}, delay=1),
        fake_server(REPOSITORY, {}),
        fake_server(ANALYSIS, {}),
    ]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
                timeout_seconds=0.1,
            )
            with pytest.raises(MCPToolError, match="timed out"):
                gateway.call(
                    "query_osv",
                    {
                        "dependency": {
                            "name": "a",
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        }
                    },
                )
        finally:
            manager.__exit__(None, None, None)
    servers[0] = fake_server(INTELLIGENCE | {"write_file"}, {})
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            with pytest.raises(MCPToolError, match="unexpected tool set"):
                ScopedMCPTools(
                    portal,
                    intelligence=sessions[0],
                    repository=sessions[1],
                    analysis=sessions[2],
                    commit_sha=COMMIT,
                )
        finally:
            manager.__exit__(None, None, None)


def test_server_error_and_wrong_commit_are_rejected() -> None:
    servers = [
        fake_server(INTELLIGENCE, {}, fail=True),
        fake_server(REPOSITORY, {"path": "app.py", "commit": "b" * 40, "content": "fixture"}),
        fake_server(ANALYSIS, {}),
    ]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
                include_repository_content=True,
            )
            with pytest.raises(MCPToolError, match="failed"):
                gateway.call("get_epss_score", {"cve_id": CVE})
            with pytest.raises(MCPToolError, match="authorized commit"):
                gateway.call("read_local_file", {"path": "app.py"})
        finally:
            manager.__exit__(None, None, None)


def test_real_intelligence_server_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Accept the cached intelligence server through the scoped gateway."""
    get_intelligence_cache.cache_clear()
    monkeypatch.setattr(osv, "query_advisories", lambda dependency: [])
    servers = [intelligence_server, fake_server(REPOSITORY, {}), fake_server(ANALYSIS, {})]
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
            )
            assert INTELLIGENCE <= {tool.name for tool in gateway.tools()}
            assert json.loads(
                gateway.call(
                    "query_osv",
                    {
                        "dependency": {
                            "name": "example",
                            "ecosystem": "PyPI",
                            "version": "1",
                            "is_direct": True,
                        }
                    },
                )
            ) == {"advisories": []}
        finally:
            manager.__exit__(None, None, None)


def test_cache_status_and_refresh_failure_reach_ci(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Track real MCP cache metadata and failures through the workflow into CI."""
    clock = [100.0]
    monkeypatch.setattr(cache, "monotonic", lambda: clock[0])
    cache_instance = cache.IntelligenceCache(ttl_seconds=60)
    monkeypatch.setattr(
        "riskoutpost.intelligence.mcp_server.get_intelligence_cache", lambda: cache_instance
    )
    calls = [0]

    def fetch(dependency: DependencyRecord) -> list:
        """Return clean evidence except when the first package refresh fails."""
        calls[0] += 1
        if calls[0] > 1 and dependency.name == "example":
            raise osv.OSVError("fixture refresh failure")
        return []

    monkeypatch.setattr(osv, "query_advisories", fetch)
    servers = [intelligence_server, fake_server(REPOSITORY, {}), fake_server(ANALYSIS, {})]
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
    args = {"dependency": dependency.model_dump(mode="json")}
    request = RequiredToolCall(name="query_osv", arguments=args)
    with start_blocking_portal() as portal:
        manager = portal.wrap_async_context_manager(open_sessions(servers))
        sessions = manager.__enter__()
        try:
            gateway = ScopedMCPTools(
                portal,
                intelligence=sessions[0],
                repository=sessions[1],
                analysis=sessions[2],
                commit_sha=COMMIT,
            )
            delegate = next(tool for tool in gateway.tools() if tool.name == "query_osv")
            ledger = _Ledger()
            recorded = _RecordedTool(delegate=delegate, ledger=ledger)
            recorded.run(**args)
            clock[0] += 30
            recorded.run(**args)
            inventory = ToolEvidence(
                request=RequiredToolCall(name="inventory_dependencies"),
                status="available",
                output={"dependencies": [args["dependency"]]},
                observed_at=datetime.now(UTC),
            )

            def decision(extra_requests: tuple[RequiredToolCall, ...] = ()):
                """Convert independently recorded requirements into a CI decision."""
                investigation = InvestigationResult(
                    mode="ci",
                    explanation=Explanation(explanation="fixture"),
                    evidence=[
                        inventory,
                        ledger.get(request),
                        *(ledger.get(r) for r in extra_requests),
                    ],
                )
                evidence = CrewAICIEvidenceWorkflow._convert(COMMIT, investigation)

                class Workflow:
                    def collect(self, repository: str, commit_sha: str):
                        """Return this run's tracked evidence."""
                        return evidence

                return evaluate_ci(
                    repository="example",
                    commit_sha=COMMIT,
                    workflow=Workflow(),
                    validators={},
                    parameters=PolicyParameters(epss_threshold=0.1),
                    policy_version="1",
                    analyzer_version="1",
                ).decision

            hit = decision()
            source = next(item for item in hit.run.evidence_sources if item.provider == "OSV")
            assert hit.status is GateStatus.PASS and hit.evidence_complete
            assert source.lookups[0].cache is not None
            assert source.lookups[0].cache.cache_hit
            assert source.lookups[0].cache.age_seconds >= 30
            clock[0] += 30
            with pytest.raises(MCPToolError, match="OSVError"):
                recorded.run(**args)
            failed = decision()
            source = next(item for item in failed.run.evidence_sources if item.provider == "OSV")
            assert not failed.evidence_complete and failed.status is GateStatus.WARN
            assert source.state is EvidenceSourceState.UNAVAILABLE
            assert "OSVError" in (source.lookups[0].error or "")

            second = dependency.model_copy(update={"name": "another"})
            second_args = {"dependency": second.model_dump(mode="json")}
            second_request = RequiredToolCall(name="query_osv", arguments=second_args)
            recorded.run(**second_args)
            inventory = inventory.model_copy(
                update={
                    "output": {"dependencies": [args["dependency"], second_args["dependency"]]}
                }
            )
            partial = decision((second_request,))
            source = next(item for item in partial.run.evidence_sources if item.provider == "OSV")
            assert partial.status is GateStatus.WARN and not partial.evidence_complete
            assert [item.state for item in source.lookups] == [
                EvidenceSourceState.UNAVAILABLE,
                EvidenceSourceState.AVAILABLE,
            ]
            assert "OSVError" in (source.lookups[0].error or "")
        finally:
            manager.__exit__(None, None, None)
