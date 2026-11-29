"""Offline tests for fixed-scope CrewAI MCP adapters."""

import json
import subprocess
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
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
from riskoutpost.crewai_tools import MCPToolError, ScopedMCPTools
from riskoutpost.intelligence import osv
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
