"""Offline tests for CrewAI investigations and independent evidence tracking."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import httpx
import pytest
from crewai import Agent, Crew
from crewai.crews.crew_output import CrewOutput
from crewai.llms.base_llm import BaseLLM
from crewai.tools import BaseTool
from openai import OpenAI
from pydantic import PrivateAttr

from riskoutpost.crewai_tools import MCPToolError, ScopedMCPTools
from riskoutpost.crewai_workflow import WorkflowError, create_gemini_llm, investigate
from riskoutpost.intelligence.mcp_server import OSVInput, OSVResult
from riskoutpost.settings import Settings

CVE = "CVE-2021-12345"


class OfflineLLM(BaseLLM):
    _calls: int = PrivateAttr(default=0)

    def call(self, *args: Any, **kwargs: Any) -> str:
        """Return a synthetic recommendation without network access."""
        self._calls += 1
        return 'Final Answer: {"status":"WARN","rationale":"Fixture explanation","candidates":[]}'


class ToolCallingLLM(BaseLLM):
    _calls: int = PrivateAttr(default=0)

    def call(self, *args: Any, **kwargs: Any) -> str:
        """Exercise a tool call before returning an offline recommendation."""
        self._calls += 1
        if self._calls == 1:
            return (
                "Thought: Inspect the inventory.\nAction: inventory_dependencies\nAction Input: {}"
            )
        return 'Final Answer: {"status":"WARN","rationale":"Fixture explanation","candidates":[]}'


class StagedLLM(BaseLLM):
    """Provide distinct outputs for real sequential CrewAI tasks."""

    _calls: int = PrivateAttr(default=0)
    _last_input: str = PrivateAttr(default="")

    def call(self, *args: Any, **kwargs: Any) -> str:
        """Return synthetic specialist reports followed by a coordinator decision."""
        self._calls += 1
        if self._calls <= 1:
            return f"Final Answer: specialist-report-{self._calls}"
        self._last_input = str(args) + str(kwargs)
        return 'Final Answer: {"status":"BLOCK","rationale":"Combined reports","candidates":[]}'


class ScriptedLLM(BaseLLM):
    """Drive real CrewAI tool execution with synthetic scripted responses."""

    _responses: list[str] = PrivateAttr(default_factory=list)

    def call(self, *args: Any, **kwargs: Any) -> str:
        """Return the next response in the offline investigation."""
        return self._responses.pop(0)


class StubTool(BaseTool):
    _response: str = PrivateAttr()
    _fail: bool = PrivateAttr()

    def __init__(
        self, *, name: str, schema: type, response: dict[str, Any], fail: bool = False
    ) -> None:
        super().__init__(name=name, description="Fixture tool", args_schema=schema)
        self._response = json.dumps(response)
        self._fail = fail

    def _run(self, **kwargs: Any) -> str:
        if self._fail:
            raise MCPToolError("provider unavailable")
        return self._response


@pytest.fixture
def snapshot(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def advisory_result() -> dict[str, Any]:
    result = OSVResult.model_validate(
        {
            "advisories": [
                {
                    "advisory_id": "TEST-1",
                    "aliases": [CVE],
                    "affected_versions": ["1.0"],
                    "provenance": {
                        "provider": "fixture",
                        "retrieved_at": "2026-01-01T00:00:00Z",
                    },
                }
            ]
        }
    )
    return result.model_dump(mode="json")


def gateway(advisory_result: dict[str, Any]) -> ScopedMCPTools:
    mocked = Mock(spec=ScopedMCPTools)
    mocked.tools.return_value = [
        StubTool(name="query_osv", schema=OSVInput, response=advisory_result),
    ]
    return mocked


@pytest.mark.parametrize("mode", ["ci", "triage"])
def test_missing_calls_are_reported_independently_of_agent_explanation(
    snapshot: Path, advisory_result: dict[str, Any], monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Keep missing tool calls incomplete despite an optimistic recommendation."""

    def fake_kickoff(self: Crew) -> CrewOutput:
        """Return a recommendation without invoking tools."""
        return CrewOutput(raw='{"status":"PASS","rationale":"All checks passed","candidates":[]}')

    monkeypatch.setattr(Crew, "kickoff", fake_kickoff)
    result = investigate(
        mode=mode,
        snapshot_root=snapshot,
        manifest="requirements.txt",
        gateway=gateway(advisory_result),
        llm=OfflineLLM(model="fixture"),
    )
    assert result.explanation.explanation == "All checks passed"
    assert {item.request.name: item.status for item in result.evidence} == {
        "inventory_dependencies": "omitted",
        "query_osv": "omitted",
    }


def test_real_crew_runs_with_offline_llm(snapshot: Path, advisory_result: dict[str, Any]) -> None:
    """Run the CrewAI tasks using an offline model."""
    llm = OfflineLLM(model="fixture")
    result = investigate(
        mode="ci",
        snapshot_root=snapshot,
        manifest="requirements.txt",
        gateway=gateway(advisory_result),
        llm=llm,
    )
    assert result.explanation.explanation == "Fixture explanation"
    assert result.recommendation is not None
    assert result.recommendation.status == "WARN"
    assert llm._calls >= 2
    assert all(item.status == "omitted" for item in result.evidence)


def test_real_crew_tool_calls_are_recorded(snapshot: Path, advisory_result: dict[str, Any]) -> None:
    result = investigate(
        mode="ci",
        snapshot_root=snapshot,
        manifest="requirements.txt",
        gateway=gateway(advisory_result),
        llm=ToolCallingLLM(model="fixture"),
    )
    assert {item.request.name: item.status for item in result.evidence} == {
        "inventory_dependencies": "available",
        "query_osv": "omitted",
    }


def test_real_crew_coordinator_receives_specialist_reports(
    snapshot: Path, advisory_result: dict[str, Any]
) -> None:
    """Verify that separate CrewAI tasks hand their analyses to the coordinator."""
    llm = StagedLLM(model="fixture")
    result = investigate(
        mode="ci",
        snapshot_root=snapshot,
        manifest="requirements.txt",
        gateway=gateway(advisory_result),
        llm=llm,
    )
    assert result.recommendation is not None
    assert result.recommendation.status == "BLOCK"
    assert "specialist-report-1" in llm._last_input


def test_invalid_coordinator_recommendation_is_rejected(
    snapshot: Path, advisory_result: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject recommendations that omit the required structured rationale."""
    monkeypatch.setattr(
        Crew, "kickoff", lambda self: CrewOutput(raw='{"explanation":"ok","status":"PASS"}')
    )
    with pytest.raises(WorkflowError, match="invalid gate recommendation"):
        investigate(
            mode="ci",
            snapshot_root=snapshot,
            manifest="requirements.txt",
            gateway=gateway(advisory_result),
            llm=OfflineLLM(model="fixture"),
        )


def test_invalid_scope_is_not_analyzed(snapshot: Path, advisory_result: dict[str, Any]) -> None:
    with pytest.raises(WorkflowError, match="Inventory snapshot"):
        investigate(
            mode="ci",
            snapshot_root=snapshot,
            manifest="../requirements.txt",
            gateway=gateway(advisory_result),
            llm=OfflineLLM(model="fixture"),
        )


def test_gemini_configuration_constructs_model_without_calling_provider() -> None:
    settings = Settings(
        _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-test"
    )
    llm = create_gemini_llm(settings)
    assert llm.model == "gemini-test"
    assert llm.base_url == "https://generativelanguage.googleapis.com/v1beta/openai/"
    assert "dummy-fixture-key" not in repr(settings)
    agent = Agent(role="fixture", goal="fixture", backstory="fixture", llm=llm)
    assert "dummy-fixture-key" not in repr(llm)
    assert "dummy-fixture-key" not in agent.model_dump_json()
    with pytest.raises(WorkflowError, match="API key"):
        create_gemini_llm(Settings(_env_file=None, gemini_api_key=""))


def test_gemini_uses_configured_endpoint_with_mock_transport() -> None:
    settings = Settings(
        _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-test"
    )
    llm = create_gemini_llm(settings)
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "id": "fixture",
                "object": "chat.completion",
                "created": 1,
                "model": "gemini-test",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "fixture response"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    llm._client = OpenAI(
        api_key="dummy-fixture-key",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        http_client=httpx.Client(transport=httpx.MockTransport(respond)),
    )
    assert llm.call("synthetic prompt") == "fixture response"
    assert len(requests) == 1
    assert requests[0].url.host == "generativelanguage.googleapis.com"
    assert requests[0].url.path.endswith("/chat/completions")
    assert requests[0].headers["authorization"] == "Bearer dummy-fixture-key"
