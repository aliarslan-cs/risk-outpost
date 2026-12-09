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
from google import genai
from pydantic import PrivateAttr

from riskoutpost.crewai_tools import MCPToolError, ScopedMCPTools
from riskoutpost.crewai_workflow import (
    WorkflowError,
    _parse_recommendation,
    create_gemini_llm,
    investigate,
)
from riskoutpost.domain.models import DependencyRecord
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


@pytest.mark.parametrize("wrapper", ["plain", "fenced", "json_fenced"])
def test_recommendation_json_wrappers_are_accepted(wrapper: str) -> None:
    """Accept an entire JSON response with or without a Markdown code fence."""
    raw = '{"status":"PASS","rationale":"ok","candidates":[]}'
    if wrapper != "plain":
        raw = f"```{'json' if wrapper == 'json_fenced' else ''}\n{raw}\n```"
    recommendation, warnings = _parse_recommendation(raw, [])
    assert recommendation.rationale == "ok"
    assert warnings == []


@pytest.mark.parametrize("case", ["unknown_identity", "missing_directness", "extra_field", "prose"])
def test_recommendation_rejects_untrusted_or_malformed_data(case: str) -> None:
    """Do not use scope correction to bypass identity or schema validation."""
    dependency = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
    candidate = {
        "dependency": {
            "name": "other" if case == "unknown_identity" else "example",
            "ecosystem": "PyPI",
            "version": "1",
            "scope": "direct",
            "is_direct": True,
        },
        "advisory_id": "TEST-1",
        "target_version": "2",
    }
    if case == "missing_directness":
        del candidate["dependency"]["is_direct"]
    if case == "extra_field":
        candidate["dependency"]["extra"] = "unexpected"
    raw = json.dumps({"status": "WARN", "rationale": "ok", "candidates": [candidate]})
    if case == "prose":
        raw = f"Here is the result:\n```json\n{raw}\n```"
    with pytest.raises(WorkflowError, match="invalid gate recommendation"):
        _parse_recommendation(raw, [dependency])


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
    assert "dummy-fixture-key" not in repr(settings)
    agent = Agent(role="fixture", goal="fixture", backstory="fixture", llm=llm)
    assert "dummy-fixture-key" not in repr(llm)
    assert "dummy-fixture-key" not in agent.model_dump_json()
    with pytest.raises(WorkflowError, match="API key"):
        create_gemini_llm(Settings(_env_file=None, gemini_api_key=""))


def test_gemini_uses_windows_system_trust_without_disabling_tls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ssl
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows trust store configuration")
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    settings = Settings(
        _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-test"
    )
    llm = create_gemini_llm(settings)
    options = llm.client_params["http_options"]
    context = options["client_args"]["verify"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert options["async_client_args"]["verify"] is context
    assert llm._client._api_client._http_options.client_args["verify"] is context
    agent = Agent(role="fixture", goal="fixture", backstory="fixture", llm=llm)
    assert "dummy-fixture-key" not in agent.model_dump_json()


def test_gemini_respects_explicit_ca_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    import certifi

    monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
    settings = Settings(
        _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-test"
    )
    llm = create_gemini_llm(settings)
    assert "client_args" not in llm.client_params["http_options"]


def test_gemini_uses_configured_endpoint_with_mock_transport() -> None:
    """Send only a synthetic prompt to the native Gemini API mock."""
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
                "candidates": [
                    {
                        "content": {"role": "model", "parts": [{"text": "fixture response"}]},
                        "finishReason": "STOP",
                    }
                ],
            },
        )

    llm._client = genai.Client(
        api_key="dummy-fixture-key",
        http_options={"client_args": {"transport": httpx.MockTransport(respond)}},
    )
    assert llm.call("synthetic prompt") == "fixture response"
    assert len(requests) == 1
    assert requests[0].url.host == "generativelanguage.googleapis.com"
    assert requests[0].url.path.endswith("/models/gemini-test:generateContent")
    assert requests[0].headers["x-goog-api-key"] == "dummy-fixture-key"


def test_native_gemini_preserves_tool_thought_signatures(
    snapshot: Path, advisory_result: dict[str, Any]
) -> None:
    """Run a real crew through signed Gemini tool calls using an offline transport."""
    settings = Settings(
        _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-3.5-flash-lite"
    )
    llm = create_gemini_llm(settings)
    requests: list[dict[str, Any]] = []
    responses = [
        {
            "functionCall": {"name": "inventory_dependencies", "args": {}},
            "thoughtSignature": "c2lnLTE=",
        },
        {
            "functionCall": {"name": "query_osv_batch", "args": {"start": 0}},
            "thoughtSignature": "c2lnLTI=",
        },
        {"text": "Advisory investigated."},
        {"text": '{"status":"WARN","rationale":"Fixture assessment","candidates":[]}'},
    ]

    def respond(request: httpx.Request) -> httpx.Response:
        """Return synthetic Gemini responses and capture the outgoing history."""
        assert request.url.host == "generativelanguage.googleapis.com"
        if request.url.path.endswith(":countTokens"):
            return httpx.Response(200, json={"totalTokens": 100})
        requests.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {"role": "model", "parts": [responses.pop(0)]},
                        "finishReason": "STOP",
                    }
                ]
            },
        )

    llm._client = genai.Client(
        api_key="dummy-fixture-key",
        http_options={"client_args": {"transport": httpx.MockTransport(respond)}},
    )
    result = investigate(
        mode="ci",
        snapshot_root=snapshot,
        manifest="requirements.txt",
        gateway=gateway(advisory_result),
        llm=llm,
    )
    assert result.explanation.explanation == "Fixture assessment"
    assert [item.status for item in result.evidence] == ["available", "available"]
    parts = [part for content in requests[2]["contents"] for part in content["parts"]]
    assert [part["thoughtSignature"] for part in parts if "thoughtSignature" in part] == [
        "c2lnLTE=",
        "c2lnLTI=",
    ]
    assert sum("functionResponse" in part for part in parts) == 2
    assert not responses
