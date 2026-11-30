"""MCP transport contract tests for the intelligence providers."""

import json
import sys
from datetime import UTC, datetime, timedelta, tzinfo
from io import BytesIO
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr, TypeAdapter

from riskoutpost.domain.models import CacheMetadata, DependencyRecord
from riskoutpost.intelligence import cache, epss, kev, nvd, osv
from riskoutpost.intelligence.mcp_server import get_intelligence_cache, server

CVE = "CVE-2021-44228"
NOW = datetime(2026, 1, 2, tzinfo=UTC)
DEPENDENCY = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
TOOLS = {
    "query_osv": (osv, {"dependency": DEPENDENCY.model_dump(mode="json")}),
    "get_nvd_cvss": (nvd, {"cve_id": CVE}),
    "get_epss_score": (epss, {"cve_id": CVE}),
    "get_kev_status": (kev, {"cve_id": CVE}),
}


class FrozenDatetime(datetime):
    """Keep provider provenance timestamps deterministic for direct comparisons."""

    @classmethod
    def now(cls, tz: tzinfo | None = None) -> datetime:
        """Return the shared fixture timestamp."""
        return NOW


@pytest.fixture(autouse=True)
def provider_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use deterministic settings and timestamps without reading local credentials."""
    get_intelligence_cache.cache_clear()
    settings = SimpleNamespace(provider_timeout_seconds=3.0, nvd_api_key=SecretStr("test-key"))
    for module, _ in TOOLS.values():
        monkeypatch.setattr(module, "get_settings", lambda: settings)
        monkeypatch.setattr(module, "datetime", FrozenDatetime)


def payloads() -> dict[str, dict]:
    """Build representative successful provider responses."""
    return {
        "query_osv": {
            "vulns": [
                {
                    "id": "GHSA-123",
                    "aliases": [CVE],
                    "affected": [
                        {
                            "package": {"name": "example", "ecosystem": "PyPI"},
                            "versions": ["1"],
                        }
                    ],
                }
            ]
        },
        "get_nvd_cvss": {
            "startIndex": 0,
            "resultsPerPage": 1,
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": CVE,
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "source": "nvd",
                                    "type": "Primary",
                                    "cvssData": {
                                        "version": "3.1",
                                        "vectorString": "CVSS:3.1/AV:N",
                                        "baseScore": 9.8,
                                    },
                                }
                            ]
                        },
                    }
                }
            ],
        },
        "get_epss_score": {
            "status": "OK",
            "status-code": 200,
            "total": 1,
            "offset": 0,
            "data": [{"cve": CVE, "epss": "0.91", "percentile": "0.99", "date": "2026-01-01"}],
        },
        "get_kev_status": {
            "catalogVersion": "1",
            "dateReleased": (NOW - timedelta(days=1)).isoformat(),
            "count": 1,
            "vulnerabilities": [{"cveID": CVE, "dateAdded": "2021-12-10"}],
        },
    }


def direct_result(name: str) -> dict:
    """Call the corresponding independent provider and serialize its result."""
    if name == "query_osv":
        return {
            "advisories": [
                item.model_dump(mode="json") for item in osv.query_advisories(DEPENDENCY)
            ]
        }
    if name == "get_nvd_cvss":
        return nvd.get_cvss(CVE).model_dump(mode="json")
    if name == "get_epss_score":
        return epss.get_score(CVE).model_dump(mode="json")
    if name == "get_kev_status":
        return kev.get_kev(CVE).model_dump(mode="json")
    raise AssertionError(f"Unknown test tool: {name}")


@pytest.mark.parametrize("name", list(TOOLS))
def test_tool_matches_direct_provider(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Preserve each direct provider's evidence, provenance, and output shape over MCP."""
    module, arguments = TOOLS[name]
    data = json.dumps(payloads()[name]).encode()

    def open_response(request: Request, *, timeout: float) -> BytesIO:
        """Check server-side NVD credentials and return a provider fixture."""
        assert timeout == 3.0
        if name == "get_nvd_cvss":
            assert request.get_header("Apikey") == "test-key"
        return BytesIO(data)

    monkeypatch.setattr(module, "urlopen", open_response)
    expected = direct_result(name)

    async def check() -> None:
        """Call the tool through an initialized MCP client."""
        async with create_connected_server_and_client_session(server) as session:
            response = await session.call_tool(name, arguments)
            assert not response.isError
            assert response.structuredContent == expected
            assert response.meta is not None
            metadata = CacheMetadata.model_validate(response.meta["riskoutpost_cache"])
            assert not metadata.cache_hit and metadata.age_seconds == 0
            if name == "get_kev_status":
                assert metadata.provider_expires_at == NOW - timedelta(days=1) + timedelta(days=30)
            assert "test-key" not in response.model_dump_json()

    anyio.run(check)


def test_invalid_server_configuration_does_not_expose_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Report configuration validation errors without returning their input values."""

    def invalid_settings() -> None:
        """Raise a validation error containing a simulated sensitive value."""
        TypeAdapter(int).validate_python("sensitive-config-value")

    monkeypatch.setattr(nvd, "get_settings", invalid_settings)

    async def check() -> None:
        """Verify the tool fails without disclosing configuration contents."""
        async with create_connected_server_and_client_session(server) as session:
            response = await session.call_tool("get_nvd_cvss", {"cve_id": CVE})
            assert response.isError
            text = response.model_dump_json()
            assert "Invalid server configuration" in text
            assert "sensitive-config-value" not in text

    anyio.run(check)


def test_nvd_rate_limit_is_visible(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep NVD rate limiting distinguishable from a missing CVE."""

    def rate_limit(request: Request, *, timeout: float) -> BytesIO:
        """Return a simulated NVD rate-limit failure."""
        raise HTTPError(request.full_url, 429, "rate limited", None, None)

    monkeypatch.setattr(nvd, "urlopen", rate_limit)

    async def check() -> None:
        """Call NVD through MCP and inspect the error."""
        async with create_connected_server_and_client_session(server) as session:
            response = await session.call_tool("get_nvd_cvss", {"cve_id": CVE})
            assert response.isError
            assert "rate limit" in response.model_dump_json()

    anyio.run(check)


def test_cache_metadata_survives_mcp_hits_expiry_and_failed_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Expose cache age and refresh failures without changing provider output."""
    clock = [100.0]
    monkeypatch.setattr(cache, "monotonic", lambda: clock[0])
    cache_instance = cache.IntelligenceCache(ttl_seconds=60)
    monkeypatch.setattr(
        "riskoutpost.intelligence.mcp_server.get_intelligence_cache", lambda: cache_instance
    )
    calls = [0]

    def fetch(dependency: DependencyRecord) -> list:
        """Return one successful result, then fail the expired refresh."""
        calls[0] += 1
        if calls[0] > 1:
            raise osv.OSVError("fixture refresh failure")
        return []

    monkeypatch.setattr(osv, "query_advisories", fetch)

    async def check() -> None:
        """Observe a cache miss, hit, and expired refresh through MCP."""
        async with create_connected_server_and_client_session(server) as session:
            args = {"dependency": DEPENDENCY.model_dump(mode="json")}
            first = await session.call_tool("query_osv", args)
            assert first.structuredContent == {"advisories": []}
            assert first.meta is not None
            assert first.meta["riskoutpost_cache"]["cache_hit"] is False
            clock[0] += 30
            hit = await session.call_tool("query_osv", args)
            assert hit.structuredContent == first.structuredContent
            assert hit.meta is not None
            assert hit.meta["riskoutpost_cache"]["cache_hit"] is True
            assert hit.meta["riskoutpost_cache"]["age_seconds"] == 30
            assert (
                hit.meta["riskoutpost_cache"]["retrieved_at"]
                == (first.meta["riskoutpost_cache"]["retrieved_at"])
            )
            clock[0] += 30
            failed = await session.call_tool("query_osv", args)
            assert failed.isError and failed.structuredContent is None
            assert failed.meta is not None and failed.meta["riskoutpost_error"] == "OSVError"
            assert calls[0] == 2

    anyio.run(check)


@pytest.mark.parametrize("name", list(TOOLS))
@pytest.mark.parametrize("failure", ["timeout", "unavailable", "malformed"])
def test_provider_failures_are_mcp_errors(
    monkeypatch: pytest.MonkeyPatch, name: str, failure: str
) -> None:
    """Expose timeouts, provider failures, and malformed data as MCP errors."""
    module, arguments = TOOLS[name]

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Simulate a provider failure without a network request."""
        if failure == "timeout":
            raise TimeoutError("timeout")
        if failure == "unavailable":
            raise URLError("unavailable")
        return BytesIO(b"invalid JSON")

    monkeypatch.setattr(module, "urlopen", fail)

    async def check() -> None:
        """Verify the response cannot be mistaken for successful evidence."""
        async with create_connected_server_and_client_session(server) as session:
            response = await session.call_tool(name, arguments)
            assert response.isError
            assert response.structuredContent is None
            assert response.content

    anyio.run(check)


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("query_osv", {"vulns": [{"id": "GHSA-123", "affected": []}]}),
        (
            "get_nvd_cvss",
            {"startIndex": 0, "resultsPerPage": 1, "totalResults": 1, "vulnerabilities": []},
        ),
        (
            "get_epss_score",
            {"status": "OK", "status-code": 200, "total": 1, "offset": 0, "data": []},
        ),
        (
            "get_kev_status",
            {
                "catalogVersion": "1",
                "dateReleased": (NOW - timedelta(days=1)).isoformat(),
                "count": 1,
                "vulnerabilities": [],
            },
        ),
    ],
)
def test_incomplete_provider_results_are_errors(
    monkeypatch: pytest.MonkeyPatch, name: str, payload: dict
) -> None:
    """Prevent incomplete provider responses from looking like absent evidence."""
    module, arguments = TOOLS[name]
    monkeypatch.setattr(
        module, "urlopen", lambda *args, **kwargs: BytesIO(json.dumps(payload).encode())
    )

    async def check() -> None:
        """Call the provider with an incomplete response over MCP."""
        async with create_connected_server_and_client_session(server) as session:
            response = await session.call_tool(name, arguments)
            assert response.isError and response.structuredContent is None

    anyio.run(check)


def test_missing_data_and_invalid_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Distinguish successful empty results from invalid requests and unknown tools."""
    empty = {
        "query_osv": {},
        "get_nvd_cvss": {
            "startIndex": 0,
            "resultsPerPage": 1,
            "totalResults": 0,
            "vulnerabilities": [],
        },
        "get_epss_score": {"status": "OK", "status-code": 200, "total": 0, "offset": 0, "data": []},
        "get_kev_status": {
            "catalogVersion": "1",
            "dateReleased": (NOW - timedelta(days=1)).isoformat(),
            "count": 0,
            "vulnerabilities": [],
        },
    }
    for name, (module, _) in TOOLS.items():
        data = json.dumps(empty[name]).encode()
        monkeypatch.setattr(module, "urlopen", lambda *args, data=data, **kwargs: BytesIO(data))

    async def check() -> None:
        """Inspect missing results and input validation over MCP."""
        async with create_connected_server_and_client_session(server) as session:
            for name, (_, arguments) in TOOLS.items():
                result = await session.call_tool(name, arguments)
                assert not result.isError and result.structuredContent == direct_result(name)
            for name in ("get_nvd_cvss", "get_epss_score", "get_kev_status"):
                assert (await session.call_tool(name, {"cve_id": "invalid"})).isError
            invalid = {"dependency": {**DEPENDENCY.model_dump(mode="json"), "name": "x" * 257}}
            assert (await session.call_tool("query_osv", invalid)).isError
            assert (
                await session.call_tool("get_nvd_cvss", {"cve_id": CVE, "api_key": "test"})
            ).isError
            assert (await session.call_tool("shell", {"command": "echo bad"})).isError

    anyio.run(check)


def test_stdio_server_exposes_only_four_tools() -> None:
    """Launch the actual stdio entry point and verify its registered tools."""

    async def check() -> None:
        """Connect to the server subprocess using an MCP client."""
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "riskoutpost.intelligence.mcp_server"],
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {tool.name for tool in tools.tools} == set(TOOLS)

    anyio.run(check)
