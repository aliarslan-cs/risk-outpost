"""Expose the independent intelligence providers through stdio MCP."""

import json
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any, TypeVar

import anyio
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool
from pydantic import Field, ValidationError

from riskoutpost.domain.models import AdvisoryEvidence, CacheMetadata, DependencyRecord, DomainModel
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.intelligence.cache import CachedResult, IntelligenceCache

T = TypeVar("T")
_CACHE_META = "riskoutpost_cache"
_ERROR_META = "riskoutpost_error"
server: Server = Server(
    "RiskOutpost Intelligence",
    instructions="Provider errors mean evidence is unavailable, not a negative finding.",
)


class OSVDependency(DependencyRecord):
    """Bound the package details accepted by the OSV MCP tool."""

    name: str = Field(min_length=1, max_length=256)
    ecosystem: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=256)


class OSVInput(DomainModel):
    """Accept a single dependency for an OSV lookup."""

    dependency: OSVDependency


class CVEInput(DomainModel):
    """Accept a bounded uppercase CVE identifier."""

    cve_id: Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$", max_length=64)]


class OSVResult(DomainModel):
    """Return all OSV advisories, including an explicit empty list."""

    advisories: list[AdvisoryEvidence]


@server.list_tools()
async def list_tools() -> list[Tool]:
    """List only the four supported intelligence tools and their schemas."""
    return [
        Tool(
            name="query_osv",
            description="Look up OSV advisories for one dependency.",
            inputSchema=OSVInput.model_json_schema(),
            outputSchema=OSVResult.model_json_schema(),
        ),
        Tool(
            name="get_nvd_cvss",
            description="Look up NVD CVSS metadata for one CVE.",
            inputSchema=CVEInput.model_json_schema(),
            outputSchema=nvd.NVDResult.model_json_schema(),
        ),
        Tool(
            name="get_epss_score",
            description="Look up FIRST EPSS data for one CVE.",
            inputSchema=CVEInput.model_json_schema(),
            outputSchema=epss.EPSSResult.model_json_schema(),
        ),
        Tool(
            name="get_kev_status",
            description="Check one CVE against a fresh CISA KEV catalog.",
            inputSchema=CVEInput.model_json_schema(),
            outputSchema=kev.KEVResult.model_json_schema(),
        ),
    ]


async def _call_provider(fetch: Callable[[], T]) -> T:
    """Run blocking provider work off the event loop and protect configuration errors."""
    try:
        return await anyio.to_thread.run_sync(fetch)
    except ValidationError as exc:
        raise RuntimeError("Invalid server configuration or provider evidence") from exc


@lru_cache(maxsize=1)
def get_intelligence_cache() -> IntelligenceCache:
    """Provide one bounded intelligence cache per server process."""
    return IntelligenceCache()


def _cached_response(
    payload: dict[str, Any],
    result: CachedResult[Any],
    ttl_seconds: int,
    *,
    provider_expires_at: datetime | None = None,
) -> CallToolResult:
    """Attach cache provenance without changing the structured tool output."""
    metadata = CacheMetadata(
        retrieved_at=result.retrieved_at,
        age_seconds=result.age_seconds,
        cache_hit=result.cache_hit,
        ttl_seconds=ttl_seconds,
        provider_expires_at=provider_expires_at,
    )
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload, indent=2))],
        structuredContent=payload,
        _meta={_CACHE_META: metadata.model_dump(mode="json")},
    )


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> CallToolResult:
    """Dispatch validated requests through the cache, preserving retrieval metadata."""
    cache = get_intelligence_cache()
    try:
        if name == "query_osv":
            dependency = OSVInput.model_validate(arguments).dependency
            osv_result = await _call_provider(lambda: cache.query_advisories(dependency))
            return _cached_response(
                OSVResult(advisories=osv_result.value).model_dump(mode="json"),
                osv_result,
                cache.ttl_seconds,
            )
        if name not in {"get_nvd_cvss", "get_epss_score", "get_kev_status"}:
            raise ValueError(f"Unknown intelligence tool: {name}")
        cve_id = CVEInput.model_validate(arguments).cve_id
        if name == "get_nvd_cvss":
            nvd_result = await _call_provider(lambda: cache.get_cvss(cve_id))
            return _cached_response(
                nvd_result.value.model_dump(mode="json"), nvd_result, cache.ttl_seconds
            )
        if name == "get_epss_score":
            epss_result = await _call_provider(lambda: cache.get_score(cve_id))
            return _cached_response(
                epss_result.value.model_dump(mode="json"), epss_result, cache.ttl_seconds
            )
        kev_result = await _call_provider(lambda: cache.get_kev(cve_id))
        return _cached_response(
            kev_result.value.model_dump(mode="json"),
            kev_result,
            cache.ttl_seconds,
            provider_expires_at=kev_result.value.catalog_released_at + timedelta(days=30),
        )
    except (osv.OSVError, nvd.NVDError, epss.EPSSError, kev.KEVError) as exc:
        code = type(exc).__name__
        message = (
            "NVD rate limit exceeded"
            if isinstance(exc, nvd.NVDRateLimitError)
            else ("Intelligence provider retrieval failed")
        )
        return CallToolResult(
            content=[TextContent(type="text", text=message)],
            isError=True,
            _meta={_ERROR_META: code},
        )


async def _serve() -> None:
    """Serve MCP over the local process's standard input and output."""
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main() -> None:
    """Run only the local stdio transport."""
    anyio.run(_serve)


if __name__ == "__main__":
    main()
