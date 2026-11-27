"""Expose the independent intelligence providers through stdio MCP."""

from collections.abc import Callable
from typing import Annotated, Any, TypeVar

import anyio
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool
from pydantic import Field, ValidationError

from riskoutpost.domain.models import AdvisoryEvidence, DependencyRecord, DomainModel
from riskoutpost.intelligence import epss, kev, nvd, osv

T = TypeVar("T")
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


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a validated MCP request to its independent provider."""
    if name == "query_osv":
        dependency = OSVInput.model_validate(arguments).dependency
        result = await _call_provider(lambda: osv.query_advisories(dependency))
        return OSVResult(advisories=result).model_dump(mode="json")
    if name not in {"get_nvd_cvss", "get_epss_score", "get_kev_status"}:
        raise ValueError(f"Unknown intelligence tool: {name}")
    cve_id = CVEInput.model_validate(arguments).cve_id
    if name == "get_nvd_cvss":
        return (await _call_provider(lambda: nvd.get_cvss(cve_id))).model_dump(mode="json")
    if name == "get_epss_score":
        return (await _call_provider(lambda: epss.get_score(cve_id))).model_dump(mode="json")
    return (await _call_provider(lambda: kev.get_kev(cve_id))).model_dump(mode="json")


async def _serve() -> None:
    """Serve MCP over the local process's standard input and output."""
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main() -> None:
    """Run only the local stdio transport."""
    anyio.run(_serve)


if __name__ == "__main__":
    main()
