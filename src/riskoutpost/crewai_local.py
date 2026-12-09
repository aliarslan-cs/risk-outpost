"""Provide bounded local tools and a CLI evidence workflow for CrewAI."""

import json
import threading
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

from crewai.events.event_bus import crewai_event_bus
from crewai.llms.base_llm import BaseLLM
from crewai.tools import BaseTool
from pydantic import PrivateAttr

from riskoutpost.analysis.git_access import _git, _GitError
from riskoutpost.crewai_ci import CrewAICIEvidenceWorkflow
from riskoutpost.crewai_tools import MCPToolError
from riskoutpost.crewai_workflow import WorkflowError, investigate
from riskoutpost.domain.ci import CIEvidence
from riskoutpost.domain.models import AdvisoryEvidence, CacheMetadata, DependencyRecord
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.intelligence.cache import CachedResult, IntelligenceCache
from riskoutpost.intelligence.mcp_server import CVEInput, OSVInput, OSVResult
from riskoutpost.repository.access import _validate_path
from riskoutpost.repository.mcp_server import DirectoryInput, PathInput

_MAX_FILE = 64 * 1024
_MIN_CALLS = 500


class LocalAgentTools:
    """Bind the crew's direct tools to one inventory and repository."""

    def __init__(
        self,
        repository: Path,
        commit: str | None,
        dependencies: list[DependencyRecord],
        cache: IntelligenceCache,
        *,
        allow_repository_content: bool,
    ) -> None:
        """Set the fixed scope and shared tool-call budget."""
        self._repository = repository
        self._commit = commit
        self._dependencies = {item.model_dump_json() for item in dependencies}
        self._cache = cache
        self._allow_repository_content = allow_repository_content
        self._remaining = max(_MIN_CALLS, len(dependencies) * 2 + 200)
        self._lock = threading.Lock()

    def tools(self) -> list[BaseTool]:
        """Expose only the configured intelligence and read-only repository tools."""
        specs = [
            ("query_osv", OSVInput, "Find OSV advisories for an inventoried dependency."),
            ("get_nvd_cvss", CVEInput, "Find NVD severity evidence for a CVE."),
            ("get_epss_score", CVEInput, "Find FIRST EPSS evidence for a CVE."),
            ("get_kev_status", CVEInput, "Check the CISA KEV catalog for a CVE."),
        ]
        if self._allow_repository_content:
            specs.extend(
                [
                    ("read_local_file", PathInput, "Read a repository-relative Python file."),
                    ("list_local_directory", DirectoryInput, "List a repository directory."),
                ]
            )
        return [
            LocalAgentTool(gateway=self, name=name, args_schema=schema, description=description)
            for name, schema, description in specs
        ]

    def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, CacheMetadata | None]:
        """Execute a scoped tool and return its evidence and cache provenance."""
        with self._lock:
            if self._remaining <= 0:
                raise MCPToolError("Tool call budget exhausted")
            self._remaining -= 1
        cached: (
            CachedResult[list[AdvisoryEvidence]]
            | CachedResult[nvd.NVDResult]
            | CachedResult[epss.EPSSResult]
            | CachedResult[kev.KEVResult]
        )
        try:
            if name == "query_osv":
                dependency = OSVInput.model_validate(arguments).dependency
                if dependency.model_dump_json() not in self._dependencies:
                    raise MCPToolError("Dependency is not in the authorized inventory")
                cached = self._cache.query_advisories(dependency)
                payload = OSVResult(advisories=cached.value).model_dump(mode="json")
                expires = None
            elif name in {"get_nvd_cvss", "get_epss_score", "get_kev_status"}:
                cve = CVEInput.model_validate(arguments).cve_id
                if name == "get_nvd_cvss":
                    cached = self._cache.get_cvss(cve)
                elif name == "get_epss_score":
                    cached = self._cache.get_score(cve)
                else:
                    cached = self._cache.get_kev(cve)
                    expires = cached.value.catalog_released_at + timedelta(days=30)
                payload = cached.value.model_dump(mode="json")
                if name != "get_kev_status":
                    expires = None
            elif name == "read_local_file" and self._allow_repository_content:
                path = PathInput.model_validate(arguments).path
                return json.dumps(self._read_file(path)), None
            elif name == "list_local_directory" and self._allow_repository_content:
                path = DirectoryInput.model_validate(arguments).path
                return json.dumps(self._list_directory(path)), None
            else:
                raise MCPToolError("Tool is not allowed")
        except (osv.OSVError, nvd.NVDError, epss.EPSSError, kev.KEVError) as exc:
            raise MCPToolError(
                f"Intelligence provider retrieval failed ({type(exc).__name__})"
            ) from exc
        metadata = CacheMetadata(
            retrieved_at=cached.retrieved_at,
            age_seconds=cached.age_seconds,
            cache_hit=cached.cache_hit,
            ttl_seconds=self._cache.ttl_seconds,
            provider_expires_at=expires,
        )
        output = json.dumps(payload)
        if len(output.encode("utf-8")) > 1024 * 1024:
            raise MCPToolError("Tool output exceeds the size limit")
        return output, metadata

    def _read_file(self, path: str) -> dict[str, Any]:
        """Read a bounded Python file without escaping the authorized repository."""
        _validate_path(path)
        if any(part.startswith(".") for part in path.split("/")) or not path.endswith(".py"):
            raise MCPToolError("Only non-hidden Python files may be read")
        try:
            if self._commit:
                # Reject symlinks and other non-regular objects in the selected commit.
                entry = _git(self._repository, "ls-tree", self._commit, "--", path, limit=4096)
                if not entry.startswith((b"100644 blob ", b"100755 blob ")):
                    raise MCPToolError("Repository file is not a regular committed file")
                content = _git(self._repository, "show", f"{self._commit}:{path}", limit=_MAX_FILE)
            else:
                current = self._repository
                for part in path.split("/"):
                    current = current / part
                    if current.is_symlink():
                        raise MCPToolError("Repository symlinks are not allowed")
                if not current.resolve(strict=True).is_relative_to(self._repository):
                    raise MCPToolError("Repository path is outside the authorized scope")
                with current.open("rb") as stream:
                    content = stream.read(_MAX_FILE + 1)
                if len(content) > _MAX_FILE:
                    raise MCPToolError("Repository file exceeds the size limit")
            return {"path": path, "commit": self._commit, "content": content.decode("utf-8")}
        except (_GitError, OSError, UnicodeError) as exc:
            raise MCPToolError("Repository file could not be read") from exc

    def _list_directory(self, path: str) -> dict[str, Any]:
        """List bounded non-hidden directories and Python files within the scope."""
        _validate_path(path, allow_root=True)
        if any(part.startswith(".") for part in path.split("/") if part):
            raise MCPToolError("Hidden directories are not allowed")
        try:
            if self._commit:
                tree = f"{self._commit}:{path}" if path else self._commit
                data = _git(self._repository, "ls-tree", "-z", tree, limit=_MAX_FILE)
                entries = []
                for record in data.split(b"\0"):
                    if not record:
                        continue
                    metadata, raw_name = record.split(b"\t", 1)
                    mode, kind, _ = metadata.decode("ascii").split(" ")
                    name = raw_name.decode("utf-8")
                    if not name.startswith(".") and (
                        kind == "tree" or (mode in {"100644", "100755"} and name.endswith(".py"))
                    ):
                        entries.append({"name": name, "kind": kind})
            else:
                current = self._repository
                for part in filter(None, path.split("/")):
                    current = current / part
                    if current.is_symlink():
                        raise MCPToolError("Repository symlinks are not allowed")
                if not current.resolve(strict=True).is_relative_to(self._repository):
                    raise MCPToolError("Repository path is outside the authorized scope")
                entries = []
                for index, item in enumerate(current.iterdir()):
                    if index >= 1000:
                        raise MCPToolError("Repository directory exceeds the size limit")
                    if item.name.startswith(".") or item.is_symlink():
                        continue
                    if item.is_dir() or (item.is_file() and item.suffix == ".py"):
                        entries.append(
                            {"name": item.name, "kind": "tree" if item.is_dir() else "blob"}
                        )
            return {
                "path": path,
                "commit": self._commit,
                "entries": sorted(entries, key=lambda x: x["name"]),
            }
        except (_GitError, OSError, UnicodeError, ValueError) as exc:
            raise MCPToolError("Repository directory could not be listed") from exc


class LocalAgentTool(BaseTool):
    """Expose one fixed-scope local capability to a CrewAI agent."""

    _gateway: LocalAgentTools = PrivateAttr()

    def __init__(self, *, gateway: LocalAgentTools, **data: Any) -> None:
        """Bind the tool to its host-owned gateway."""
        super().__init__(**data)
        self._gateway = gateway

    def _run(self, **kwargs: Any) -> str:
        """Execute the validated tool request."""
        return self.call_with_metadata(kwargs)[0]

    def call_with_metadata(self, arguments: dict[str, Any]) -> tuple[str, CacheMetadata | None]:
        """Return evidence with host-only cache metadata."""
        return self._gateway.call(self.name, arguments)


class LocalCrewAICIEvidenceWorkflow:
    """Run the crew against the CLI's already-resolved dependency inventory."""

    def __init__(
        self,
        repository: Path,
        commit: str | None,
        manifest: str,
        dependencies: list[DependencyRecord],
        gateway: LocalAgentTools,
        llm: BaseLLM,
        *,
        mode: Literal["ci", "triage"] = "ci",
    ) -> None:
        """Bind the run to the CLI-selected repository, inventory, and model."""
        self._repository = repository
        self._commit = commit
        self._manifest = manifest
        self._dependencies = dependencies
        self._gateway = gateway
        self._llm = llm
        self._mode = mode

    def collect(self, repository: str, commit_sha: str | None) -> CIEvidence:
        """Investigate with CrewAI and convert independently observed evidence."""
        if repository != str(self._repository) or commit_sha != self._commit:
            raise ValueError("CI request differs from the authorized workflow scope")
        import sys

        with redirect_stdout(sys.stderr):
            result = investigate(
                mode=self._mode,
                snapshot_root=self._repository,
                manifest=self._manifest,
                gateway=self._gateway,
                llm=self._llm,
                dependencies=self._dependencies,
                verbose=True,
            )
            # CrewAI's event handlers can print after kickoff returns.
            if not crewai_event_bus.flush():
                raise WorkflowError("CrewAI event handlers did not finish before the timeout")
        return CrewAICIEvidenceWorkflow._convert(commit_sha, result, mode=self._mode)
