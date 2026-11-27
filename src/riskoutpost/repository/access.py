"""Restrict repository inspection to a trusted checkout and immutable commit."""

import json
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, McpError
from mcp.types import BlobResourceContents
from pydantic import BaseModel, ConfigDict, ValidationError

_MAX_OUTPUT = 1024 * 1024
_TIMEOUT = 15
_GITHUB_TOOLS = {"get_file_contents", "get_commit"}


class RepositoryAccessError(RuntimeError):
    """Report denied, incomplete, or unavailable repository inspection."""


@dataclass(frozen=True)
class RepositoryScope:
    """Bind inspection to a trusted workspace, GitHub repository, and commit."""

    root: Path
    owner: str
    repository: str
    commit: str

    def __post_init__(self) -> None:
        """Validate immutable scope before it can reach either backend."""
        if not self.root.is_absolute() or not self.root.is_dir():
            raise ValueError("repository root must be an existing absolute directory")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", self.owner):
            raise ValueError("invalid GitHub owner")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", self.repository):
            raise ValueError("invalid GitHub repository")
        if self.repository in {".", ".."}:
            raise ValueError("invalid GitHub repository")
        if not re.fullmatch(r"[0-9a-f]{40}", self.commit):
            raise ValueError("commit must be a full lowercase GitHub SHA-1")


class RepositoryOutput(BaseModel):
    """Preserve repository text exactly while rejecting unknown fields."""

    model_config = ConfigDict(extra="forbid")


class RepositoryFile(RepositoryOutput):
    """Return UTF-8 content and its immutable repository commit."""

    path: str
    commit: str
    content: str


class DirectoryEntry(RepositoryOutput):
    """Describe a single item in a committed Git tree."""

    name: str
    kind: str


class RepositoryDirectory(RepositoryOutput):
    """Return entries from one committed directory."""

    path: str
    commit: str
    entries: list[DirectoryEntry]


class GitHubResponse(RepositoryOutput):
    """Preserve the scoped GitHub MCP server's structured and text output."""

    content: list[dict[str, Any]]
    structured_content: dict[str, Any] | None = None


def _validate_path(path: str, *, allow_root: bool = False) -> str:
    """Reject absolute, ambiguous, or repository-metadata paths."""
    if allow_root and path == "":
        return path
    parts = path.split("/")
    if (
        len(path) > 1024
        or not path
        or any(part in {"", ".", ".."} or part.casefold() == ".git" for part in parts)
        or any(character in path for character in ("\\", ":", "%"))
        or any(ord(character) < 32 or ord(character) == 127 for character in path)
    ):
        raise ValueError("path must be a safe repository-relative path")
    return path


def _git_environment() -> dict[str, str]:
    """Remove inherited Git overrides and disable optional repository writes."""
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "HOME", "USERPROFILE", "TMP", "TEMP"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }
    )
    return env


async def _git(root: Path, *arguments: str, limit: int = _MAX_OUTPUT) -> bytes:
    """Run a bounded read-only Git command without shell interpretation."""
    command = ["git", "--no-optional-locks", "--literal-pathspecs", "-C", str(root), *arguments]
    try:
        process = await anyio.open_process(
            command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_environment()
        )
    except OSError as exc:
        raise RepositoryAccessError("Unable to start Git") from exc
    try:
        with anyio.fail_after(_TIMEOUT):
            output = bytearray()
            assert process.stdout is not None
            while True:
                try:
                    chunk = await process.stdout.receive(min(65536, limit + 1 - len(output)))
                except anyio.EndOfStream:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise RepositoryAccessError("Git output exceeds the size limit")
            if await process.wait() != 0:
                raise RepositoryAccessError("Git repository lookup failed")
            return bytes(output)
    except TimeoutError as exc:
        raise RepositoryAccessError("Git repository lookup timed out") from exc
    finally:
        with anyio.CancelScope(shield=True):
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            await process.aclose()


class RepositoryAccess:
    """Read local Git objects and call a scoped GitHub MCP session."""

    def __init__(self, scope: RepositoryScope, github: ClientSession) -> None:
        """Bind all subsequent operations to the trusted scope."""
        self._scope = scope
        self._github = github

    async def verify(self) -> None:
        """Verify the checkout and the upstream server's exact tool allowlist."""
        root = (await _git(self._scope.root, "rev-parse", "--show-toplevel", limit=4096)).rstrip(
            b"\r\n"
        )
        try:
            actual_root = Path(os.fsdecode(root)).resolve(strict=True)
        except OSError as exc:
            raise RepositoryAccessError("Invalid Git checkout root") from exc
        if actual_root != self._scope.root.resolve(strict=True):
            raise RepositoryAccessError("Authorized workspace must be the Git checkout root")
        head = (await _git(self._scope.root, "rev-parse", "--verify", "HEAD", limit=128)).strip()
        if head != self._scope.commit.encode("ascii"):
            raise RepositoryAccessError("Checked-out commit does not match the authorized commit")
        try:
            with anyio.fail_after(_TIMEOUT):
                tools = await self._github.list_tools()
        except (
            McpError,
            OSError,
            TimeoutError,
            ValidationError,
            anyio.BrokenResourceError,
            anyio.ClosedResourceError,
        ) as exc:
            raise RepositoryAccessError("GitHub MCP capability lookup failed") from exc
        if (
            tools.nextCursor
            or len(tools.tools) != 2
            or {t.name for t in tools.tools} != _GITHUB_TOOLS
        ):
            raise RepositoryAccessError("GitHub MCP server exposes an unexpected tool set")
        for tool in tools.tools:
            required = {"owner", "repo", "sha"}
            if tool.name == "get_file_contents":
                required.add("path")
            else:
                required.add("detail")
            properties = tool.inputSchema.get("properties")
            detail = properties.get("detail") if isinstance(properties, dict) else None
            enum = detail.get("enum") if isinstance(detail, dict) else None
            if (
                tool.inputSchema.get("type") != "object"
                or not isinstance(properties, dict)
                or any(
                    not isinstance(properties.get(key), dict)
                    or properties[key].get("type") != "string"
                    for key in required
                )
                or tool.annotations is None
                or tool.annotations.readOnlyHint is not True
                or (
                    tool.name == "get_commit" and (not isinstance(enum, list) or "none" not in enum)
                )
            ):
                raise RepositoryAccessError("GitHub MCP server has incompatible tool capabilities")

    async def read_local_file(self, path: str) -> RepositoryFile:
        """Read a regular UTF-8 file from the authorized Git commit."""
        path = _validate_path(path)
        output = await _git(self._scope.root, "ls-tree", "-z", self._scope.commit, "--", path)
        entries = _parse_tree(output)
        if len(entries) != 1 or entries[0][2] != path or entries[0][0] not in {"100644", "100755"}:
            raise RepositoryAccessError("Path is not a regular file in the authorized commit")
        data = await _git(self._scope.root, "cat-file", "blob", entries[0][1])
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RepositoryAccessError("File is not UTF-8 text") from exc
        if "\0" in text:
            raise RepositoryAccessError("File is not UTF-8 text")
        return RepositoryFile(path=path, commit=self._scope.commit, content=text)

    async def list_local_directory(self, path: str = "") -> RepositoryDirectory:
        """List a directory from the authorized Git commit without following symlinks."""
        path = _validate_path(path, allow_root=True)
        tree = f"{self._scope.commit}:{path}" if path else self._scope.commit
        output = await _git(self._scope.root, "ls-tree", "-z", tree)
        entries = []
        for mode, _, name in _parse_tree(output):
            kind = {
                "040000": "directory",
                "100644": "file",
                "100755": "file",
                "120000": "symlink",
                "160000": "submodule",
            }.get(mode)
            if kind is None:
                raise RepositoryAccessError("Unsupported Git tree entry")
            entries.append(DirectoryEntry(name=name, kind=kind))
        return RepositoryDirectory(path=path, commit=self._scope.commit, entries=entries)

    async def read_remote_file(self, path: str) -> GitHubResponse:
        """Read a GitHub path using the fixed repository and commit."""
        path = _validate_path(path)
        return await self._call_github("get_file_contents", {"path": path})

    async def get_remote_commit(self) -> GitHubResponse:
        """Read metadata for the authorized GitHub commit."""
        return await self._call_github("get_commit", {"detail": "none"})

    async def _call_github(self, tool: str, extra: dict[str, Any]) -> GitHubResponse:
        """Call an allowlisted GitHub tool with a fixed scope and bounded result."""
        arguments = {
            **extra,
            "owner": self._scope.owner,
            "repo": self._scope.repository,
            "sha": self._scope.commit,
        }
        try:
            result = await self._github.call_tool(
                tool, arguments, read_timeout_seconds=timedelta(seconds=_TIMEOUT)
            )
        except (
            McpError,
            OSError,
            TimeoutError,
            anyio.BrokenResourceError,
            anyio.ClosedResourceError,
            anyio.EndOfStream,
            ValidationError,
        ) as exc:
            raise RepositoryAccessError("GitHub MCP lookup unavailable or denied") from exc
        if result.isError:
            raise RepositoryAccessError("GitHub MCP lookup failed or access was denied")
        if not result.content or any(
            item.type not in {"text", "resource"} for item in result.content
        ):
            raise RepositoryAccessError("GitHub MCP result is incomplete or unsupported")
        for item in result.content:
            if item.type == "resource" and isinstance(item.resource, BlobResourceContents):
                raise RepositoryAccessError("GitHub MCP returned unsupported binary content")
        content = [item.model_dump(mode="json") for item in result.content]
        payload = GitHubResponse(content=content, structured_content=result.structuredContent)
        if len(payload.model_dump_json().encode("utf-8")) > _MAX_OUTPUT:
            raise RepositoryAccessError("GitHub MCP result exceeds the size limit")
        if tool == "get_commit":
            try:
                commit = (
                    json.loads(result.content[0].text) if result.content[0].type == "text" else None
                )
            except json.JSONDecodeError as exc:
                raise RepositoryAccessError("GitHub MCP returned invalid commit metadata") from exc
            if not isinstance(commit, dict) or commit.get("sha") != self._scope.commit:
                raise RepositoryAccessError("GitHub MCP returned invalid commit metadata")
        elif not any(item.type == "resource" for item in result.content):
            # A missing path can produce a successful fuzzy-match message upstream.
            try:
                directory = (
                    json.loads(result.content[0].text) if result.content[0].type == "text" else None
                )
            except json.JSONDecodeError as exc:
                raise RepositoryAccessError("GitHub MCP did not return the requested path") from exc
            if not isinstance(directory, list) or not all(
                isinstance(item, dict) for item in directory
            ):
                raise RepositoryAccessError("GitHub MCP did not return the requested path")
            if len(directory) >= 1000:
                raise RepositoryAccessError("GitHub directory listing may be truncated")
            for entry in directory:
                name = entry.get("name")
                if (
                    not isinstance(name, str)
                    or not name
                    or "/" in name
                    or entry.get("path") != f"{extra['path']}/{name}"
                    or entry.get("type") not in {"file", "dir", "symlink", "submodule"}
                ):
                    raise RepositoryAccessError("GitHub MCP returned invalid directory metadata")
        return payload


def _parse_tree(output: bytes) -> list[tuple[str, str, str]]:
    """Parse bounded, NUL-delimited Git tree entries."""
    if output and not output.endswith(b"\0"):
        raise RepositoryAccessError("Invalid Git tree output")
    entries = []
    try:
        for record in output.split(b"\0"):
            if not record:
                continue
            metadata, name = record.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            expected_kind = {
                "040000": "tree",
                "100644": "blob",
                "100755": "blob",
                "120000": "blob",
                "160000": "commit",
            }.get(mode)
            if kind != expected_kind or not re.fullmatch(
                r"(?:[0-9a-f]{40}|[0-9a-f]{64})", object_id
            ):
                raise RepositoryAccessError("Invalid Git tree entry")
            entries.append((mode, object_id, name.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RepositoryAccessError("Invalid Git tree output") from exc
    return entries
