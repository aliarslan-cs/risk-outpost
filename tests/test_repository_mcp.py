"""Tests for fixed-scope, read-only repository inspection."""

import json
import subprocess
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import McpError
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import (
    CallToolResult,
    EmbeddedResource,
    ListToolsResult,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)

from riskoutpost.repository.access import RepositoryAccess, RepositoryAccessError, RepositoryScope
from riskoutpost.repository.mcp_server import create_server


def git(root: Path, *args: str, data: bytes | None = None) -> str:
    """Run Git to construct and inspect a disposable test checkout."""
    return (
        subprocess.run(
            ["git", "-C", str(root), *args],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        .stdout.decode("utf-8")
        .strip()
    )


@pytest.fixture
def scope(tmp_path: Path) -> RepositoryScope:
    """Create a commit with text, large content, and a Git symlink."""
    git(tmp_path, "init")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder" / " spaced.txt").write_bytes(b"  text\n\n")
    (tmp_path / "large.txt").write_bytes(b"x" * (1024 * 1024 + 1))
    (tmp_path / "binary.txt").write_bytes(b"a\x00b")
    git(tmp_path, "add", ".")
    oid = git(tmp_path, "hash-object", "-w", "--stdin", data=b"folder/ spaced.txt")
    git(tmp_path, "update-index", "--add", "--cacheinfo", f"120000,{oid},link")
    git(tmp_path, "commit", "-m", "fixture")
    return RepositoryScope(tmp_path, "example", "repo", git(tmp_path, "rev-parse", "HEAD"))


def upstream_tools() -> list[Tool]:
    """Construct the pinned server's minimal required capabilities."""
    shared = {key: {"type": "string"} for key in ("owner", "repo", "sha")}
    return [
        Tool(
            name="get_file_contents",
            inputSchema={"type": "object", "properties": {**shared, "path": {"type": "string"}}},
            annotations=ToolAnnotations(readOnlyHint=True),
        ),
        Tool(
            name="get_commit",
            inputSchema={
                "type": "object",
                "properties": {**shared, "detail": {"type": "string", "enum": ["none"]}},
            },
            annotations=ToolAnnotations(readOnlyHint=True),
        ),
    ]


class FakeGitHub:
    """Record scoped calls and simulate upstream responses."""

    def __init__(self) -> None:
        """Initialize an allowlisted server and a successful text response."""
        self.tools = ListToolsResult(tools=upstream_tools())
        self.result = CallToolResult(
            content=[
                EmbeddedResource(
                    type="resource",
                    resource=TextResourceContents(uri="repo://file", text="  content\n"),
                )
            ]
        )
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> ListToolsResult:
        """Return the configured upstream capabilities."""
        return self.tools

    async def call_tool(
        self, name: str, arguments: dict[str, Any], **kwargs: Any
    ) -> CallToolResult:
        """Record the exact request and return the configured response."""
        self.calls.append((name, arguments))
        return self.result


def test_scoped_local_reads_and_no_writes(scope: RepositoryScope) -> None:
    """Return exact committed text and tree entries without changing the checkout."""
    github = FakeGitHub()
    access = RepositoryAccess(scope, github)  # type: ignore[arg-type]
    original = git(scope.root, "rev-parse", f"{scope.commit}:folder/ spaced.txt")
    replacement = git(scope.root, "hash-object", "-w", "--stdin", data=b"replacement")
    git(scope.root, "replace", original, replacement)
    (scope.root / "folder" / " spaced.txt").write_text("uncommitted", encoding="utf-8")
    before = git(scope.root, "status", "--porcelain")

    async def check() -> None:
        """Exercise the repository tools through an MCP client."""
        await access.verify()
        async with create_connected_server_and_client_session(create_server(access)) as session:
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == {
                "read_local_file",
                "list_local_directory",
                "read_remote_path",
                "get_remote_commit",
            }
            with pytest.raises(McpError, match="Method not found"):
                await session.list_resources()
            result = await session.call_tool("read_local_file", {"path": "folder/ spaced.txt"})
            assert not result.isError
            assert result.structuredContent == {
                "path": "folder/ spaced.txt",
                "commit": scope.commit,
                "content": "  text\n\n",
            }
            listing = await session.call_tool("list_local_directory", {"path": "folder"})
            assert listing.structuredContent["entries"] == [{"name": " spaced.txt", "kind": "file"}]
            assert (await session.call_tool("read_local_file", {"path": "link"})).isError
            assert (await session.call_tool("read_local_file", {"path": "binary.txt"})).isError
            assert (await session.call_tool("read_local_file", {"path": "large.txt"})).isError
            assert (await session.call_tool("write_file", {})).isError
            assert (await session.call_tool("get_remote_commit", {"sha": "other"})).isError

    anyio.run(check)
    assert git(scope.root, "status", "--porcelain") == before
    assert git(scope.root, "rev-parse", "HEAD") == scope.commit


@pytest.mark.parametrize(
    "path", ["../secret", "/etc/passwd", ".git/config", "folder\\file", "a/%2e%2e/b", "a//b"]
)
def test_paths_cannot_escape_scope(scope: RepositoryScope, path: str) -> None:
    """Reject ambiguous and escaping paths on both backends."""
    access = RepositoryAccess(scope, FakeGitHub())  # type: ignore[arg-type]

    async def check() -> None:
        """Verify both local and remote path validation."""
        with pytest.raises(ValueError):
            await access.read_local_file(path)
        with pytest.raises(ValueError):
            await access.read_remote_file(path)

    anyio.run(check)


def test_checkout_and_upstream_validation(scope: RepositoryScope) -> None:
    """Reject mismatched checkouts, paginated lists, and unsafe upstream capabilities."""

    async def check() -> None:
        """Run each startup authorization and capability check."""
        github = FakeGitHub()
        wrong = RepositoryScope(scope.root, scope.owner, scope.repository, "0" * 40)
        with pytest.raises(RepositoryAccessError, match="commit"):
            await RepositoryAccess(wrong, github).verify()  # type: ignore[arg-type]
        nested = RepositoryScope(scope.root / "folder", scope.owner, scope.repository, scope.commit)
        with pytest.raises(RepositoryAccessError, match="checkout root"):
            await RepositoryAccess(nested, github).verify()  # type: ignore[arg-type]
        access = RepositoryAccess(scope, github)  # type: ignore[arg-type]
        github.tools.nextCursor = "next"
        with pytest.raises(RepositoryAccessError, match="tool set"):
            await access.verify()
        github.tools.nextCursor = None
        github.tools.tools[0].inputSchema["properties"].pop("sha")
        with pytest.raises(RepositoryAccessError, match="capabilities"):
            await access.verify()
        github.tools = ListToolsResult(
            tools=upstream_tools() + [Tool(name="write_file", inputSchema={})]
        )
        with pytest.raises(RepositoryAccessError, match="tool set"):
            await access.verify()

    anyio.run(check)


def test_remote_scope_and_errors(scope: RepositoryScope) -> None:
    """Fix GitHub arguments and surface denied, malformed, and oversized responses."""
    github = FakeGitHub()
    access = RepositoryAccess(scope, github)  # type: ignore[arg-type]

    async def check() -> None:
        """Check both remote tools and failure handling."""
        await access.read_remote_file("folder/file.txt")
        listing = '[{"name":"file","path":"folder/file","type":"file"}]'
        github.result = CallToolResult(content=[TextContent(type="text", text=listing)])
        assert (await access.read_remote_file("folder")).content[0]["text"] == listing
        github.result = CallToolResult(
            content=[TextContent(type="text", text=json.dumps({"sha": scope.commit}))],
        )
        await access.get_remote_commit()
        assert github.calls == [
            (
                "get_file_contents",
                {
                    "path": "folder/file.txt",
                    "owner": "example",
                    "repo": "repo",
                    "sha": scope.commit,
                },
            ),
            (
                "get_file_contents",
                {"path": "folder", "owner": "example", "repo": "repo", "sha": scope.commit},
            ),
            (
                "get_commit",
                {"detail": "none", "owner": "example", "repo": "repo", "sha": scope.commit},
            ),
        ]
        await access._call_github("get_commit", {"owner": "other", "sha": "bad"})
        assert github.calls[-1][1]["owner"] == "example"
        assert github.calls[-1][1]["sha"] == scope.commit
        github.result = CallToolResult(
            isError=True, content=[TextContent(type="text", text="secret upstream error")]
        )
        with pytest.raises(RepositoryAccessError, match="denied") as error:
            await access.get_remote_commit()
        assert "secret" not in str(error.value)
        github.result = CallToolResult(content=[])
        with pytest.raises(RepositoryAccessError, match="incomplete"):
            await access.get_remote_commit()
        github.result = CallToolResult(content=[TextContent(type="text", text="x" * (1024 * 1024))])
        with pytest.raises(RepositoryAccessError, match="size limit"):
            await access.get_remote_commit()
        github.result = CallToolResult(content=[TextContent(type="text", text="fuzzy matches")])
        with pytest.raises(RepositoryAccessError, match="requested path"):
            await access.read_remote_file("missing")
        with pytest.raises(RepositoryAccessError, match="commit metadata"):
            await access.get_remote_commit()
        github.result = CallToolResult(
            content=[TextContent(type="text", text=json.dumps([{}] * 1000))]
        )
        with pytest.raises(RepositoryAccessError, match="truncated"):
            await access.read_remote_file("folder")

    anyio.run(check)


def test_remote_mcp_preserves_embedded_text_and_rejects_bad_scope(scope: RepositoryScope) -> None:
    """Keep embedded file content and prevent agents from changing remote scope."""
    github = FakeGitHub()
    access = RepositoryAccess(scope, github)  # type: ignore[arg-type]

    async def check() -> None:
        """Call the remote tool over the agent-facing transport."""
        async with create_connected_server_and_client_session(create_server(access)) as session:
            response = await session.call_tool("read_remote_path", {"path": "folder/file"})
            assert not response.isError
            assert response.structuredContent["content"][0]["resource"]["text"] == "  content\n"
            denied = await session.call_tool(
                "read_remote_path", {"path": "folder/file", "repo": "other"}
            )
            assert denied.isError
            assert len(github.calls) == 1

    anyio.run(check)


def test_git_environment_excludes_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep server credentials and inherited Git overrides out of Git subprocesses."""
    from riskoutpost.repository.access import _git_environment

    monkeypatch.setenv("RISKOUTPOST_GITHUB_TOKEN", "secret")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    environment = _git_environment()
    assert "RISKOUTPOST_GITHUB_TOKEN" not in environment
    assert "GIT_CONFIG_COUNT" not in environment


def test_remote_timeout_is_sanitized(scope: RepositoryScope) -> None:
    """Report transport timeouts without exposing upstream details."""

    class TimedOutGitHub(FakeGitHub):
        """Simulate a GitHub MCP request timeout."""

        async def call_tool(
            self, name: str, arguments: dict[str, Any], **kwargs: Any
        ) -> CallToolResult:
            """Raise an upstream timeout containing a sensitive detail."""
            raise TimeoutError("secret upstream detail")

    async def check() -> None:
        """Ensure timeout messages are explicit and sanitized."""
        access = RepositoryAccess(scope, TimedOutGitHub())  # type: ignore[arg-type]
        with pytest.raises(RepositoryAccessError, match="unavailable") as error:
            await access.get_remote_commit()
        assert "secret" not in str(error.value)

    anyio.run(check)
