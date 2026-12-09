"""Prepare and apply one explicitly approved dependency declaration change."""

import difflib
import os
import stat
import tempfile
from collections.abc import MutableMapping, MutableSequence
from dataclasses import dataclass
from pathlib import Path

import tomlkit
from crewai import Agent, Crew, Task
from crewai.llms.base_llm import BaseLLM
from crewai.tools import BaseTool
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import PrivateAttr

from riskoutpost.analysis.python_inventory import InventoryError, _poetry_specifier
from riskoutpost.domain.models import DomainModel
from riskoutpost.remediation import RemediationProposal


class ReviewApplyError(ValueError):
    """Report a change that cannot be prepared or safely applied."""


@dataclass(frozen=True)
class ChangePreview:
    """Bind the approved diff to the exact original bytes and destination."""

    root: Path
    path: Path
    before: bytes
    after: bytes
    diff: str


def _pin(requirement: Requirement, proposal: RemediationProposal) -> str:
    if requirement.url or not requirement.specifier.contains(
        proposal.direct_dependency.version, prereleases=True
    ):
        raise ReviewApplyError("The declaration does not match the scanned version.")
    extras = f"[{','.join(sorted(requirement.extras))}]" if requirement.extras else ""
    marker = f"; {requirement.marker}" if requirement.marker else ""
    return f"{requirement.name}{extras}=={proposal.target_version}{marker}"


def _requirements(content: str, proposal: RemediationProposal) -> str:
    if any(line.rstrip().endswith("\\") for line in content.splitlines()):
        raise ReviewApplyError("Multiline requirements require manual review.")
    name = canonicalize_name(proposal.direct_dependency.name)
    matches = 0
    result: list[str] = []
    for line in content.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        expression, separator, comment = body.partition(" #")
        value = expression.strip()
        if not value or value.startswith(("#", "-")):
            result.append(line)
            continue
        try:
            requirement = Requirement(value)
        except InvalidRequirement as exc:
            raise ReviewApplyError("Unsupported requirement declaration.") from exc
        if canonicalize_name(requirement.name) == name:
            matches += 1
            indent = expression[: len(expression) - len(expression.lstrip())]
            result.append(indent + _pin(requirement, proposal) + separator + comment + newline)
        else:
            result.append(line)
    if matches != 1:
        raise ReviewApplyError("The dependency must have exactly one declaration in the file.")
    return "".join(result)


def _project(content: str, proposal: RemediationProposal) -> str:
    try:
        document = tomlkit.parse(content)
    except tomlkit.exceptions.ParseError as exc:
        raise ReviewApplyError("The project manifest is not valid TOML.") from exc
    name = canonicalize_name(proposal.direct_dependency.name)
    matches = 0

    def replace_list(values: object) -> None:
        nonlocal matches
        if not isinstance(values, MutableSequence):
            raise ReviewApplyError("Unsupported dependency array.")
        for index, value in enumerate(values):
            if not isinstance(value, str):
                raise ReviewApplyError("Unsupported dependency declaration.")
            try:
                requirement = Requirement(value)
            except InvalidRequirement as exc:
                raise ReviewApplyError("Unsupported dependency declaration.") from exc
            if canonicalize_name(requirement.name) == name:
                matches += 1
                values[index] = _pin(requirement, proposal)

    def replace_table(values: object) -> None:
        nonlocal matches
        if not isinstance(values, MutableMapping):
            raise ReviewApplyError("Unsupported Poetry dependency table.")
        for key, value in values.items():
            if canonicalize_name(key) != name:
                continue
            if not isinstance(value, str):
                raise ReviewApplyError("Complex Poetry declarations require manual review.")
            try:
                specifier = _poetry_specifier(value, "Poetry dependency")
            except InventoryError as exc:
                raise ReviewApplyError("Unsupported Poetry version constraint.") from exc
            if not specifier.contains(proposal.direct_dependency.version, prereleases=True):
                raise ReviewApplyError("The declaration does not match the scanned version.")
            matches += 1
            values[key] = proposal.target_version

    project = document.get("project")
    if project is not None:
        if not isinstance(project, MutableMapping):
            raise ReviewApplyError("Unsupported project table.")
        dynamic = project.get("dynamic", [])
        if not isinstance(dynamic, MutableSequence) or any(
            item in dynamic for item in ("dependencies", "optional-dependencies")
        ):
            raise ReviewApplyError("Dynamic dependencies require manual review.")
        replace_list(project.get("dependencies", []))
        optional = project.get("optional-dependencies", {})
        if not isinstance(optional, MutableMapping):
            raise ReviewApplyError("Unsupported optional dependencies.")
        for values in optional.values():
            replace_list(values)
    groups = document.get("dependency-groups", {})
    if not isinstance(groups, MutableMapping):
        raise ReviewApplyError("Unsupported dependency groups.")
    for values in groups.values():
        replace_list(values)
    tool = document.get("tool", {})
    if not isinstance(tool, MutableMapping):
        raise ReviewApplyError("Unsupported tool table.")
    uv = tool.get("uv", {})
    if not isinstance(uv, MutableMapping) or uv.get("sources"):
        raise ReviewApplyError("Custom dependency sources require manual review.")
    poetry = tool.get("poetry", {})
    if not isinstance(poetry, MutableMapping):
        raise ReviewApplyError("Unsupported Poetry table.")
    if poetry.get("source"):
        raise ReviewApplyError("Custom dependency sources require manual review.")
    replace_table(poetry.get("dependencies", {}))
    replace_table(poetry.get("dev-dependencies", {}))
    poetry_groups = poetry.get("group", {})
    if not isinstance(poetry_groups, MutableMapping):
        raise ReviewApplyError("Unsupported Poetry groups.")
    for group in poetry_groups.values():
        if not isinstance(group, MutableMapping):
            raise ReviewApplyError("Unsupported Poetry group.")
        replace_table(group.get("dependencies", {}))
    if matches != 1:
        raise ReviewApplyError("The dependency must have exactly one project declaration.")
    return tomlkit.dumps(document)


def prepare_change(root: Path, proposal: RemediationProposal) -> ChangePreview:
    """Prepare a bounded local diff without writing or invoking a model."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ReviewApplyError("The repository directory does not exist.")
    dependency = proposal.direct_dependency
    if not dependency.is_direct or dependency.ecosystem != "PyPI":
        raise ReviewApplyError("Only direct PyPI dependency declarations can be changed.")
    try:
        if Version(proposal.target_version) <= Version(dependency.version):
            raise ReviewApplyError("The proposed version must be newer.")
    except InvalidVersion as exc:
        raise ReviewApplyError("The proposal contains an invalid version.") from exc
    relative = Path(proposal.affected_manifests[0])
    if relative.is_absolute() or any(part in {"..", "."} for part in relative.parts):
        raise ReviewApplyError("The manifest must be a relative path inside the repository.")
    path = root / relative
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise ReviewApplyError("Symlinked manifest paths are not supported.")
    if not path.is_file() or not path.resolve().is_relative_to(root):
        raise ReviewApplyError("The manifest is not a regular file inside the repository.")
    if path.name != "pyproject.toml" and path.suffix.casefold() not in {".txt", ".in"}:
        raise ReviewApplyError("Only requirements files and pyproject.toml are supported.")
    if path.name == "pyproject.toml" and any(
        (path.parent / lock).exists() for lock in ("uv.lock", "poetry.lock", "Pipfile.lock")
    ):
        raise ReviewApplyError("A lockfile exists; update the manifest and lockfile manually.")
    before = path.read_bytes()
    if len(before) > 2 * 1024 * 1024:
        raise ReviewApplyError("The manifest exceeds the 2 MiB limit.")
    try:
        text = before.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReviewApplyError("The manifest must be UTF-8.") from exc
    changed = (
        _project(text, proposal) if path.name == "pyproject.toml" else _requirements(text, proposal)
    )
    after = changed.encode("utf-8")
    diff_lines = difflib.unified_diff(
        text.splitlines(keepends=True),
        changed.splitlines(keepends=True),
        fromfile=f"a/{relative.as_posix()}",
        tofile=f"b/{relative.as_posix()}",
    )
    diff = "".join(
        line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
        for line in diff_lines
    )
    if not diff:
        raise ReviewApplyError("The proposal produces no change.")
    return ChangePreview(root=root, path=path, before=before, after=after, diff=diff)


def _apply(preview: ChangePreview) -> None:
    """Apply only the bytes shown in the preview, rejecting changes since preview."""
    relative = preview.path.relative_to(preview.root)
    current = preview.root
    for part in relative.parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise ReviewApplyError("The manifest path changed after preview.")
    if not preview.path.is_file() or preview.path.read_bytes() != preview.before:
        raise ReviewApplyError("The manifest changed after preview; review it again.")
    if preview.path.name == "pyproject.toml" and any(
        (preview.path.parent / lock).exists() for lock in ("uv.lock", "poetry.lock", "Pipfile.lock")
    ):
        raise ReviewApplyError("A lockfile exists; update the manifest and lockfile manually.")
    mode = stat.S_IMODE(preview.path.stat().st_mode)
    name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=preview.path.parent, delete=False) as target:
            name = target.name
            target.write(preview.after)
        os.chmod(name, mode)
        if preview.path.read_bytes() != preview.before:
            raise ReviewApplyError("The manifest changed after preview; review it again.")
        os.replace(name, preview.path)
        name = None
    finally:
        if name is not None:
            os.unlink(name)


class _EmptyInput(DomainModel):
    pass


class _ApplyTool(BaseTool):
    name: str = "apply_approved_change"
    description: str = "Apply the single change already approved by the user. No inputs."
    args_schema: type[DomainModel] = _EmptyInput
    _preview: ChangePreview = PrivateAttr()
    _attempted: bool = PrivateAttr(default=False)
    _applied: bool = PrivateAttr(default=False)
    _error: str | None = PrivateAttr(default=None)

    def __init__(self, preview: ChangePreview) -> None:
        super().__init__(
            name="apply_approved_change",
            description="Apply the single change already approved by the user. No inputs.",
        )
        self._preview = preview

    def _run(self) -> str:
        if self._attempted:
            return "The tool has already been called."
        self._attempted = True
        try:
            _apply(self._preview)
        except (OSError, ReviewApplyError) as exc:
            self._error = str(exc)
            return "The approved change could not be applied."
        self._applied = True
        return "The approved change was applied."


def apply_with_crew(preview: ChangePreview, llm: BaseLLM) -> None:
    """Let CrewAI invoke a one-shot tool bound to the previously approved diff."""
    tool = _ApplyTool(preview)
    agent = Agent(
        role="Approved change executor",
        goal="Invoke the approved change tool once.",
        backstory="Execute only the already approved local operation.",
        llm=llm,
        tools=[tool],
        allow_delegation=False,
        verbose=False,
        max_iter=3,
    )
    task = Task(
        description="Invoke apply_approved_change once. Do not request or infer file contents.",
        expected_output="Whether the approved operation was invoked.",
        agent=agent,
    )
    Crew(agents=[agent], tasks=[task], verbose=False, share_crew=False).kickoff()
    if tool._error:
        raise ReviewApplyError(tool._error)
    if not tool._applied:
        raise ReviewApplyError("CrewAI did not invoke the approved change tool.")
