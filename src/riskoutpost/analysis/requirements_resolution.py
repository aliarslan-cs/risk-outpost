"""Resolve project requirements against bounded PyPI distribution metadata."""

import hashlib
import json
import posixpath
import re
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable, Iterable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version
from resolvelib import (
    AbstractProvider,
    BaseReporter,
    ResolutionImpossible,
    ResolutionTooDeep,
    Resolver,
)
from resolvelib.structs import RequirementInformation

from riskoutpost.analysis.project_metadata import _MAX_TOTAL, SnapshotError, _fetch, _project_file
from riskoutpost.analysis.python_inventory import (
    InventoryError,
    _merge_records,
    _read_toml,
    _root_requirements,
)
from riskoutpost.analysis.python_target import PythonTarget, python_target
from riskoutpost.domain.models import DependencyRecord, DependencyScope

_MAX_PROJECT_METADATA = 16 * 1024 * 1024
_MAX_WHEEL_METADATA_SIZE = 1024 * 1024
_RESOLUTION_TIMEOUT = 600
_TIME_PER_PROJECT = 20
_HASH = re.compile(r"(?:^|\s)--hash(?:=|\s+)(sha256:[0-9a-fA-F]{64})(?=\s|$)")
_ENV_MARKER = re.compile(
    r"\b(?:os_name|sys_platform|platform_release|platform_system|platform_version|"
    r"platform_machine|platform_python_implementation|python_version|python_full_version|"
    r"implementation_name|implementation_version)\b"
)


class RequirementsResolutionError(RuntimeError):
    """Report unavailable or incomplete dependency resolution."""


@dataclass(frozen=True)
class _Requirement:
    """Keep one parsed requirement and its optional artifact hashes."""

    requirement: Requirement
    hashes: frozenset[str] = frozenset()
    source: str | None = None
    scope: DependencyScope = DependencyScope.UNKNOWN


@dataclass(frozen=True)
class _Wheel:
    """Identify a selected distribution and its published metadata digest."""

    filename: str
    digest: str
    url: str | None
    yanked: bool = False
    requires_python: str | None = None
    metadata_digest: str | None = None


@dataclass(frozen=True)
class _Candidate:
    """Represent one package release, extras and selected wheel."""

    name: str
    version: Version
    extras: frozenset[str]
    wheel: _Wheel


@dataclass(frozen=True)
class RequirementsResult:
    """Expose the resolved inventory and version assumptions."""

    dependencies: list[DependencyRecord]
    assumed: bool
    parents: dict[str, set[str]] = field(default_factory=dict)


def _include_path(parent: str, supplied: str) -> str:
    """Resolve an included requirements path within the project."""
    supplied = supplied.replace("\\", "/")
    if not supplied or supplied.startswith("/") or ":" in supplied:
        raise InventoryError("Requirements includes must be project-relative paths")
    path = posixpath.normpath(posixpath.join(posixpath.dirname(parent), supplied))
    if path == ".." or path.startswith("../") or path.startswith("/"):
        raise InventoryError("Requirements include must be inside the project")
    return path


def _parse_files(
    repository: Path, commit: str | None, manifest: str, target: PythonTarget
) -> tuple[list[_Requirement], dict[str, list[_Requirement]], bool, bool, bool, bool]:
    """Read bounded requirements and constraints from the selected project snapshot."""
    roots: list[_Requirement] = []
    constraints: dict[str, list[_Requirement]] = {}
    active: set[str] = set()
    visited = 0
    total = 0
    require_hashes = False
    allow_prereleases = False
    no_index = False
    has_markers = False

    def read(name: str, constrained: bool) -> None:
        """Parse one included file, rejecting cycles and unsafe pip directives."""
        nonlocal visited, total, require_hashes, allow_prereleases, no_index, has_markers
        if name in active:
            raise InventoryError("Requirements files contain an include cycle")
        visited += 1
        if visited > 100:
            raise InventoryError("Too many requirements files")
        active.add(name)
        try:
            content = _project_file(repository, commit, name)
            if content is None:
                raise InventoryError(f"Requirements file not found: {name}")
            total += len(content)
            if total > _MAX_TOTAL:
                raise InventoryError("Requirements files exceed the size limit")
            try:
                lines = content.decode("utf-8").splitlines()
            except UnicodeError as exc:
                raise InventoryError(f"Requirements file is not UTF-8: {name}") from exc
            logical: list[str] = []
            pending = ""
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                line = line.partition(" #")[0].rstrip()
                if line.endswith("\\"):
                    pending += line[:-1].strip() + " "
                    continue
                logical.append(pending + line)
                pending = ""
            if pending:
                raise InventoryError(f"Unfinished requirements continuation in {name}")
            for line in logical:
                if line == "--require-hashes":
                    require_hashes = True
                    continue
                if line == "--pre":
                    allow_prereleases = True
                    continue
                if line == "--no-index":
                    no_index = True
                    continue
                index = re.fullmatch(r"(?:-i|--index-url)(?:\s+|=)(\S+)", line)
                if index:
                    if index.group(1).rstrip("/") != "https://pypi.org/simple":
                        raise InventoryError("Only the public PyPI index is supported")
                    continue
                match = re.fullmatch(
                    r"""(-r|--requirement|-c|--constraint)(?:\s+|=)?("[^"]+"|'[^']+'|\S+)""",
                    line,
                )
                if match:
                    child = _include_path(name, match.group(2).strip("\"'"))
                    read(child, constrained or match.group(1) in {"-c", "--constraint"})
                    continue
                hashes = frozenset(match.group(1)[7:].lower() for match in _HASH.finditer(line))
                require_hashes = require_hashes or bool(hashes)
                expression = _HASH.sub(" ", line).strip()
                if expression.startswith("-"):
                    raise InventoryError(f"Unsupported requirements option in {name}: {expression}")
                try:
                    requirement = Requirement(expression)
                except InvalidRequirement as exc:
                    raise InventoryError(f"Invalid requirement in {name}: {expression}") from exc
                if requirement.url:
                    raise InventoryError("Direct URLs and non-PyPI requirements are unsupported")
                if requirement.marker is not None:
                    has_markers = True
                    if not requirement.marker.evaluate(environment=target.environment):
                        continue
                item = _Requirement(requirement, hashes, name)
                if constrained:
                    if requirement.extras:
                        raise InventoryError("Constraints cannot request extras")
                    constraints.setdefault(canonicalize_name(requirement.name), []).append(item)
                else:
                    roots.append(item)
        finally:
            active.remove(name)

    try:
        read(manifest, False)
    except SnapshotError as exc:
        raise InventoryError(f"Cannot read requirements: {exc}") from exc
    return roots, constraints, require_hashes, allow_prereleases, no_index, has_markers


def _parse_metadata(
    data: bytes, candidate: _Candidate, target: PythonTarget
) -> tuple[list[Requirement], bool, set[str]]:
    """Validate dependency metadata against the selected distribution."""
    metadata = BytesParser().parsebytes(data)
    if not candidate.wheel.filename.endswith(".whl") and any(
        value.strip().casefold() in {"requires-dist", "requires-python", "provides-extra"}
        for value in metadata.get_all("Dynamic", [])
    ):
        raise RequirementsResolutionError(
            f"Dependency metadata for {candidate.wheel.filename} is dynamic "
            "and cannot be resolved without a build"
        )
    names = metadata.get_all("Name", [])
    versions = metadata.get_all("Version", [])
    try:
        if (
            len(names) != 1
            or len(versions) != 1
            or canonicalize_name(names[0]) != candidate.name
            or Version(versions[0]) != candidate.version
        ):
            raise RequirementsResolutionError("Wheel metadata does not match the resolved package")
        requirements = [Requirement(item) for item in metadata.get_all("Requires-Dist", [])]
        python_requirements = metadata.get_all("Requires-Python", [])
        if len(python_requirements) > 1:
            raise RequirementsResolutionError("Wheel has ambiguous Requires-Python metadata")
        compatible = not python_requirements or SpecifierSet(python_requirements[0]).contains(
            target.version
        )
        extras: set[str] = {
            canonicalize_name(value) for value in metadata.get_all("Provides-Extra", [])
        }
    except (InvalidVersion, InvalidRequirement, InvalidSpecifier) as exc:
        raise RequirementsResolutionError("Wheel dependency metadata is invalid") from exc
    return requirements, compatible, extras


class _Provider(AbstractProvider[_Requirement, _Candidate, str]):
    """Resolve PyPI releases and their static wheel metadata."""

    def __init__(
        self,
        constraints: dict[str, list[_Requirement]],
        allow_prereleases: bool,
        target: PythonTarget,
        progress: Callable[[str], None] | None,
    ) -> None:
        """Bind constraints, target environment and per-run caches."""
        self._constraints = constraints
        self._allow_prereleases = allow_prereleases
        self._target = target
        self._progress = progress
        self.has_markers = False
        self._projects: dict[tuple[str, Version | None], list[tuple[Version, _Wheel]]] = {}
        self._metadata: dict[
            tuple[str, Version, str], tuple[list[Requirement], bool, set[str]]
        ] = {}
        self._tags = {tag: index for index, tag in reversed(list(enumerate(target.tags)))}
        self._deadline = time.monotonic() + _RESOLUTION_TIMEOUT

    def check_deadline(self) -> None:
        """Stop stalled resolution without imposing a fixed package-count limit."""
        if time.monotonic() >= self._deadline:
            raise RequirementsResolutionError("Requirements resolution timed out")

    def identify(self, requirement_or_candidate: _Requirement | _Candidate) -> str:
        """Identify requirements and candidates by normalized distribution name."""
        if isinstance(requirement_or_candidate, _Candidate):
            return requirement_or_candidate.name
        return canonicalize_name(requirement_or_candidate.requirement.name)

    def get_preference(
        self,
        identifier: str,
        resolutions: Mapping[str, _Candidate],
        candidates: Mapping[str, Iterator[_Candidate]],
        information: Mapping[str, Iterator[RequirementInformation[_Requirement, _Candidate]]],
        backtrack_causes: Sequence[RequirementInformation[_Requirement, _Candidate]],
    ) -> str:
        """Use deterministic package ordering for resolver decisions."""
        return identifier

    def _available(self, name: str, items: list[_Requirement]) -> list[tuple[Version, _Wheel]]:
        """Enumerate compatible distributions from the public PyPI index."""
        pins = {
            Version(spec.version)
            for item in items
            for spec in item.requirement.specifier
            if spec.operator == "==" and "*" not in spec.version
        }
        exact = next(iter(pins)) if len(pins) == 1 else None
        key = (name, exact)
        if key in self._projects:
            return self._projects[key]
        if exact is not None and (name, None) in self._projects:
            return [item for item in self._projects[(name, None)] if item[0] == exact]
        self.check_deadline()
        if self._progress is not None:
            self._progress(f"Resolving dependency: {name}")
        try:
            url = f"https://pypi.org/simple/{quote(name, safe='')}/"
            body = _fetch(url, _MAX_PROJECT_METADATA)
            payload = json.loads(body)
        except (SnapshotError, UnicodeError, ValueError, RecursionError) as exc:
            raise RequirementsResolutionError(
                f"PyPI metadata unavailable for {name}: {exc}"
            ) from exc
        project = payload.get("name") if isinstance(payload, dict) else None
        published = payload.get("files") if isinstance(payload, dict) else None
        if (
            not isinstance(project, str)
            or canonicalize_name(project) != name
            or not isinstance(published, list)
        ):
            raise RequirementsResolutionError(f"Invalid PyPI release metadata for {name}")
        files = [item for item in published if isinstance(item, dict)]
        chosen: list[tuple[Version, int, _Wheel]] = []
        for item in files:
            filename = item.get("filename")
            if not isinstance(filename, str):
                continue
            try:
                if filename.endswith(".whl"):
                    package, version, _, tags = parse_wheel_filename(filename)
                    ranks = [self._tags[tag] for tag in tags if tag in self._tags]
                    if not ranks:
                        continue
                    rank = min(ranks)
                else:
                    package, version = parse_sdist_filename(filename)
                    rank = len(self._tags)
            except (InvalidWheelFilename, InvalidSdistFilename):
                continue
            if package != name or (exact is not None and version != exact):
                continue
            requires_python = item.get("requires-python")
            if requires_python is not None and not isinstance(requires_python, str):
                raise RequirementsResolutionError(f"Invalid Python requirement for {filename}")
            digests = item.get("hashes")
            remote_digest = digests.get("sha256") if isinstance(digests, dict) else None
            download_url = item.get("url")
            if (
                not isinstance(remote_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", remote_digest)
                or not isinstance(download_url, str)
                or urlsplit(download_url).scheme != "https"
                or urlsplit(download_url).hostname != "files.pythonhosted.org"
                or urlsplit(download_url).query
                or urlsplit(download_url).fragment
            ):
                continue
            yanked = item.get("yanked", False)
            if not isinstance(yanked, (bool, str)):
                raise RequirementsResolutionError(f"Invalid yanked status for {filename}")
            metadata_info = item.get("core-metadata", item.get("dist-info-metadata"))
            metadata_digest = (
                metadata_info.get("sha256") if isinstance(metadata_info, dict) else None
            )
            if metadata_digest is not None and (
                not isinstance(metadata_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", metadata_digest)
            ):
                raise RequirementsResolutionError(f"Invalid metadata digest for {filename}")
            wheel = _Wheel(
                filename,
                remote_digest,
                download_url,
                yanked is not False,
                requires_python,
                metadata_digest,
            )
            chosen.append((version, rank, wheel))
        # Prefer metadata-bearing artifacts only among equally ranked distributions.
        chosen.sort(
            key=lambda item: (
                item[0],
                -item[1],
                item[2].metadata_digest is not None,
                item[2].filename,
            ),
            reverse=True,
        )
        result = [(version, wheel) for version, _, wheel in chosen]
        self._projects[key] = result
        self._deadline += _TIME_PER_PROJECT
        return result

    def identify_metadata(self, candidate: _Candidate) -> tuple[list[Requirement], bool, set[str]]:
        """Read selected metadata without downloading an artifact from PyPI."""
        wheel = candidate.wheel
        try:
            self.check_deadline()
            if wheel.url is None or wheel.metadata_digest is None:
                raise RequirementsResolutionError(
                    f"PyPI does not provide verified metadata for {wheel.filename}"
                )
            if self._progress is not None:
                self._progress(f"Downloading dependency metadata: {wheel.filename}")
            data = _fetch(f"{wheel.url}.metadata", _MAX_WHEEL_METADATA_SIZE)
            if hashlib.sha256(data).hexdigest() != wheel.metadata_digest:
                raise RequirementsResolutionError(
                    f"Metadata for {wheel.filename} failed SHA-256 verification"
                )
            return _parse_metadata(data, candidate, self._target)
        except (SnapshotError, OSError) as exc:
            raise RequirementsResolutionError(
                f"Cannot obtain metadata for {wheel.filename}: {exc}"
            ) from exc

    def find_matches(
        self,
        identifier: str,
        requirements: Mapping[str, Iterator[_Requirement]],
        incompatibilities: Mapping[str, Iterator[_Candidate]],
    ) -> Callable[[], Iterator[_Candidate]]:
        """Choose compatible versions, hashes and requested extras."""
        items = [*requirements[identifier], *self._constraints.get(identifier, [])]
        extras = frozenset(
            canonicalize_name(extra) for item in items for extra in item.requirement.extras
        )
        excluded = set(incompatibilities[identifier])
        matching = [
            candidate
            for version, wheel in self._available(identifier, items)
            if (candidate := _Candidate(identifier, version, extras, wheel)) not in excluded
            and all(self.is_satisfied_by(item, candidate) for item in items)
            and (
                not wheel.yanked
                or any(
                    spec.operator == "=="
                    and "*" not in spec.version
                    and Version(spec.version) == version
                    for item in items
                    for spec in item.requirement.specifier
                )
            )
        ]
        if not self._allow_prereleases and not any(
            item.requirement.specifier.prereleases for item in items
        ):
            matching = [
                *[candidate for candidate in matching if not candidate.version.is_prerelease],
                *[candidate for candidate in matching if candidate.version.is_prerelease],
            ]

        def supported() -> Iterator[_Candidate]:
            """Filter Python compatibility and extras as candidates are needed."""
            for candidate in matching:
                if candidate.wheel.requires_python:
                    try:
                        if not SpecifierSet(candidate.wheel.requires_python).contains(
                            self._target.version
                        ):
                            continue
                    except InvalidSpecifier as exc:
                        raise RequirementsResolutionError(
                            f"Invalid Python requirement for {candidate.wheel.filename}"
                        ) from exc
                if extras:
                    key = (candidate.name, candidate.version, candidate.wheel.digest)
                    if key not in self._metadata:
                        self._metadata[key] = self.identify_metadata(candidate)
                    _, compatible, provided_extras = self._metadata[key]
                    if not compatible or not extras.issubset(provided_extras):
                        continue
                yield candidate

        return supported

    def is_satisfied_by(self, requirement: _Requirement, candidate: _Candidate) -> bool:
        """Enforce package, version, extras and any declared artifact hashes."""
        item = requirement.requirement
        return (
            canonicalize_name(item.name) == candidate.name
            and item.specifier.contains(candidate.version, prereleases=True)
            and {canonicalize_name(extra) for extra in item.extras}.issubset(candidate.extras)
            and (not requirement.hashes or candidate.wheel.digest in requirement.hashes)
        )

    def get_dependencies(self, candidate: _Candidate) -> Iterable[_Requirement]:
        """Return dependency requirements applicable to the target environment."""
        key = (candidate.name, candidate.version, candidate.wheel.digest)
        if key not in self._metadata:
            if self._progress is not None:
                self._progress(f"Inspecting metadata: {candidate.name} {candidate.version}")
            self._metadata[key] = self.identify_metadata(candidate)
        metadata, compatible, provided_extras = self._metadata[key]
        if not compatible:
            raise RequirementsResolutionError(
                f"Wheel {candidate.wheel.filename} has incompatible Requires-Python metadata"
            )
        missing_extras = candidate.extras - provided_extras
        if missing_extras:
            raise InventoryError(
                f"{candidate.name} {candidate.version} does not provide extras: "
                + ", ".join(sorted(missing_extras))
            )
        result = []
        for item in metadata:
            if item.marker is not None and _ENV_MARKER.search(str(item.marker)):
                self.has_markers = True
            if item.marker is None or any(
                item.marker.evaluate(environment={**self._target.environment, "extra": extra})
                for extra in ("", *sorted(candidate.extras))
            ):
                if item.url:
                    raise RequirementsResolutionError(
                        "Wheel requires an unsupported direct URL dependency"
                    )
                result.append(_Requirement(item))
        return result


class _DeadlineReporter(BaseReporter[_Requirement, _Candidate, str]):
    """Enforce the adaptive resolution deadline even during cached backtracking."""

    def __init__(self, provider: _Provider) -> None:
        """Bind the reporter to the provider's deadline."""
        self._provider = provider

    def starting_round(self, index: int) -> None:
        """Check the deadline before each resolver round."""
        self._provider.check_deadline()


def resolve_requirements(
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget | None = None,
    progress: Callable[[str], None] | None = None,
    *,
    upgrade: tuple[str, str] | None = None,
) -> RequirementsResult:
    """Resolve requirements and transitives without executing downloaded packages."""
    target = target or python_target(None)
    roots, constraints, require_hashes, allow_prereleases, no_index, has_markers = _parse_files(
        repository, commit, manifest, target
    )
    if no_index:
        raise InventoryError("--no-index is unsupported; resolution requires PyPI metadata")
    return _resolve(
        roots,
        constraints,
        require_hashes,
        allow_prereleases,
        has_markers,
        target,
        progress,
        upgrade,
    )


def _resolve(
    roots: list[_Requirement],
    constraints: dict[str, list[_Requirement]],
    require_hashes: bool,
    allow_prereleases: bool,
    has_markers: bool,
    target: PythonTarget,
    progress: Callable[[str], None] | None,
    upgrade: tuple[str, str] | None,
) -> RequirementsResult:
    """Resolve parsed roots and preserve their dependency scopes and graph."""
    if upgrade is not None:
        name, version = upgrade
        if require_hashes:
            raise InventoryError("Cannot simulate upgrades with requirements hash checking")
        name = canonicalize_name(name)
        if not any(canonicalize_name(item.requirement.name) == name for item in roots):
            raise InventoryError(f"Upgrade target is not a direct dependency: {name}")
        replacement: list[_Requirement] = []
        for item in roots:
            original = item.requirement
            if canonicalize_name(original.name) == name:
                extras = f"[{','.join(sorted(original.extras))}]" if original.extras else ""
                replacement.append(
                    _Requirement(
                        Requirement(f"{original.name}{extras}=={version}"),
                        source=item.source,
                        scope=item.scope,
                    )
                )
            else:
                replacement.append(item)
        roots = replacement
    provider = _Provider(constraints, allow_prereleases, target, progress)
    try:
        result = Resolver(provider, _DeadlineReporter(provider)).resolve(
            roots, max_rounds=sys.maxsize
        )
    except ResolutionImpossible as exc:
        conflicts = sorted({str(item.requirement.requirement) for item in exc.causes})
        raise InventoryError(
            f"Requirements cannot be resolved for Python {target.version} on this platform: "
            + ", ".join(conflicts[:10])
        ) from exc
    except ResolutionTooDeep as exc:
        raise RequirementsResolutionError(
            "Requirements resolution exceeded the round limit"
        ) from exc
    if require_hashes:
        for name, candidate in result.mapping.items():
            pinned = any(
                canonicalize_name(item.requirement.name) == name
                and candidate.wheel.digest in item.hashes
                and any(
                    spec.operator == "=="
                    and "*" not in spec.version
                    and Version(spec.version) == candidate.version
                    for spec in item.requirement.specifier
                )
                for item in roots
            )
            if not pinned:
                raise InventoryError(f"Hash-checking mode requires an exact pinned hash for {name}")
    direct = {canonicalize_name(item.requirement.name) for item in roots}
    parents: dict[str, set[str]] = {}
    children: dict[str, set[str]] = {}
    for name, criterion in result.criteria.items():
        for information in criterion.information:
            if information.parent is not None:
                parent = information.parent.name
                parents.setdefault(name, set()).add(parent)
                children.setdefault(parent, set()).add(name)
    scopes: dict[str, set[DependencyScope]] = {}
    pending: deque[tuple[str, DependencyScope]] = deque(
        (canonicalize_name(item.requirement.name), item.scope) for item in roots
    )
    while pending:
        name, scope = pending.popleft()
        seen = scopes.setdefault(name, set())
        if scope in seen:
            continue
        seen.add(scope)
        pending.extend((child, scope) for child in children.get(name, set()))
    dependencies = _merge_records(
        [
            DependencyRecord(
                name=name,
                ecosystem="PyPI",
                version=str(candidate.version),
                scope=scope,
                is_direct=name in direct,
            )
            for name, candidate in sorted(result.mapping.items())
            for scope in scopes.get(name, {DependencyScope.UNKNOWN})
        ]
    )
    pins: dict[str, Version] = {
        canonicalize_name(item.requirement.name): Version(spec.version)
        for item in [*roots, *(entry for group in constraints.values() for entry in group)]
        for spec in item.requirement.specifier
        if spec.operator == "==" and "*" not in spec.version
    }
    assumed = (
        has_markers
        or provider.has_markers
        or any(pins.get(name) != candidate.version for name, candidate in result.mapping.items())
    )
    return RequirementsResult(dependencies, assumed, parents)


def resolve_project(
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget | None = None,
    progress: Callable[[str], None] | None = None,
    *,
    upgrade: tuple[str, str] | None = None,
) -> RequirementsResult:
    """Resolve supported project declarations and their PyPI transitives."""
    target = target or python_target(None)
    try:
        content = _project_file(repository, commit, manifest)
    except SnapshotError as exc:
        raise InventoryError(f"Cannot read project manifest: {exc}") from exc
    if content is None:
        raise InventoryError(f"Project manifest not found: {manifest}")
    with TemporaryDirectory(prefix="riskoutpost-project-") as directory:
        path = Path(directory) / "pyproject.toml"
        path.write_bytes(content)
        declarations = _root_requirements(path, allow_variants=True)
        tool = _read_toml(path).get("tool", {})
        uv_options = set(tool.get("uv", {})) - {"managed", "package"}
        if uv_options:
            raise InventoryError(
                "Cannot simulate uv configuration: " + ", ".join(sorted(uv_options))
            )
        if tool.get("poetry", {}).get("source"):
            raise InventoryError("Cannot simulate Poetry package sources")
    has_markers = any(requirement.marker is not None for requirement, _ in declarations)
    roots = [
        _Requirement(requirement, source=manifest, scope=scope)
        for requirement, scope in declarations
        if requirement.marker is None or requirement.marker.evaluate(environment=target.environment)
    ]
    return _resolve(roots, {}, False, False, has_markers, target, progress, upgrade)


def resolve_lockfile_upgrade(
    repository: Path,
    commit: str | None,
    manifest: str,
    target: PythonTarget,
    upgrade: tuple[str, str],
) -> RequirementsResult:
    """Re-resolve supported project declarations without modifying the lockfile."""
    project = posixpath.join(posixpath.dirname(manifest), "pyproject.toml")
    return resolve_project(repository, commit, project, target, upgrade=upgrade)
