"""Resolve project requirements against bounded PyPI wheel metadata."""

import hashlib
import json
import posixpath
import re
import time
from dataclasses import dataclass
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
from typing import Callable, Iterable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlsplit
from zipfile import BadZipFile, ZipFile

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version
from resolvelib import (
    AbstractProvider,
    BaseReporter,
    ResolutionImpossible,
    ResolutionTooDeep,
    Resolver,
)
from resolvelib.structs import RequirementInformation

from riskoutpost.analysis.cli_python_snapshot import (
    _MAX_DOWNLOAD,
    _MAX_FILES,
    _MAX_TOTAL,
    SnapshotError,
    _cache_path,
    _fetch,
    _project_file,
    _read_cached_wheel,
    _store_cached_wheel,
    _wheel_metadata_entries,
)
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import PythonTarget, python_target
from riskoutpost.domain.models import DependencyRecord, DependencyScope

_MAX_REQUIREMENTS = 500
_MAX_PROJECT_METADATA = 16 * 1024 * 1024
_MAX_WHEEL_METADATA_ENTRIES = 10_000
_MAX_WHEEL_METADATA_SIZE = 1024 * 1024
_MAX_PROJECT_LOOKUPS = 512
_MAX_WHEEL_DOWNLOADS = 1024
_RESOLUTION_TIMEOUT = 600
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


@dataclass(frozen=True)
class _Wheel:
    """Identify one selected wheel and its trusted content digest."""

    filename: str
    digest: str
    url: str | None
    yanked: bool = False
    requires_python: str | None = None


@dataclass(frozen=True)
class _Candidate:
    """Represent one package release, extras and selected wheel."""

    name: str
    version: Version
    extras: frozenset[str]
    wheel: _Wheel


@dataclass(frozen=True)
class RequirementsResult:
    """Expose the resolved inventory, artifact hashes and version assumptions."""

    dependencies: list[DependencyRecord]
    wheels: dict[tuple[str, str], dict[str, str]]
    assumed: bool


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
                item = _Requirement(requirement, hashes)
                if constrained:
                    if requirement.extras:
                        raise InventoryError("Constraints cannot request extras")
                    constraints.setdefault(canonicalize_name(requirement.name), []).append(item)
                else:
                    roots.append(item)
                if len(roots) + sum(map(len, constraints.values())) > _MAX_REQUIREMENTS:
                    raise InventoryError("Requirements contain too many entries")
        finally:
            active.remove(name)

    try:
        read(manifest, False)
    except SnapshotError as exc:
        raise InventoryError(f"Cannot read requirements: {exc}") from exc
    return roots, constraints, require_hashes, allow_prereleases, no_index, has_markers


def _metadata(
    data: bytes, candidate: _Candidate, target: PythonTarget
) -> tuple[list[Requirement], bool, set[str]]:
    """Read validated wheel dependency metadata without importing or executing code."""
    try:
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > _MAX_WHEEL_METADATA_ENTRIES:
                raise RequirementsResolutionError(
                    f"Wheel {candidate.wheel.filename} has too many archive entries"
                )
            metadata_files = _wheel_metadata_entries(entries)
            if len(metadata_files) != 1:
                raise RequirementsResolutionError(
                    f"Wheel {candidate.wheel.filename} has missing or ambiguous metadata"
                )
            if metadata_files[0].file_size > _MAX_WHEEL_METADATA_SIZE:
                raise RequirementsResolutionError(
                    f"Wheel {candidate.wheel.filename} has oversized metadata"
                )
            if metadata_files[0].flag_bits & 1:
                raise RequirementsResolutionError("Wheel metadata is encrypted")
            metadata = BytesParser().parsebytes(archive.read(metadata_files[0]))
    except (BadZipFile, OSError, ValueError, NotImplementedError) as exc:
        raise RequirementsResolutionError("Cannot read wheel distribution metadata") from exc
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
        wheelhouse: Path | None,
        allow_prereleases: bool,
        target: PythonTarget,
        progress: Callable[[str], None] | None,
    ) -> None:
        """Bind constraints, optional local wheels and per-run caches."""
        self._constraints = constraints
        self._wheelhouse = wheelhouse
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
        self._downloads = 0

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
        """Enumerate compatible wheel releases from PyPI or a supplied wheelhouse."""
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
        if len(self._projects) >= _MAX_PROJECT_LOOKUPS:
            raise RequirementsResolutionError("Requirements project metadata lookup limit exceeded")
        if time.monotonic() >= self._deadline:
            raise RequirementsResolutionError("Requirements resolution timed out")
        if self._progress is not None:
            self._progress(f"Resolving dependency: {name}")
        files: list[dict] = []
        if self._wheelhouse is not None:
            try:
                paths = list(self._wheelhouse.glob("*.whl"))
            except OSError as exc:
                raise RequirementsResolutionError("Cannot read wheelhouse") from exc
            if len(paths) > _MAX_FILES:
                raise RequirementsResolutionError("Wheelhouse contains too many wheels")
            for path in paths:
                if path.is_symlink() or not path.is_file():
                    raise RequirementsResolutionError("Wheelhouse wheels must be regular files")
                files.append({"filename": path.name, "path": path})
        else:
            try:
                url = f"https://pypi.org/pypi/{quote(name, safe='')}"
                if exact is not None:
                    url += f"/{quote(str(exact), safe='')}"
                body = _fetch(f"{url}/json", _MAX_PROJECT_METADATA)
                payload = json.loads(body)
            except (SnapshotError, UnicodeError, ValueError, RecursionError) as exc:
                raise RequirementsResolutionError(
                    f"PyPI metadata unavailable for {name}: {exc}"
                ) from exc
            info = payload.get("info") if isinstance(payload, dict) else None
            releases = payload.get("releases") if isinstance(payload, dict) else None
            urls = payload.get("urls") if isinstance(payload, dict) else None
            if (
                not isinstance(info, dict)
                or not isinstance(info.get("name"), str)
                or canonicalize_name(info["name"]) != name
            ):
                raise RequirementsResolutionError(f"Invalid PyPI release metadata for {name}")
            if exact is not None:
                try:
                    if (
                        not isinstance(info.get("version"), str)
                        or Version(info["version"]) != exact
                    ):
                        raise RequirementsResolutionError(
                            f"Invalid PyPI release identity for {name}"
                        )
                except InvalidVersion as exc:
                    raise RequirementsResolutionError(
                        f"Invalid PyPI release identity for {name}"
                    ) from exc
                if not isinstance(urls, list):
                    raise RequirementsResolutionError(f"Invalid PyPI release metadata for {name}")
                files.extend(item for item in urls if isinstance(item, dict))
            else:
                if not isinstance(releases, dict):
                    raise RequirementsResolutionError(f"Invalid PyPI release metadata for {name}")
                for release_files in releases.values():
                    if not isinstance(release_files, list):
                        raise RequirementsResolutionError(
                            f"Invalid PyPI release metadata for {name}"
                        )
                    files.extend(item for item in release_files if isinstance(item, dict))
        chosen: list[tuple[Version, int, _Wheel]] = []
        for item in files:
            filename = item.get("filename")
            if not isinstance(filename, str) or not filename.endswith(".whl"):
                continue
            try:
                package, version, _, tags = parse_wheel_filename(filename)
            except InvalidWheelFilename:
                continue
            if package != name:
                continue
            ranks = [self._tags[tag] for tag in tags if tag in self._tags]
            if not ranks:
                continue
            requires_python = item.get("requires_python")
            if requires_python is not None and not isinstance(requires_python, str):
                raise RequirementsResolutionError(f"Invalid Python requirement for {filename}")
            if self._wheelhouse is not None:
                path = item["path"]
                try:
                    with path.open("rb") as stream:
                        data = stream.read(_MAX_DOWNLOAD + 1)
                except OSError as exc:
                    raise RequirementsResolutionError(
                        f"Cannot read wheelhouse wheel {filename}"
                    ) from exc
                if len(data) > _MAX_DOWNLOAD:
                    raise RequirementsResolutionError(f"Wheelhouse wheel {filename} is too large")
                digest = hashlib.sha256(data).hexdigest()
                wheel = _Wheel(filename, digest, None)
                metadata = _metadata(
                    data, _Candidate(name, version, frozenset(), wheel), self._target
                )
                if not metadata[1]:
                    continue
                self._metadata[(name, version, digest)] = metadata
            else:
                digests = item.get("digests")
                remote_digest = digests.get("sha256") if isinstance(digests, dict) else None
                download_url = item.get("url")
                if (
                    not isinstance(remote_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", remote_digest)
                    or not isinstance(download_url, str)
                    or urlsplit(download_url).scheme != "https"
                    or urlsplit(download_url).hostname != "files.pythonhosted.org"
                ):
                    continue
                if not isinstance(item.get("yanked", False), bool):
                    raise RequirementsResolutionError(f"Invalid yanked status for {filename}")
                wheel = _Wheel(
                    filename, remote_digest, download_url, item.get("yanked", False),
                    requires_python,
                )
            rank = min(ranks)
            chosen.append((version, rank, wheel))
        chosen.sort(key=lambda item: (item[0], -item[1], item[2].filename), reverse=True)
        result = [(version, wheel) for version, _, wheel in chosen]
        self._projects[key] = result
        return result

    def identify_wheel(self, candidate: _Candidate) -> bytes:
        """Obtain a bounded wheel and verify its selected SHA-256 digest."""
        wheel = candidate.wheel
        try:
            if self._wheelhouse is not None:
                if self._progress is not None:
                    self._progress(f"Reading wheel: {wheel.filename}")
                path = self._wheelhouse / wheel.filename
                if path.is_symlink():
                    raise RequirementsResolutionError("Wheelhouse wheel must not be a symlink")
                with path.open("rb") as stream:
                    data = stream.read(_MAX_DOWNLOAD + 1)
            else:
                cache = _cache_path(wheel.digest)
                cached = _read_cached_wheel(cache, wheel.digest)
                if cached is not None:
                    if self._progress is not None:
                        self._progress(f"Using cached wheel: {wheel.filename}")
                    return cached
                if self._downloads >= _MAX_WHEEL_DOWNLOADS:
                    raise RequirementsResolutionError("Requirements download limit exceeded")
                if time.monotonic() >= self._deadline:
                    raise RequirementsResolutionError("Requirements resolution timed out")
                if wheel.url is None:
                    raise RequirementsResolutionError("PyPI wheel URL is missing")
                if self._progress is not None:
                    self._progress(f"Downloading wheel: {wheel.filename}")
                data = _fetch(wheel.url, _MAX_DOWNLOAD)
                self._downloads += 1
            if len(data) > _MAX_DOWNLOAD or hashlib.sha256(data).hexdigest() != wheel.digest:
                raise RequirementsResolutionError(
                    f"Wheel {wheel.filename} failed SHA-256 verification"
                )
            if self._wheelhouse is None:
                _store_cached_wheel(cache, data, wheel.digest)
            return data
        except (SnapshotError, OSError) as exc:
            raise RequirementsResolutionError(
                f"Cannot obtain wheel {wheel.filename}: {exc}"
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
                        self._metadata[key] = _metadata(
                            self.identify_wheel(candidate), candidate, self._target
                        )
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
            self._metadata[key] = _metadata(self.identify_wheel(candidate), candidate, self._target)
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


def resolve_requirements(
    repository: Path, commit: str | None, manifest: str, wheelhouse: Path | None,
    target: PythonTarget | None = None,
    progress: Callable[[str], None] | None = None,
) -> RequirementsResult:
    """Resolve requirements and transitives without executing downloaded packages."""
    target = target or python_target(None)
    roots, constraints, require_hashes, allow_prereleases, no_index, has_markers = _parse_files(
        repository, commit, manifest, target
    )
    if no_index and wheelhouse is None:
        raise InventoryError("--no-index requires a local --wheelhouse")
    provider = _Provider(constraints, wheelhouse, allow_prereleases, target, progress)
    try:
        result = Resolver(provider, BaseReporter()).resolve(roots, max_rounds=1000)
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
    dependencies = [
        DependencyRecord(
            name=name,
            ecosystem="PyPI",
            version=str(candidate.version),
            scope=DependencyScope.UNKNOWN,
            is_direct=name in direct,
        )
        for name, candidate in sorted(result.mapping.items())
    ]
    wheels = {
        (name, str(candidate.version)): {candidate.wheel.filename: candidate.wheel.digest}
        for name, candidate in result.mapping.items()
    }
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
    return RequirementsResult(dependencies, wheels, assumed)
