"""Build a PyPI dependency inventory from supported Python project files."""

import tomllib
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from riskoutpost.domain.models import DependencyRecord, DependencyScope


class InventoryError(ValueError):
    """Report malformed, ambiguous, or unsupported dependency input."""


def _read_toml(path: Path) -> dict[str, Any]:
    """Read TOML while exposing file and parse errors to the caller."""
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise InventoryError(f"Cannot read {path}: {exc}") from exc


def _version(value: object, context: str) -> str:
    """Validate and normalize a concrete Python package version."""
    if not isinstance(value, str):
        raise InventoryError(f"{context}: package version must be a string")
    try:
        return str(Version(value))
    except InvalidVersion as exc:
        raise InventoryError(f"{context}: invalid package version {value!r}") from exc


def _requirement(value: object, context: str, *, allow_variants: bool = False) -> Requirement:
    """Parse a simple PEP 508 requirement or reject unsupported variants."""
    if not isinstance(value, str):
        raise InventoryError(f"{context}: requirement must be a string")
    try:
        requirement = Requirement(value)
    except InvalidRequirement as exc:
        raise InventoryError(f"{context}: invalid requirement {value!r}") from exc
    if requirement.url:
        raise InventoryError(f"{context}: direct URLs are not supported")
    if not allow_variants and (requirement.marker is not None or requirement.extras):
        raise InventoryError(f"{context}: markers and extras are not supported: {value!r}")
    return requirement


def _group_scope(name: str) -> DependencyScope:
    """Map known group names without claiming an unknown group is production."""
    if name.lower() in {"dev", "development"}:
        return DependencyScope.DEVELOPMENT
    if name.lower() in {"test", "tests"}:
        return DependencyScope.TEST
    return DependencyScope.UNKNOWN


def _poetry_specifier(value: str, context: str) -> SpecifierSet:
    """Translate common Poetry version constraints to PEP 440 specifiers."""
    value = value.strip()
    if not value:
        raise InventoryError(f"{context}: empty version constraint")
    if value == "*":
        return SpecifierSet()
    if value.startswith(("^", "~")) and not value.startswith("~="):
        prefix, raw = value[0], value[1:]
        try:
            version = Version(raw)
        except InvalidVersion as exc:
            raise InventoryError(f"{context}: unsupported constraint {value!r}") from exc
        if version.epoch or version.pre or version.post or version.dev or version.local:
            raise InventoryError(f"{context}: unsupported constraint {value!r}")
        release = list(version.release)
        if prefix == "^":
            index = next((i for i, part in enumerate(release) if part != 0), len(release) - 1)
        else:
            index = 0 if len(release) == 1 else 1
        upper = release[: index + 1]
        upper[index] += 1
        value = f">={version},<{'.'.join(map(str, upper))}"
    elif value[0].isdigit():
        value = f"=={value}"
    try:
        return SpecifierSet(value)
    except InvalidSpecifier as exc:
        raise InventoryError(f"{context}: unsupported constraint {value!r}") from exc


def _root_requirements(
    path: Path, *, allow_variants: bool = False
) -> list[tuple[Requirement, DependencyScope]]:
    """Read supported PEP 621 and Poetry dependency declarations."""
    data = _read_toml(path)
    project = data.get("project")
    tool = data.get("tool", {})
    if not isinstance(tool, dict):
        raise InventoryError(f"{path}: tool must be a table")
    poetry = tool.get("poetry", {})
    if not isinstance(poetry, dict):
        raise InventoryError(f"{path}: tool.poetry must be a table")
    uv = tool.get("uv", {})
    if not isinstance(uv, dict):
        raise InventoryError(f"{path}: tool.uv must be a table")
    if "dev-dependencies" in uv:
        raise InventoryError(f"{path}: legacy tool.uv.dev-dependencies are not supported")
    if uv.get("sources"):
        raise InventoryError(f"{path}: tool.uv.sources are not supported")
    roots: list[tuple[Requirement, DependencyScope]] = []

    def add_list(values: object, scope: DependencyScope, context: str) -> None:
        """Parse one dependency list and retain its declared scope."""
        if not isinstance(values, list):
            raise InventoryError(f"{path}: {context} must be a list")
        for value in values:
            roots.append(
                (_requirement(value, f"{path}: {context}", allow_variants=allow_variants), scope)
            )

    def add_poetry(values: object, scope: DependencyScope, context: str) -> None:
        """Parse simple Poetry dependency entries with PEP 440 constraints."""
        if not isinstance(values, dict):
            raise InventoryError(f"{path}: {context} must be a table")
        for name, constraint in values.items():
            if name.lower() == "python":
                continue
            if not isinstance(constraint, str):
                raise InventoryError(f"{path}: unsupported Poetry dependency {name!r}")
            suffix = str(_poetry_specifier(constraint, f"{path}: {context}.{name}"))
            roots.append(
                (
                    _requirement(
                        f"{name}{suffix}", f"{path}: {context}", allow_variants=allow_variants
                    ),
                    scope,
                )
            )

    # PEP 621 takes precedence over Poetry's legacy declarations when both exist.
    if project is not None:
        if not isinstance(project, dict):
            raise InventoryError(f"{path}: project must be a table")
        poetry_dependencies = poetry.get("dependencies", {})
        if not isinstance(poetry_dependencies, dict):
            raise InventoryError(f"{path}: tool.poetry.dependencies must be a table")
        if any(name.lower() != "python" for name in poetry_dependencies):
            raise InventoryError(f"{path}: mixed PEP 621 and Poetry dependency sources unsupported")
        dynamic = project.get("dynamic", [])
        if (
            not isinstance(dynamic, list)
            or "dependencies" in dynamic
            or "optional-dependencies" in dynamic
        ):
            raise InventoryError(f"{path}: dynamic dependency declarations are unsupported")
        add_list(project.get("dependencies", []), DependencyScope.RUNTIME, "project.dependencies")
        optional = project.get("optional-dependencies", {})
        if not isinstance(optional, dict):
            raise InventoryError(f"{path}: optional-dependencies must be a table")
        for group, values in optional.items():
            add_list(values, DependencyScope.OPTIONAL, f"optional-dependencies.{group}")
    elif "dependencies" in poetry:
        add_poetry(poetry["dependencies"], DependencyScope.RUNTIME, "tool.poetry.dependencies")
    else:
        raise InventoryError(f"{path}: no supported project dependency declarations")

    groups = data.get("dependency-groups", {})
    if not isinstance(groups, dict):
        raise InventoryError(f"{path}: dependency-groups must be a table")
    for group, values in groups.items():
        add_list(values, _group_scope(group), f"dependency-groups.{group}")
    poetry_groups = poetry.get("group", {})
    if not isinstance(poetry_groups, dict):
        raise InventoryError(f"{path}: tool.poetry.group must be a table")
    for group, config in poetry_groups.items():
        if not isinstance(config, dict):
            raise InventoryError(f"{path}: Poetry group {group!r} must be a table")
        add_poetry(config.get("dependencies", {}), _group_scope(group), f"poetry.group.{group}")
    if "dev-dependencies" in poetry:
        add_poetry(
            poetry["dev-dependencies"], DependencyScope.DEVELOPMENT, "poetry.dev-dependencies"
        )
    return roots


def _exact_pin(requirement: Requirement, context: str) -> str:
    """Extract a single exact version pin from a requirement."""
    specs = list(requirement.specifier)
    if len(specs) != 1 or specs[0].operator != "==" or "*" in specs[0].version:
        raise InventoryError(f"{context}: an exact == version pin is required: {requirement}")
    return _version(specs[0].version, context)


def _record(name: str, version: str, scope: DependencyScope, direct: bool) -> DependencyRecord:
    """Create a normalized Python dependency record."""
    return DependencyRecord(
        name=canonicalize_name(name),
        ecosystem="PyPI",
        version=version,
        scope=scope,
        is_direct=direct,
    )


def _merge_records(records: list[DependencyRecord]) -> list[DependencyRecord]:
    """Combine duplicate paths with a conservative production-first scope."""
    rank = {
        DependencyScope.RUNTIME: 0,
        DependencyScope.UNKNOWN: 1,
        DependencyScope.OPTIONAL: 2,
        DependencyScope.DEVELOPMENT: 3,
        DependencyScope.TEST: 4,
    }
    merged: dict[str, DependencyRecord] = {}
    for record in records:
        previous = merged.get(record.name)
        if previous is None:
            merged[record.name] = record
            continue
        if previous.version != record.version:
            raise InventoryError(f"Multiple resolved versions for {record.name}")
        scope = min((previous.scope, record.scope), key=rank.__getitem__)
        merged[record.name] = _record(
            record.name, record.version, scope, previous.is_direct or record.is_direct
        )
    return sorted(merged.values(), key=lambda record: record.name)


def _parse_requirements(path: Path) -> list[DependencyRecord]:
    """Read a requirements file containing only exact direct requirement pins."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise InventoryError(f"Cannot read {path}: {exc}") from exc
    records: list[DependencyRecord] = []
    for number, line in enumerate(lines, 1):
        line = line.partition(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        context = f"{path}:{number}"
        requirement = _requirement(line, context)
        records.append(
            _record(
                requirement.name, _exact_pin(requirement, context), DependencyScope.UNKNOWN, True
            )
        )
    return _merge_records(records)


def _lock_inventory(
    path: Path,
    roots: list[tuple[Requirement, DependencyScope]],
    parents: dict[str, set[str]] | None = None,
) -> list[DependencyRecord]:
    """Walk a lockfile dependency graph from declared project dependencies."""
    data = _read_toml(path)
    packages = data.get("package")
    if not isinstance(packages, list):
        raise InventoryError(f"{path}: lockfile must contain package entries")
    by_name: dict[str, dict[str, Any]] = {}
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            raise InventoryError(f"{path}: malformed package entry")
        name = canonicalize_name(package["name"])
        if name in by_name:
            raise InventoryError(f"{path}: multiple locked entries for {name} are ambiguous")
        by_name[name] = package

    records: list[DependencyRecord] = []
    visited: set[tuple[str, DependencyScope]] = set()

    def walk(name: str, scope: DependencyScope, direct: bool) -> None:
        """Visit locked dependencies while preserving root scope and directness."""
        name = canonicalize_name(name)
        package = by_name.get(name)
        if package is None:
            raise InventoryError(f"{path}: missing locked package {name}")
        if "resolution-markers" in package or "marker" in package:
            raise InventoryError(f"{path}: conditional locked package {name} is unsupported")
        source = package.get("source")
        if path.name == "uv.lock" and source is None:
            raise InventoryError(f"{path}: missing package source for {name}")
        if source is not None:
            if not isinstance(source, dict):
                raise InventoryError(f"{path}: invalid source for {name}")
            if path.name == "uv.lock" and source.get("registry") != "https://pypi.org/simple":
                raise InventoryError(f"{path}: unsupported package source for {name}")
            if path.name == "poetry.lock":
                raise InventoryError(f"{path}: unsupported package source for {name}")
        records.append(
            _record(name, _version(package.get("version"), f"{path}: {name}"), scope, direct)
        )
        key = (name, scope)
        if key in visited:
            return
        visited.add(key)
        children = package.get("dependencies", [] if path.name == "uv.lock" else {})
        if path.name == "uv.lock":
            if not isinstance(children, list):
                raise InventoryError(f"{path}: dependencies for {name} must be a list")
            for child in children:
                if not isinstance(child, dict) or not isinstance(child.get("name"), str):
                    raise InventoryError(f"{path}: invalid dependency of {name}")
                if set(child) - {"name", "version"}:
                    raise InventoryError(
                        f"{path}: conditional or sourced dependency of {name} is unsupported"
                    )
                if parents is not None:
                    parents.setdefault(canonicalize_name(child["name"]), set()).add(name)
                walk(child["name"], scope, False)
                if "version" in child and _version(child["version"], str(path)) != _version(
                    by_name[canonicalize_name(child["name"])].get("version"), str(path)
                ):
                    raise InventoryError(f"{path}: inconsistent locked dependency version")
        else:
            if not isinstance(children, dict):
                raise InventoryError(f"{path}: dependencies for {name} must be a table")
            for child, constraint in children.items():
                if not isinstance(constraint, str):
                    raise InventoryError(f"{path}: conditional dependency {child} is unsupported")
                if parents is not None:
                    parents.setdefault(canonicalize_name(child), set()).add(name)
                walk(child, scope, False)
                version = _version(by_name[canonicalize_name(child)].get("version"), str(path))
                if not _poetry_specifier(constraint, f"{path}: {name}.{child}").contains(
                    version, prereleases=True
                ):
                    raise InventoryError(f"{path}: locked {child} does not satisfy {constraint}")

    for requirement, scope in roots:
        name = canonicalize_name(requirement.name)
        walk(name, scope, True)
        version = _version(by_name[name].get("version"), f"{path}: {name}")
        if requirement.specifier and not requirement.specifier.contains(version, prereleases=True):
            raise InventoryError(f"{path}: locked {name} {version} does not satisfy {requirement}")
    return _merge_records(records)


def inventory_dependencies(path: Path) -> list[DependencyRecord]:
    """Inventory a supported file, requiring lockfiles for unpinned declarations."""
    if path.suffix.casefold() in {".txt", ".in"}:
        return _parse_requirements(path)
    if path.name == "pyproject.toml":
        roots = _root_requirements(path)
        return _merge_records(
            [_record(req.name, _exact_pin(req, str(path)), scope, True) for req, scope in roots]
        )
    if path.name in {"uv.lock", "poetry.lock"}:
        roots = _root_requirements(path.with_name("pyproject.toml"))
        return _lock_inventory(path, roots)
    raise InventoryError(f"{path}: unsupported dependency file")


def inventory_with_parents(path: Path) -> tuple[list[DependencyRecord], dict[str, set[str]]]:
    """Inventory dependencies and preserve parent edges from supported lockfiles."""
    parents: dict[str, set[str]] = {}
    if path.name in {"uv.lock", "poetry.lock"}:
        roots = _root_requirements(path.with_name("pyproject.toml"))
        return _lock_inventory(path, roots, parents), parents
    return inventory_dependencies(path), parents
