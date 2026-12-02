"""Describe the Python environment used to resolve project dependencies."""

import platform
import re
from dataclasses import dataclass
from itertools import chain

from packaging.markers import default_environment
from packaging.tags import Tag, compatible_tags, cpython_tags, platform_tags, sys_tags


@dataclass(frozen=True)
class PythonTarget:
    """Keep marker values and wheel tags for one target interpreter."""

    version: str
    environment: dict[str, str]
    tags: tuple[Tag, ...]
    patch_assumed: bool


def python_target(version: str | None) -> PythonTarget:
    """Construct a target without requiring its interpreter to be installed."""
    environment = {key: str(value) for key, value in default_environment().items()}
    if version is None:
        return PythonTarget(platform.python_version(), environment, tuple(sys_tags()), False)
    match = re.fullmatch(r"([1-9])\.(\d{1,3})(?:\.(\d{1,3}))?", version)
    if match is None:
        raise ValueError("Python version must be MAJOR.MINOR or MAJOR.MINOR.PATCH")
    major, minor = int(match[1]), int(match[2])
    patch = int(match[3]) if match[3] is not None else 0
    full_version = f"{major}.{minor}.{patch}"
    environment.update(
        python_version=f"{major}.{minor}",
        python_full_version=full_version,
        implementation_name="cpython",
        implementation_version=full_version,
        platform_python_implementation="CPython",
    )
    platforms = tuple(platform_tags())
    interpreter = f"cp{major}{minor}"
    tags = tuple(
        chain(
            cpython_tags((major, minor), platforms=platforms),
            compatible_tags((major, minor), interpreter=interpreter, platforms=platforms),
        )
    )
    return PythonTarget(full_version, environment, tags, match[3] is None)
