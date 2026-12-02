"""Look up PyPI project releases using the public JSON API."""

import json
from datetime import UTC, datetime
from typing import Annotated
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import AnyHttpUrl, BaseModel, Field, StringConstraints, ValidationError

from riskoutpost.domain.models import DependencyRecord, DomainModel, EvidenceProvenance
from riskoutpost.domain.ports import PackageRegistry, RegistryVersionEvidence
from riskoutpost.settings import get_settings

_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_MAX_INPUT_LENGTH = 256


class PyPIError(RuntimeError):
    """Report unavailable, oversized, or invalid PyPI metadata."""


class PyPIRelease(DomainModel):
    """Record a release and whether it has a non-yanked distribution file."""

    version: str
    available: bool


class PyPIProject(DomainModel):
    """Describe a project's presence and its release availability."""

    name: str
    exists: bool
    releases: list[PyPIRelease]
    provenance: EvidenceProvenance


class _ProjectInfo(BaseModel):
    """Validate the project identity returned by PyPI."""

    name: str = Field(min_length=1, max_length=_MAX_INPUT_LENGTH)


class _File(BaseModel):
    """Validate the fields needed to identify an available distribution."""

    filename: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
    yanked: bool = Field(strict=True)


class _Response(BaseModel):
    """Validate the complete set of PyPI release entries."""

    info: _ProjectInfo
    releases: dict[str, list[_File]]


class PyPIRegistry(PackageRegistry):
    """Look up PyPI projects and implement the package-registry contract."""

    def latest_available_version(self, name: str) -> str:
        """Return the newest non-yanked stable release or report its absence."""
        project = self.get_project(name)
        releases = [
            release.version
            for release in project.releases
            if release.available and not Version(release.version).is_prerelease
        ]
        if not releases:
            raise PyPIError(f"No available stable PyPI release found for {project.name}")
        return max(releases, key=Version)

    def get_project(self, name: str) -> PyPIProject:
        """Return a project's releases or an explicit missing-project result."""
        if len(name) > _MAX_INPUT_LENGTH:
            raise ValueError("PyPI package name is too long")
        try:
            normalized = canonicalize_name(name, validate=True)
        except InvalidName as exc:
            raise ValueError("Invalid PyPI package name") from exc
        url = f"https://pypi.org/pypi/{quote(normalized, safe='')}/json"
        request = Request(url, headers={"Accept": "application/json"})
        try:
            with urlopen(request, timeout=get_settings().provider_timeout_seconds) as response:
                body = response.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            if exc.code != 404:
                raise PyPIError(f"PyPI request failed with HTTP {exc.code}") from exc
            provenance = EvidenceProvenance(
                provider="PyPI", retrieved_at=datetime.now(UTC), source_url=AnyHttpUrl(url)
            )
            return PyPIProject(name=normalized, exists=False, releases=[], provenance=provenance)
        except (URLError, TimeoutError, OSError) as exc:
            raise PyPIError("PyPI request unavailable") from exc
        if len(body) > _MAX_RESPONSE_BYTES:
            raise PyPIError("PyPI response exceeds the size limit")
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise PyPIError("Invalid PyPI project metadata") from exc
        try:
            data = _Response.model_validate(payload)
            if canonicalize_name(data.info.name, validate=True) != normalized:
                raise PyPIError("PyPI returned a different project")
            releases = []
            for version, files in data.releases.items():
                if len(version) > _MAX_INPUT_LENGTH:
                    raise PyPIError("PyPI release version exceeds the size limit")
                Version(version)
                releases.append(
                    PyPIRelease(version=version, available=any(not item.yanked for item in files))
                )
            releases.sort(key=lambda release: Version(release.version))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValidationError,
            InvalidName,
            InvalidVersion,
        ) as exc:
            raise PyPIError("Invalid PyPI project metadata") from exc
        provenance = EvidenceProvenance(
            provider="PyPI", retrieved_at=datetime.now(UTC), source_url=AnyHttpUrl(url)
        )
        return PyPIProject(name=normalized, exists=True, releases=releases, provenance=provenance)

    def check_version(self, dependency: DependencyRecord, version: str) -> RegistryVersionEvidence:
        """Check release existence using PyPI's normalized version semantics."""
        if dependency.ecosystem != "PyPI":
            raise ValueError("PyPI registry requires a PyPI dependency")
        if len(version) > _MAX_INPUT_LENGTH:
            raise ValueError("PyPI version is too long")
        try:
            target = Version(version)
        except InvalidVersion as exc:
            raise ValueError("Invalid PyPI version") from exc
        project = self.get_project(dependency.name)
        return RegistryVersionEvidence(
            exists=any(Version(release.version) == target for release in project.releases),
            provenance=project.provenance,
        )
