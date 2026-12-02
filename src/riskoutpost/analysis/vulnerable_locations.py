"""Find advisory-specific Python functions from CVE records or project configuration."""

import json
import re
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import yaml  # type: ignore[import-untyped]
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import Field, TypeAdapter

from riskoutpost.analysis.python_call_graph import VulnerableSymbol
from riskoutpost.analysis.python_reachability import _git, _GitError
from riskoutpost.domain.ci import advisory_cves
from riskoutpost.domain.models import AdvisoryEvidence, DependencyRecord, DomainModel
from riskoutpost.settings import get_settings

_CONFIG = ".riskoutpost.yml"
_MAX_CONFIG = 64 * 1024
_MAX_RESPONSE = 2 * 1024 * 1024
_MAX_CVES = 16
_SYMBOL = r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"


class LocationMapping(DomainModel):
    """Associate one reviewed function with an advisory and exact package version."""

    advisory: str = Field(min_length=1, max_length=256)
    package: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=256)
    function: str = Field(pattern=_SYMBOL, max_length=256)
    provenance: str = Field(min_length=1, max_length=235)


def load_location_mappings(repository: Path, commit_sha: str | None) -> list[LocationMapping]:
    """Load and validate the optional project mapping from the selected snapshot."""
    try:
        if commit_sha is not None:
            entry = _git(repository, "ls-tree", "-z", commit_sha, "--", _CONFIG, limit=4096)
            if not entry:
                return []
            metadata, name = entry.rstrip(b"\0").split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            if name != _CONFIG.encode() or kind != "blob" or mode not in {"100644", "100755"}:
                raise ValueError(f"Committed {_CONFIG} must be a regular file")
            content = _git(repository, "cat-file", "blob", object_id, limit=_MAX_CONFIG)
        else:
            path = repository / _CONFIG
            if path.is_symlink():
                raise ValueError(f"{_CONFIG} must not be a symlink")
            try:
                with path.open("rb") as stream:
                    content = stream.read(_MAX_CONFIG + 1)
            except FileNotFoundError:
                return []
            if len(content) > _MAX_CONFIG:
                raise ValueError(f"{_CONFIG} exceeds the size limit")
        document = yaml.safe_load(content)
    except (_GitError, OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot read {_CONFIG}: {exc}") from exc
    if not isinstance(document, dict) or set(document) != {"vulnerable_functions"}:
        raise ValueError(f"{_CONFIG} must contain only a vulnerable_functions list")
    mappings = TypeAdapter(list[LocationMapping]).validate_python(document["vulnerable_functions"])
    if len(mappings) > 500:
        raise ValueError(f"{_CONFIG} has too many mappings")
    keys = [
        (item.advisory, canonicalize_name(item.package), item.version, item.function)
        for item in mappings
    ]
    if len(set(keys)) != len(keys):
        raise ValueError(f"{_CONFIG} contains duplicate mappings")
    try:
        for item in mappings:
            Version(item.version)
    except InvalidVersion as exc:
        raise ValueError(f"{_CONFIG} contains an invalid package version") from exc
    return mappings


class CVELocationError(RuntimeError):
    """Report an unavailable or malformed CVE record."""


def _cve_record(cve: str) -> dict:
    """Fetch one public CVE record without sending repository source."""
    url = f"https://cveawg.mitre.org/api/cve/{cve}"
    try:
        with urlopen(
            Request(url, headers={"Accept": "application/json"}),
            timeout=get_settings().provider_timeout_seconds,
        ) as response:
            body = response.read(_MAX_RESPONSE + 1)
    except (URLError, TimeoutError, OSError) as exc:
        raise CVELocationError(f"CVE record {cve} unavailable") from exc
    if len(body) > _MAX_RESPONSE:
        raise CVELocationError(f"CVE record {cve} exceeds the size limit")
    try:
        data = json.loads(body)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CVELocationError(f"CVE record {cve} is invalid") from exc
    if not isinstance(data, dict):
        raise CVELocationError(f"CVE record {cve} is invalid")
    metadata = data.get("cveMetadata")
    if (
        not isinstance(metadata, dict)
        or metadata.get("cveId") != cve
        or metadata.get("state") != "PUBLISHED"
        or not isinstance(data.get("dataVersion"), str)
        or not data["dataVersion"].startswith("5.")
    ):
        raise CVELocationError(f"CVE record {cve} has an unexpected identity or format")
    return data


def _exact_cve_version(items: list, version: str) -> bool:
    """Require one unambiguous exact affected version and no unsupported ranges."""
    try:
        target = Version(version)
        matches = []
        for item in items:
            if (
                not isinstance(item, dict)
                or item.get("status") not in ("affected", "unaffected", "unknown")
                or item.get("versionType") not in (None, "semver", "python", "pep440", "pypi")
                or any(key in item for key in ("lessThan", "lessThanOrEqual", "changes"))
                or not isinstance(item.get("version"), str)
            ):
                return False
            if Version(item["version"]) == target:
                matches.append(item["status"])
        return matches == ["affected"]
    except InvalidVersion:
        return False


def _record_symbols(
    record: dict, cve: str, dependency: DependencyRecord, advisory_id: str
) -> list[VulnerableSymbol]:
    """Use only CVE routines bound to the exact PyPI package and version."""
    containers = record.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    affected = cna.get("affected") if isinstance(cna, dict) else None
    if not isinstance(affected, list):
        raise CVELocationError(f"CVE record {cve} has no valid affected products")
    symbols: list[VulnerableSymbol] = []
    for product in affected:
        if not isinstance(product, dict):
            raise CVELocationError(f"CVE record {cve} has invalid affected products")
        package = product.get("packageName")
        collection = product.get("collectionURL")
        if (
            not isinstance(package, str)
            or canonicalize_name(package) != canonicalize_name(dependency.name)
            or not isinstance(collection, str)
            or collection.rstrip("/") != "https://pypi.org"
        ):
            continue
        versions = product.get("versions")
        if not isinstance(versions, list):
            continue
        if not _exact_cve_version(versions, dependency.version):
            continue
        routines = product.get("programRoutines", [])
        if not isinstance(routines, list):
            raise CVELocationError(f"CVE record {cve} has invalid routines")
        for routine in routines:
            name = routine.get("name") if isinstance(routine, dict) else None
            if isinstance(name, str) and len(name) <= 256 and re.fullmatch(_SYMBOL, name):
                symbols.append(
                    VulnerableSymbol(
                        advisory_id,
                        dependency.name,
                        dependency.version,
                        name,
                        f"https://www.cve.org/CVERecord?id={cve}",
                    )
                )
    return symbols


class VulnerableLocations:
    """Resolve advisory locations, caching public CVE records for one run."""

    def __init__(self, mappings: list[LocationMapping]) -> None:
        """Store reviewed project mappings."""
        self._mappings = mappings
        self._records: dict[str, dict | CVELocationError] = {}

    def find(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence
    ) -> tuple[tuple[VulnerableSymbol, ...], str]:
        """Return reliable CVE routines and reviewed fallback mappings."""
        symbols: list[VulnerableSymbol] = []
        failures: list[str] = []
        cves = advisory_cves(advisory)
        if len(cves) > _MAX_CVES or any(len(cve) > 64 for cve in cves):
            failures.append("CVE identifiers exceed the lookup limit")
            cves = []
        for cve in cves:
            if cve not in self._records:
                try:
                    self._records[cve] = _cve_record(cve)
                except CVELocationError as exc:
                    self._records[cve] = exc
            record = self._records[cve]
            if isinstance(record, CVELocationError):
                failures.append(str(record))
            else:
                try:
                    symbols.extend(_record_symbols(record, cve, dependency, advisory.advisory_id))
                except CVELocationError as exc:
                    failures.append(str(exc))
        ids = {advisory.advisory_id, *advisory.aliases}
        for item in self._mappings:
            if (
                item.advisory in ids
                and canonicalize_name(item.package) == canonicalize_name(dependency.name)
                and Version(item.version) == Version(dependency.version)
            ):
                symbols.append(
                    VulnerableSymbol(
                        advisory.advisory_id,
                        dependency.name,
                        dependency.version,
                        item.function,
                        f"{_CONFIG}: {item.provenance}",
                    )
                )
        unique: dict[str, VulnerableSymbol] = {}
        for symbol in symbols:
            unique.setdefault(symbol.symbol, symbol)
        if unique:
            return tuple(unique.values()), ""
        detail = f" ({'; '.join(failures)})" if failures else ""
        return (), f"No reliable vulnerable-function mapping is available{detail}"
