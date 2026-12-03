"""Gather CI evidence deterministically from a local checkout without an LLM."""

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypeVar

from packaging.utils import canonicalize_name

from riskoutpost.analysis.git_access import _git, _GitError
from riskoutpost.analysis.inventory import inventory_dependencies, inventory_with_parents
from riskoutpost.domain.ci import (
    AdvisoryLookup,
    CIEvidence,
    ProposedCandidate,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CacheMetadata,
    DependencyRecord,
    EvidenceLookupStatus,
    EvidenceSourceState,
)
from riskoutpost.intelligence import osv
from riskoutpost.intelligence.cache import CachedResult, IntelligenceCache

POLICY_VERSION = "1.0"
ANALYZER_VERSION = "1.0"
_PROVIDER_ERRORS = (osv.OSVError,)
_T = TypeVar("_T")


def resolve_manifest(repository: Path, manifest: str | None) -> Path:
    """Find a supported local manifest without following paths outside the project."""
    root = repository.resolve(strict=True)
    names = (
        [manifest] if manifest else ["uv.lock", "poetry.lock", "requirements.txt", "pyproject.toml"]
    )
    for name in names:
        candidate = (root / name).resolve(strict=False)
        if not candidate.is_relative_to(root):
            raise ValueError("Manifest must be inside the repository")
        if candidate.is_file():
            if candidate.name in {"uv.lock", "poetry.lock"}:
                root_manifest = candidate.with_name("pyproject.toml").resolve(strict=False)
                if not root_manifest.is_relative_to(root):
                    raise ValueError("Lockfile pyproject.toml must be inside the repository")
            return candidate
    raise ValueError("Supported manifest not found in the project directory")


def _commit_manifest(
    repository: Path, commit_sha: str, manifest: str | None
) -> tuple[dict[str, str], str]:
    """Validate a commit and locate its selected manifest."""
    root = repository.resolve(strict=True)
    try:
        top = Path(_git(root, "rev-parse", "--show-toplevel", limit=4096).decode().strip())
        if top.resolve(strict=True) != root:
            raise ValueError("Commit mode requires the Git checkout root")
        actual = _git(root, "rev-parse", "--verify", f"{commit_sha}^{{commit}}", limit=128)
        if actual.strip().decode("ascii") != commit_sha:
            raise ValueError("Commit is not available in the repository")
        tree = _git(root, "ls-tree", "-r", "-z", commit_sha, limit=8 * 1024 * 1024)
        entries: dict[str, str] = {}
        for record in tree.split(b"\0"):
            if record:
                metadata, raw_path = record.split(b"\t", 1)
                mode, kind, object_id = metadata.decode("ascii").split(" ")
                if kind == "blob" and mode in {"100644", "100755"}:
                    entries[raw_path.decode("utf-8")] = object_id
    except (_GitError, UnicodeError) as exc:
        raise ValueError("Cannot read the requested repository commit") from exc

    if manifest:
        candidate = (root / manifest).resolve(strict=False)
        if not candidate.is_relative_to(root):
            raise ValueError("Manifest must be inside the repository")
        relative = candidate.relative_to(root).as_posix()
    else:
        relative = next(
            (
                name
                for name in ("uv.lock", "poetry.lock", "requirements.txt", "pyproject.toml")
                if name in entries
            ),
            "",
        )
    if relative not in entries:
        raise ValueError("Supported manifest not found in the requested commit")
    return entries, relative


def resolve_manifest_at_commit(repository: Path, commit_sha: str, manifest: str | None) -> str:
    """Return the manifest path selected from the requested Git commit."""
    _, relative = _commit_manifest(repository, commit_sha, manifest)
    return relative


def inventory_at_commit(
    repository: Path,
    commit_sha: str,
    manifest: str | None,
    ecosystem: str,
    *,
    parents: dict[str, set[str]] | None = None,
) -> list[DependencyRecord]:
    """Inventory only manifest blobs from the specified commit."""
    root = repository.resolve(strict=True)
    entries, relative = _commit_manifest(root, commit_sha, manifest)
    name = Path(relative).name
    names = [relative]
    if name in {"uv.lock", "poetry.lock"}:
        names.append(str(Path(relative).with_name("pyproject.toml")).replace("\\", "/"))
    if any(item not in entries for item in names):
        raise ValueError("Lockfile requires a committed pyproject.toml")
    try:
        with TemporaryDirectory(prefix="riskoutpost-inventory-") as directory:
            for item in names:
                content = _git(root, "cat-file", "blob", entries[item], limit=8 * 1024 * 1024)
                (Path(directory) / Path(item).name).write_bytes(content)
            path = Path(directory) / name
            if parents is None:
                return inventory_dependencies(path, ecosystem=ecosystem)
            dependencies, found_parents = inventory_with_parents(path, ecosystem=ecosystem)
            parents.update(found_parents)
            return dependencies
    except _GitError as exc:
        raise ValueError("Cannot read committed manifest") from exc


def match_proposed_dependency(
    dependencies: list[DependencyRecord], ecosystem: str, name: str
) -> DependencyRecord:
    """Return the single inventoried dependency named by a developer proposal."""
    wanted = canonicalize_name(name)
    matches = [
        item
        for item in dependencies
        if item.ecosystem == ecosystem and canonicalize_name(item.name) == wanted
    ]
    if len(matches) != 1:
        raise ValueError(
            f"Proposed dependency {ecosystem}:{name} must match exactly one inventoried dependency"
        )
    return matches[0]


def _record(
    lookups: dict[str, list[EvidenceLookupStatus]], name: str, status: EvidenceLookupStatus
) -> None:
    """Keep one status per lookup, preserving any failure across repeated requests."""
    for index, item in enumerate(lookups[name]):
        if item.lookup == status.lookup:
            if status.state is not EvidenceSourceState.AVAILABLE:
                lookups[name][index] = status
            return
    lookups[name].append(status)


class LocalCIEvidenceWorkflow:
    """Collect evidence from a local checkout and the cached intelligence providers."""

    def __init__(
        self,
        *,
        repository: Path,
        dependencies: list[DependencyRecord],
        cache: IntelligenceCache,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        """Bind the workflow to one checkout, manifest, and provider set."""
        self._repository = repository
        self._dependencies = dependencies
        self._cache = cache
        self._progress = progress

    def collect(self, repository: str, commit_sha: str | None) -> CIEvidence:
        """Return observed evidence; provider failures become explicit unavailable lookups."""
        if repository != str(self._repository):
            raise ValueError("CI request differs from the configured repository")
        now = datetime.now(UTC)
        observed: dict[str, datetime] = {}
        errors: dict[str, str] = {}
        lookups: dict[str, list[EvidenceLookupStatus]] = {"OSV": []}
        advisory_lookups: list[AdvisoryLookup] = []
        dependencies = self._dependencies
        observed["inventory"] = now

        for index, dependency in enumerate(dependencies or []):
            if self._progress is not None:
                self._progress(
                    f"Checking advisories {index + 1}/{len(dependencies)}: "
                    f"{dependency.name} {dependency.version}"
                )
            advisories = self._collect_dependency(dependency, now, observed, lookups)
            advisory_lookups.append(AdvisoryLookup(dependency=dependency, advisories=advisories))

        return CIEvidence(
            commit_sha=commit_sha,
            dependencies=dependencies,
            advisory_lookups=advisory_lookups,
            source_errors=errors,
            source_observed_at=observed,
            source_lookups={name: items for name, items in lookups.items() if items},
            recommendation=None,
        )

    def _collect_dependency(
        self,
        dependency: DependencyRecord,
        now: datetime,
        observed: dict[str, datetime],
        lookups: dict[str, list[EvidenceLookupStatus]],
    ) -> list[AdvisoryEvidence] | None:
        """Collect advisory evidence for one dependency."""
        status, cached = self._lookup(
            "query_osv",
            {"dependency": dependency.model_dump(mode="json")},
            partial(self._cache.query_advisories, dependency),
        )
        _record(lookups, "OSV", status)
        if cached is None:
            return None
        observed["OSV"] = now
        return cached.value

    def _lookup(
        self,
        tool: str,
        arguments: dict[str, object],
        fetch: Callable[[], CachedResult[_T]],
    ) -> tuple[EvidenceLookupStatus, CachedResult[_T] | None]:
        """Fetch one provider result and record its per-lookup status, failures included."""
        lookup = source_lookup_key(tool, arguments)
        try:
            cached = fetch()
        except _PROVIDER_ERRORS as exc:
            message = (str(exc) or type(exc).__name__)[:1024]
            return (
                EvidenceLookupStatus(
                    lookup=lookup, state=EvidenceSourceState.UNAVAILABLE, error=message
                ),
                None,
            )
        status = EvidenceLookupStatus(
            lookup=lookup,
            state=EvidenceSourceState.AVAILABLE,
            observed_at=cached.retrieved_at,
            cache=CacheMetadata(
                retrieved_at=cached.retrieved_at,
                age_seconds=cached.age_seconds,
                cache_hit=cached.cache_hit,
                ttl_seconds=self._cache.ttl_seconds,
            ),
        )
        return status, cached


def build_proposed_candidates(
    dependencies: list[DependencyRecord],
    ecosystem: str,
    proposals: list[tuple[str, str, str, str]],
) -> list[ProposedCandidate]:
    """Bind developer-proposed upgrades to inventoried dependencies and advisories."""
    return [
        ProposedCandidate(
            dependency=match_proposed_dependency(dependencies, eco, name),
            advisory_id=advisory_id,
            target_version=target_version,
            relies_on_candidate=True,
        )
        for eco, name, advisory_id, target_version in proposals
    ]
