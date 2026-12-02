"""Gather CI evidence deterministically from a local checkout without an LLM."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypeVar

from packaging.utils import canonicalize_name

from riskoutpost.analysis.cli_reachability import CLIReachabilityAnalyzer
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.python_reachability import (
    LocalPythonReachabilityAnalyzer,
    PythonReachabilityAnalyzer,
    _git,
    _GitError,
)
from riskoutpost.domain.ci import (
    AdvisoryLookup,
    CIEvidence,
    FindingSignals,
    ProposedCandidate,
    advisory_cves,
    source_lookup_key,
)
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CacheMetadata,
    CvssEvidence,
    DependencyRecord,
    EpssEvidence,
    EvidenceLookupStatus,
    EvidenceSourceState,
    KevEvidence,
)
from riskoutpost.intelligence import epss, kev, nvd, osv
from riskoutpost.intelligence.cache import CachedResult, IntelligenceCache

POLICY_VERSION = "1.0"
ANALYZER_VERSION = "1.0"
_KEV_CATALOG_MAX_AGE = timedelta(days=30)
_PROVIDER_ERRORS = (osv.OSVError, nvd.NVDError, epss.EPSSError, kev.KEVError)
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
    repository: Path, commit_sha: str, manifest: str | None, ecosystem: str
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
            return inventory_dependencies(Path(directory) / name, ecosystem=ecosystem)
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
        analyzer: (
            LocalPythonReachabilityAnalyzer | PythonReachabilityAnalyzer | CLIReachabilityAnalyzer
        ),
        inventory_warning: str | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        """Bind the workflow to one checkout, manifest, and provider set."""
        self._repository = repository
        self._dependencies = dependencies
        self._cache = cache
        self._analyzer = analyzer
        self._inventory_warning = inventory_warning
        self._progress = progress

    def collect(self, repository: str, commit_sha: str | None) -> CIEvidence:
        """Return observed evidence; provider failures become explicit unavailable lookups."""
        if repository != str(self._repository):
            raise ValueError("CI request differs from the configured repository")
        now = datetime.now(UTC)
        observed: dict[str, datetime] = {}
        errors: dict[str, str] = {}
        lookups: dict[str, list[EvidenceLookupStatus]] = {
            name: [] for name in ("OSV", "NVD", "EPSS", "KEV")
        }
        advisory_lookups: list[AdvisoryLookup] = []
        signals: list[FindingSignals] = []
        dependencies = self._dependencies
        observed["inventory"] = now
        if self._inventory_warning is not None:
            errors["inventory"] = self._inventory_warning

        for index, dependency in enumerate(dependencies or []):
            if self._progress is not None:
                self._progress(
                    f"Checking advisories {index + 1}/{len(dependencies)}: "
                    f"{dependency.name} {dependency.version}"
                )
            advisories = self._collect_dependency(
                dependency, commit_sha, now, observed, lookups, signals
            )
            advisory_lookups.append(AdvisoryLookup(dependency=dependency, advisories=advisories))

        return CIEvidence(
            commit_sha=commit_sha,
            dependencies=dependencies,
            advisory_lookups=advisory_lookups,
            signals=signals,
            source_errors=errors,
            source_observed_at=observed,
            # Sources with no lookups are not required, e.g. NVD/EPSS/KEV when no CVE exists.
            source_lookups={name: items for name, items in lookups.items() if items},
            recommendation=None,
        )

    def _collect_dependency(
        self,
        dependency: DependencyRecord,
        commit_sha: str | None,
        now: datetime,
        observed: dict[str, datetime],
        lookups: dict[str, list[EvidenceLookupStatus]],
        signals: list[FindingSignals],
    ) -> list[AdvisoryEvidence] | None:
        """Collect advisories and per-advisory signals for one dependency."""
        status, cached = self._lookup(
            "query_osv",
            {"dependency": dependency.model_dump(mode="json")},
            partial(self._cache.query_advisories, dependency),
        )
        _record(lookups, "OSV", status)
        if cached is None:
            return None
        observed["OSV"] = now
        result = cached.value
        for advisory in result:
            signals.append(
                self._collect_signals(dependency, advisory, commit_sha, now, observed, lookups)
            )
        return result

    def _collect_signals(
        self,
        dependency: DependencyRecord,
        advisory: AdvisoryEvidence,
        commit_sha: str | None,
        now: datetime,
        observed: dict[str, datetime],
        lookups: dict[str, list[EvidenceLookupStatus]],
    ) -> FindingSignals:
        """Gather reachability and CVE-level intelligence for one advisory."""
        if self._progress is not None:
            self._progress(
                f"Checking reachability: {dependency.name} {dependency.version} "
                f"({advisory.advisory_id})"
            )
        if isinstance(self._analyzer, CLIReachabilityAnalyzer):
            reachability = self._analyzer.analyze(
                self._repository, commit_sha, dependency, advisory
            )
        elif isinstance(self._analyzer, PythonReachabilityAnalyzer):
            if commit_sha is None:
                raise ValueError("Commit reachability requires a commit")
            reachability = self._analyzer.analyze(
                self._repository, commit_sha, dependency, advisory
            )
        else:
            if commit_sha is not None:
                raise ValueError("Local reachability cannot analyze a commit")
            reachability = self._analyzer.analyze(self._repository, dependency)
        observed["reachability"] = now
        cvss: list[CvssEvidence] = []
        epss_scores: list[EpssEvidence] = []
        kev_records: list[KevEvidence] = []
        for cve in advisory_cves(advisory):
            if self._progress is not None:
                self._progress(f"Checking CVE intelligence: {cve}")
            status, nvd_cached = self._lookup(
                "get_nvd_cvss", {"cve_id": cve}, partial(self._cache.get_cvss, cve)
            )
            _record(lookups, "NVD", status)
            if nvd_cached is not None:
                observed["NVD"] = now
                cvss.extend(metric.evidence for metric in nvd_cached.value.metrics)
            status, epss_cached = self._lookup(
                "get_epss_score", {"cve_id": cve}, partial(self._cache.get_score, cve)
            )
            _record(lookups, "EPSS", status)
            if epss_cached is not None:
                observed["EPSS"] = now
                if epss_cached.value.evidence is not None:
                    epss_scores.append(epss_cached.value.evidence)
            status, kev_cached = self._lookup(
                "get_kev_status", {"cve_id": cve}, partial(self._cache.get_kev, cve)
            )
            if kev_cached is not None:
                status = self._with_kev_expiry(status, kev_cached)
                observed["KEV"] = now
                kev_records.append(kev_cached.value.evidence)
            _record(lookups, "KEV", status)
        listed_kev = [item for item in kev_records if item.listed]
        kev = listed_kev[0] if listed_kev else next(iter(kev_records), None)
        return FindingSignals(
            dependency=dependency,
            advisory_id=advisory.advisory_id,
            reachability=reachability,
            cvss=max(cvss, key=lambda item: item.score, default=None),
            epss=max(epss_scores, key=lambda item: item.score, default=None),
            kev=kev,
        )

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

    @staticmethod
    def _with_kev_expiry(
        status: EvidenceLookupStatus, cached: CachedResult[kev.KEVResult]
    ) -> EvidenceLookupStatus:
        """Attach the catalog expiry that the evaluator requires for KEV evidence."""
        if status.cache is None:
            return status
        expires = cached.value.catalog_released_at + _KEV_CATALOG_MAX_AGE
        return status.model_copy(
            update={"cache": status.cache.model_copy(update={"provider_expires_at": expires})}
        )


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
