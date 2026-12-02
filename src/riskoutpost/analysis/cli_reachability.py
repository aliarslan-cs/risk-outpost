"""Connect CLI findings to verified project-wide Python call-graph analysis."""

import time
from pathlib import Path, PurePosixPath
from shutil import copyfile
from tempfile import TemporaryDirectory

from packaging.tags import Tag
from packaging.utils import canonicalize_name
from packaging.version import Version

from riskoutpost.analysis.cli_python_snapshot import (
    _MAX_FILES,
    _MAX_TOTAL,
    SnapshotError,
    _copy_project,
    _extract_wheel,
    _lock_hashes,
    _wheel,
)
from riskoutpost.analysis.python_call_graph import (
    PythonCallGraphAnalyzer,
    TrustedPythonSnapshot,
)
from riskoutpost.analysis.python_reachability import (
    LocalPythonReachabilityAnalyzer,
    PythonReachabilityAnalyzer,
)
from riskoutpost.analysis.vulnerable_locations import LocationMapping, VulnerableLocations
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    DependencyRecord,
    ReachabilityEvidence,
    ReachabilityState,
)


class CLIReachabilityAnalyzer:
    """Prepare a verified snapshot lazily and analyze each advisory."""

    def __init__(
        self,
        repository: Path,
        commit: str | None,
        dependencies: list[DependencyRecord],
        manifest: str | None,
        mappings: list[LocationMapping],
        root: Path,
        wheelhouse: Path | None,
        source_wheels: dict[tuple[str, str], dict[str, str]] | None = None,
        target_tags: tuple[Tag, ...] | None = None,
    ) -> None:
        """Bind one run to its project, inventory, mappings and temporary workspace."""
        self._repository = repository
        self._commit = commit
        self._dependencies = dependencies
        self._manifest = manifest
        self._locations = VulnerableLocations(mappings)
        self._root = root
        self._wheelhouse = wheelhouse
        self._source_wheels = source_wheels
        self._target_tags = target_tags
        self._snapshot: TrustedPythonSnapshot | None = None
        self._errors: dict[tuple[str, str], str] = {}
        self._preparation_error: str | None = None

    def _prepare(self, preferred: DependencyRecord) -> None:
        """Copy the project and provision hash-verified wheels without running them."""
        try:
            hashes = (
                self._source_wheels
                if self._source_wheels is not None
                else _lock_hashes(self._repository, self._commit, self._manifest)
            )
            entries = _copy_project(self._repository, self._commit, self._root)
            packages: list[tuple[str, str]] = []
            package_files: list[tuple[str, str]] = []
            total = sum((self._root / entry.path).stat().st_size for entry in entries)
            ordered = sorted(
                self._dependencies,
                key=lambda item: (item.name != preferred.name, item.name),
            )
            deadline = time.monotonic() + 120
            for index, dependency in enumerate(ordered):
                key = (canonicalize_name(dependency.name), str(Version(dependency.version)))
                if index >= 128 or time.monotonic() >= deadline:
                    self._errors[key] = "Dependency source provisioning limit exceeded"
                    continue
                try:
                    _, data = _wheel(
                        dependency, hashes.get(key, {}), self._wheelhouse, self._target_tags
                    )
                except SnapshotError as exc:
                    self._errors[key] = str(exc)
                    continue
                with TemporaryDirectory(prefix="riskoutpost-wheel-") as directory:
                    stage = Path(directory)
                    try:
                        paths = _extract_wheel(dependency, data, stage)
                        if len(entries) + len(package_files) + len(paths) > _MAX_FILES:
                            raise SnapshotError("Snapshot has too many Python files")
                        size = sum((stage / path).stat().st_size for path in paths)
                        if total + size > _MAX_TOTAL:
                            raise SnapshotError("Snapshot source exceeds the size limit")
                        for path in paths:
                            destination = self._root.joinpath(*PurePosixPath(path).parts)
                            if destination.exists() or any(
                                parent.is_file()
                                for parent in destination.parents
                                if parent != self._root and parent.is_relative_to(self._root)
                            ):
                                raise SnapshotError(
                                    "Wheel source overlaps project or another dependency"
                                )
                    except SnapshotError as exc:
                        self._errors[key] = str(exc)
                        continue
                    # Publish only a fully validated wheel; partial copies invalidate the snapshot.
                    for path in paths:
                        destination = self._root.joinpath(*PurePosixPath(path).parts)
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        copyfile(stage / path, destination)
                    total += size
                packages.append((dependency.name, dependency.version))
                package_files.extend((dependency.name, path) for path in paths)
            self._snapshot = TrustedPythonSnapshot(
                repository=self._repository,
                commit_sha=self._commit,
                source_root=self._root,
                entry_points=entries,
                packages=tuple(packages),
                vulnerable_symbols=(),
                project_wide=True,
                package_files=tuple(package_files),
            )
        except (SnapshotError, OSError) as exc:
            self._preparation_error = str(exc)

    def _unknown(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence, reason: str
    ) -> ReachabilityEvidence:
        """Retain informational references while explaining inconclusive reachability."""
        if self._commit is None:
            evidence = LocalPythonReachabilityAnalyzer(production_only=True).analyze(
                self._repository, dependency
            )
        else:
            evidence = PythonReachabilityAnalyzer(production_only=True).analyze(
                self._repository, self._commit, dependency, advisory
            )
        return evidence.model_copy(update={
            "unknown_reason": reason,
            "analysis_scope": (
                f"{evidence.analysis_scope}; CLI excludes conventional test, development "
                "and environment paths"
            ),
        })

    def analyze(
        self,
        repository: Path,
        commit: str | None,
        dependency: DependencyRecord,
        advisory: AdvisoryEvidence,
    ) -> ReachabilityEvidence:
        """Return a possible project-wide call path or an explicit unknown."""
        if repository != self._repository or commit != self._commit:
            raise ValueError("Reachability request differs from the configured project")
        symbols, reason = self._locations.find(dependency, advisory)
        if not symbols:
            return self._unknown(dependency, advisory, reason)
        if self._snapshot is None and self._preparation_error is None:
            self._prepare(dependency)
        if self._preparation_error is not None:
            return self._unknown(dependency, advisory, self._preparation_error)
        assert self._snapshot is not None
        key = (canonicalize_name(dependency.name), str(Version(dependency.version)))
        if key in self._errors:
            return self._unknown(
                dependency, advisory, f"Dependency source unavailable: {self._errors[key]}"
            )
        from dataclasses import replace

        snapshot = replace(self._snapshot, vulnerable_symbols=symbols)
        result = PythonCallGraphAnalyzer(snapshot).analyze(repository, commit, dependency, advisory)
        result = result.model_copy(update={
            "analysis_scope": (
                f"{result.analysis_scope}; CLI excludes conventional test, development "
                "and environment paths"
            ),
        })
        if self._source_wheels is not None:
            origin = (
                "caller-supplied wheelhouse"
                if self._wheelhouse is not None
                else "PyPI SHA-256 metadata"
            )
            result = result.model_copy(
                update={
                    "analysis_scope": (
                        f"{result.analysis_scope}; requirements wheel from {origin}; "
                        "the installed artifact is not verified"
                    )
                }
            )
        if result.state is ReachabilityState.UNKNOWN:
            references = self._unknown(
                dependency, advisory, result.unknown_reason or "Analysis failed"
            )
            return result.model_copy(update={"call_sites": references.call_sites})
        if self._errors:
            return result.model_copy(
                update={
                    "analysis_scope": (
                        f"{result.analysis_scope}; {len(self._errors)} other dependency "
                        "source(s) unavailable"
                    )
                }
            )
        return result
