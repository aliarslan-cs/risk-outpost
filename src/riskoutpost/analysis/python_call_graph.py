"""Analyze trusted Python source snapshots with a bounded PyCG subprocess."""

import ast
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from itertools import islice
from pathlib import Path, PurePosixPath
from typing import Literal

from packaging.utils import canonicalize_name
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from riskoutpost.analysis.python_reachability import _git, _GitError
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CallSite,
    DependencyRecord,
    DependencyScope,
    ReachabilityEvidence,
    ReachabilityState,
)
from riskoutpost.domain.ports import ReachabilityAnalyzer

_TIMEOUT = 60
_MAX_OUTPUT = 8 * 1024 * 1024
_MAX_FILES = 500
_MAX_FILE = 1024 * 1024
_MAX_SOURCE = 8 * 1024 * 1024


@dataclass(frozen=True)
class PythonEntryPoint:
    """Identify a trusted snapshot entry point and its usage scope."""

    path: str
    scope: Literal[DependencyScope.RUNTIME, DependencyScope.TEST, DependencyScope.DEVELOPMENT]


@dataclass(frozen=True)
class VulnerableSymbol:
    """Bind a reviewed vulnerable symbol to one advisory and resolved package version."""

    advisory_id: str
    package: str
    version: str
    symbol: str
    provenance: str


@dataclass(frozen=True)
class TrustedPythonSnapshot:
    """Bind preverified source and reviewed mappings to a repository snapshot."""

    repository: Path
    commit_sha: str | None
    source_root: Path
    entry_points: tuple[PythonEntryPoint, ...]
    packages: tuple[tuple[str, str], ...]
    vulnerable_symbols: tuple[VulnerableSymbol, ...]
    complete_advisory_mappings: tuple[tuple[str, str, str], ...] = ()
    project_wide: bool = False
    package_files: tuple[tuple[str, str], ...] = ()


class _GraphValue(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")


class _Module(_GraphValue):
    file: str
    kind: str
    status: str | None = None
    shadows: list[str] = Field(default_factory=list)


class _Definition(_GraphValue):
    module: str
    kind: str
    lines: tuple[int, int]


class _Call(_GraphValue):
    line: int = Field(ge=1)
    callees: list[str]
    module: str | None = None
    unresolved: str | None = None


class _Tool(_GraphValue):
    name: Literal["pycg"]
    version: Literal["1.0.0"]


class _Graph(_GraphValue):
    format: Literal["pycg/1"]
    tool: _Tool
    modules: dict[str, _Module]
    definitions: dict[str, _Definition]
    calls: dict[str, list[_Call]]


class _AnalysisError(RuntimeError):
    """Report unsupported, unavailable, or incomplete analysis."""


def _safe_path(root: Path, name: str) -> Path:
    """Restrict graph paths to regular, non-symlink snapshot files."""
    relative = PurePosixPath(name)
    if (
        not name
        or len(name) > 1024
        or "\\" in name
        or relative.is_absolute()
        or any(part in {"", ".", ".."} for part in name.split("/"))
        or ":" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise _AnalysisError("Invalid snapshot path")
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise _AnalysisError("Snapshot symlinks are unsupported")
    if not current.is_file() or not current.resolve().is_relative_to(root):
        raise _AnalysisError("Snapshot file is missing or outside the source root")
    return current


def _validate_snapshot_sources(root: Path) -> None:
    """Bound snapshot source and reject dynamic loading or unsupported binaries."""

    def walk_error(exc: OSError) -> None:
        raise _AnalysisError("Unable to read snapshot directory") from exc

    file_count = 0
    directory_count = 0
    total_size = 0
    for current, directories, files in os.walk(root, followlinks=False, onerror=walk_error):
        directory_count += len(directories)
        if directory_count > _MAX_FILES:
            raise _AnalysisError("Snapshot has too many directories")
        for directory in directories:
            if (Path(current) / directory).is_symlink():
                raise _AnalysisError("Snapshot symlinks are unsupported")
        for name in files:
            file_count += 1
            if file_count > _MAX_FILES:
                raise _AnalysisError("Snapshot has too many files")
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                raise _AnalysisError("Snapshot contains unsupported file types")
            if path.suffix.casefold() in {".so", ".pyd", ".dll", ".pth", ".pyc"}:
                raise _AnalysisError("Snapshot contains unsupported binary or startup code")
            if path.suffix != ".py":
                continue
            if path.stat().st_size > _MAX_FILE:
                raise _AnalysisError("Snapshot source file exceeds the size limit")
            source = path.read_bytes()
            total_size += len(source)
            if len(source) > _MAX_FILE or total_size > _MAX_SOURCE:
                raise _AnalysisError("Snapshot source exceeds the size limit")
            try:
                tree = ast.parse(source, filename=str(path))
            except (SyntaxError, UnicodeError, ValueError, RecursionError) as exc:
                raise _AnalysisError("Snapshot contains invalid Python source") from exc
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in {
                    "__import__",
                    "__builtins__",
                    "eval",
                    "exec",
                    "compile",
                }:
                    raise _AnalysisError("Snapshot contains dynamic code or imports")
                if (
                    isinstance(node, ast.Import)
                    and any(
                        a.name == "importlib" or a.name.startswith("importlib.") for a in node.names
                    )
                ) or (
                    isinstance(node, ast.ImportFrom)
                    and node.module is not None
                    and (node.module == "importlib" or node.module.startswith("importlib."))
                ):
                    raise _AnalysisError("Snapshot contains dynamic import machinery")


def _run_pycg(root: Path, entry: str) -> _Graph:
    """Run only the installed, pinned PyCG module with bounded stdout and time."""
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TMP", "TEMP"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    try:
        process = subprocess.Popen(
            [sys.executable, "-I", "-m", "pycg", "--package", str(root), str(root / entry)],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise _AnalysisError("Could not start PyCG") from exc

    data = bytearray()
    errors: list[OSError] = []

    def read_output() -> None:
        assert process.stdout is not None
        try:
            while len(data) <= _MAX_OUTPUT:
                chunk = process.stdout.read(min(65536, _MAX_OUTPUT + 1 - len(data)))
                if not chunk:
                    return
                data.extend(chunk)
        except OSError as exc:
            errors.append(exc)

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    deadline = time.monotonic() + _TIMEOUT
    try:
        reader.join(max(0, deadline - time.monotonic()))
        if reader.is_alive():
            raise _AnalysisError("PyCG timed out")
        if len(data) > _MAX_OUTPUT:
            raise _AnalysisError("PyCG output exceeds the size limit")
        if errors:
            raise _AnalysisError("Could not read PyCG output") from errors[0]
        try:
            status = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise _AnalysisError("PyCG timed out") from exc
        if status != 0:
            raise _AnalysisError("PyCG failed")
    finally:
        try:
            if process.poll() is None:
                process.kill()
        except ProcessLookupError:
            pass
        process.wait()
        reader.join()
        if process.stdout is not None:
            process.stdout.close()
    try:
        return _Graph.model_validate_json(bytes(data))
    except (ValidationError, ValueError) as exc:
        raise _AnalysisError("PyCG returned invalid or incompatible output") from exc


def _validated_graph(root: Path, entry: str, graph: _Graph) -> str:
    """Check graph completeness and locate the requested entry module."""
    entry_modules: list[str] = []
    line_counts: dict[str, int] = {}
    for name, module in graph.modules.items():
        if module.kind != "source" or module.status != "analysed":
            raise _AnalysisError("PyCG encountered incomplete or unsupported source")
        path = _safe_path(root, module.file)
        line_counts[name] = len(path.read_bytes().splitlines())
        if any(shadow != module.file for shadow in module.shadows):
            raise _AnalysisError("PyCG encountered an ambiguous module")
        if module.file == entry:
            entry_modules.append(name)
    if len(entry_modules) != 1:
        raise _AnalysisError("PyCG did not analyze the requested entry point")
    for name, definition in graph.definitions.items():
        if definition.module not in graph.modules:
            raise _AnalysisError(f"PyCG definition has no analyzed module: {name}")
        start, end = definition.lines
        if definition.kind not in {"module", "class", "function"} or not (
            (definition.kind == "module" and start == 0 and end == 0)
            or 1 <= start <= end <= line_counts[definition.module]
        ):
            raise _AnalysisError("PyCG returned invalid definition locations")
    for caller, sites in graph.calls.items():
        if caller not in graph.definitions:
            raise _AnalysisError("PyCG returned an unknown caller")
        for site in sites:
            if site.unresolved is not None:
                raise _AnalysisError("PyCG reported an unresolved call")
            if site.module is not None and site.module not in graph.modules:
                raise _AnalysisError("PyCG call has no analyzed module")
            call_module = site.module or graph.definitions[caller].module
            if site.line > line_counts[call_module]:
                raise _AnalysisError("PyCG returned an invalid call location")
    return entry_modules[0]


def _find_path(
    graph: _Graph, entry: str, targets: set[str], scope: DependencyScope
) -> list[CallSite] | None:
    """Find an ordered possible call path from an entry module to a reviewed symbol."""
    queue = deque([entry])
    parents: dict[str, tuple[str, CallSite] | None] = {entry: None}
    while queue:
        caller = queue.popleft()
        for call in graph.calls.get(caller, []):
            module = call.module or graph.definitions[caller].module
            location = graph.modules[module].file
            for callee in call.callees:
                site = CallSite(path=location, line=call.line, symbol=callee, scope=scope)
                if callee in targets and callee in graph.definitions:
                    definition = graph.definitions[callee]
                    if definition.kind != "function" or definition.lines[0] < 1:
                        raise _AnalysisError("Reviewed target is not a supported function")
                    path = [site]
                    current = caller
                    while parents[current] is not None:
                        parent = parents[current]
                        assert parent is not None
                        current, previous_site = parent
                        path.append(previous_site)
                    path.reverse()
                    return [
                        *path,
                        CallSite(
                            path=graph.modules[definition.module].file,
                            line=definition.lines[0],
                            symbol=callee,
                            scope=scope,
                        ),
                    ]
                if callee in graph.definitions and callee not in parents:
                    parents[callee] = (caller, site)
                    queue.append(callee)
    return None


def _complete_simple_analysis(
    root: Path, entries: tuple[PythonEntryPoint, ...], targets: set[str]
) -> bool:
    """Prove absence only for a closed, flat, straight-line module subset."""
    try:
        files = list(islice(root.iterdir(), _MAX_FILES + 1))
        if not files or len(files) > _MAX_FILES:
            return False
        modules: dict[str, ast.Module] = {}
        total_size = 0
        for file in files:
            name = file.stem
            if (
                file.is_symlink()
                or not file.is_file()
                or file.suffix != ".py"
                or not name.isidentifier()
                or name in sys.stdlib_module_names
                or file.stat().st_size > _MAX_FILE
            ):
                return False
            source = file.read_bytes()
            total_size += len(source)
            if len(source) > _MAX_FILE or total_size > _MAX_SOURCE:
                return False
            modules[name] = ast.parse(source, filename=file.name)
    except (OSError, SyntaxError, UnicodeError, ValueError, RecursionError):
        return False

    definitions: dict[str, dict[str, ast.FunctionDef]] = {}
    imports: dict[str, dict[str, str]] = {}
    for module, tree in modules.items():
        local_definitions: dict[str, ast.FunctionDef] = {}
        local_imports: dict[str, str] = {}
        for statement in tree.body:
            if isinstance(statement, ast.FunctionDef):
                args = statement.args
                if (
                    statement.name.startswith("__")
                    or statement.name in local_definitions
                    or statement.name in local_imports
                    or statement.decorator_list
                    or statement.returns is not None
                    or statement.type_comment is not None
                    or statement.type_params
                    or args.posonlyargs
                    or args.args
                    or args.vararg is not None
                    or args.kwonlyargs
                    or args.kwarg is not None
                    or args.defaults
                    or args.kw_defaults
                ):
                    return False
                local_definitions[statement.name] = statement
            elif isinstance(statement, ast.Import):
                for alias in statement.names:
                    local = alias.asname or alias.name
                    if (
                        not alias.name.isidentifier()
                        or alias.name not in modules
                        or not local.isidentifier()
                        or local in local_definitions
                        or local in local_imports
                    ):
                        return False
                    local_imports[local] = alias.name
            elif not isinstance(statement, (ast.Pass, ast.Expr)):
                return False
        definitions[module] = local_definitions
        imports[module] = local_imports

    edges: dict[str, set[str]] = {}

    def add_statements(module: str, node: str, statements: list[ast.stmt]) -> bool:
        """Validate supported statements and resolve all direct calls."""
        for statement in statements:
            if isinstance(statement, ast.Pass):
                continue
            if isinstance(statement, ast.Import) and node == module:
                edges[node].update(
                    imports[module][alias.asname or alias.name] for alias in statement.names
                )
                continue
            if isinstance(statement, ast.FunctionDef) and node == module:
                continue
            if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
                return False
            call = statement.value
            if call.args or call.keywords:
                return False
            if isinstance(call.func, ast.Name):
                target_module, target_name = module, call.func.id
            elif (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id in imports[module]
            ):
                target_module = imports[module][call.func.value.id]
                target_name = call.func.attr
            else:
                return False
            if target_name not in definitions[target_module]:
                return False
            edges[node].add(f"{target_module}.{target_name}")
        return True

    for module, tree in modules.items():
        edges[module] = set()
        if not add_statements(module, module, tree.body):
            return False
        for name, function in definitions[module].items():
            node = f"{module}.{name}"
            edges[node] = set()
            if not add_statements(module, node, function.body):
                return False
    if not targets.issubset(edges):
        return False
    starting_nodes = []
    for entry in entries:
        path = PurePosixPath(entry.path)
        if len(path.parts) != 1 or path.suffix != ".py" or path.stem not in modules:
            return False
        starting_nodes.append(path.stem)
    visited = set(starting_nodes)
    queue = deque(starting_nodes)
    while queue:
        node = queue.popleft()
        if node in targets:
            return False
        for target in edges[node]:
            if target not in visited:
                visited.add(target)
                queue.append(target)
    return True


class PythonCallGraphAnalyzer(ReachabilityAnalyzer):
    """Analyze a launcher-verified snapshot without executing its source code."""

    def __init__(self, snapshot: TrustedPythonSnapshot) -> None:
        """Bind the analyzer to one trusted source snapshot."""
        self._snapshot = snapshot

    def analyze(
        self,
        repository: Path,
        commit_sha: str | None,
        dependency: DependencyRecord,
        advisory: AdvisoryEvidence,
    ) -> ReachabilityEvidence:
        """Return a possible call path or an explicit inconclusive result."""
        if commit_sha is not None and not re.fullmatch(
            r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit_sha
        ):
            raise ValueError("A full lowercase commit SHA is required")
        if commit_sha is None and not self._snapshot.project_wide:
            raise ValueError("A commit is required for entry-point analysis")
        scope = (
            "verified project and dependency source snapshot; all project Python files and "
            "their functions are possible starting points; "
            if self._snapshot.project_wide
            else "trusted preverified Python snapshot and declared entry points at the requested "
            "commit; "
        ) + (
            "one possible static call path is reported, preferring runtime over test and "
            "development; a path is not proof of runtime execution"
        )

        def result(
            state: ReachabilityState,
            reason: str | None = None,
            sites: list[CallSite] | None = None,
            *,
            analyzer: str = "PyCG",
            version: str = "1.0.0",
        ) -> ReachabilityEvidence:
            return ReachabilityEvidence(
                state=state,
                analysis_scope=scope,
                analyzer=analyzer,
                analyzer_version=version,
                commit_sha=commit_sha,
                call_sites=sites or [],
                unknown_reason=reason,
            )

        if dependency.ecosystem != "PyPI":
            return result(ReachabilityState.UNKNOWN, "Only PyPI dependencies are supported")
        try:
            snapshot = self._snapshot
            if (
                not repository.is_absolute()
                or not snapshot.repository.is_absolute()
                or repository.resolve(strict=True) != snapshot.repository.resolve(strict=True)
                or commit_sha != snapshot.commit_sha
            ):
                raise _AnalysisError("Repository or commit differs from the trusted snapshot")
            root = snapshot.source_root.resolve(strict=True)
            if not snapshot.source_root.is_absolute() or not root.is_dir():
                raise _AnalysisError("Snapshot source root must be an absolute directory")
            if commit_sha is not None:
                actual_root = Path(
                    os.fsdecode(
                        _git(repository, "rev-parse", "--show-toplevel", limit=4096).rstrip(
                            b"\r\n"
                        )
                    )
                )
                if actual_root.resolve(strict=True) != repository.resolve(strict=True):
                    raise _AnalysisError("Repository path must be the Git checkout root")
                actual_commit = _git(
                    repository, "rev-parse", "--verify", f"{commit_sha}^{{commit}}", limit=128
                )
                if actual_commit.strip() != commit_sha.encode("ascii"):
                    raise _AnalysisError("Requested commit is not available")
            maximum_entries = _MAX_FILES if snapshot.project_wide else 32
            if not snapshot.entry_points or len(snapshot.entry_points) > maximum_entries:
                raise _AnalysisError("Snapshot has no entry points or exceeds the file limit")
            if len(snapshot.packages) > _MAX_FILES or len(snapshot.vulnerable_symbols) > _MAX_FILES:
                raise _AnalysisError("Snapshot metadata exceeds the size limit")
            package = canonicalize_name(dependency.name)
            packages = [(canonicalize_name(name), version) for name, version in snapshot.packages]
            if len({name for name, _ in packages}) != len(packages):
                raise _AnalysisError("Snapshot package versions are ambiguous")
            if (package, dependency.version) not in packages:
                raise _AnalysisError("Resolved dependency version is missing from the snapshot")
            reviewed = [
                target
                for target in snapshot.vulnerable_symbols
                if target.advisory_id == advisory.advisory_id
                and canonicalize_name(target.package) == package
                and target.version == dependency.version
            ]
            if (
                not reviewed
                or len(reviewed) > 32
                or any(
                    not target.provenance.strip()
                    or len(target.provenance) > 256
                    or len(target.symbol) > 256
                    or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", target.symbol)
                    for target in reviewed
                )
                or len({target.symbol for target in reviewed}) != len(reviewed)
            ):
                raise _AnalysisError("No valid reviewed vulnerable symbol mapping is available")
            targets = {target.symbol for target in reviewed}
            target_label = "vulnerable targets" if snapshot.project_wide else "reviewed targets"
            scope += f"; {target_label}: " + ", ".join(
                f"{target.symbol} ({target.provenance})" for target in reviewed
            )
            _validate_snapshot_sources(root)
            paths: list[CallSite] | None = None
            best_priority = 3
            priorities = {
                DependencyScope.RUNTIME: 0,
                DependencyScope.TEST: 1,
                DependencyScope.DEVELOPMENT: 2,
            }
            failures: list[str] = []
            deadline = time.monotonic() + 120
            for entry in sorted(
                snapshot.entry_points, key=lambda item: priorities.get(item.scope, 3)
            ):
                if snapshot.project_wide and time.monotonic() >= deadline:
                    failures.append("Project-wide analysis time limit exceeded")
                    break
                if entry.scope not in priorities:
                    raise _AnalysisError(
                        "Entry point requires an explicit runtime, test or dev scope"
                    )
                if not entry.path.endswith(".py"):
                    raise _AnalysisError("Entry point must be a Python source file")
                _safe_path(root, entry.path)
                try:
                    graph = _run_pycg(root, entry.path)
                    entry_module = _validated_graph(root, entry.path, graph)
                    eligible = targets
                    if snapshot.project_wide:
                        owned = {
                            path for name, path in snapshot.package_files
                            if canonicalize_name(name) == package
                        }
                        eligible = {
                            symbol for symbol in targets
                            if symbol in graph.definitions
                            and graph.modules[graph.definitions[symbol].module].file in owned
                        }
                        starts = [
                            name for name, definition in graph.definitions.items()
                            if definition.module == entry_module
                        ]
                    else:
                        starts = [entry_module]
                    found = next(
                        (
                            path for start in starts
                            if (path := _find_path(graph, start, eligible, entry.scope))
                            is not None
                        ),
                        None,
                    )
                except _AnalysisError as exc:
                    if not snapshot.project_wide:
                        raise
                    failures.append(str(exc))
                    continue
                if found is not None and priorities[entry.scope] < best_priority:
                    paths = found
                    best_priority = priorities[entry.scope]
                    if snapshot.project_wide and best_priority == 0:
                        break
            scope += "; entry points: " + ", ".join(
                f"{entry.path} ({entry.scope})" for entry in snapshot.entry_points
            )
            if paths:
                if snapshot.project_wide:
                    scope += "; all project functions are considered possible starting points"
                return result(ReachabilityState.REACHABLE, sites=paths)
            if failures:
                raise _AnalysisError(f"Project file analysis incomplete: {failures[0]}")
            mapping_complete = any(
                advisory_id == advisory.advisory_id
                and canonicalize_name(name) == package
                and version == dependency.version
                for advisory_id, name, version in snapshot.complete_advisory_mappings
            )
            if (
                not snapshot.project_wide
                and mapping_complete
                and _complete_simple_analysis(root, snapshot.entry_points, targets)
            ):
                scope += (
                    "; complete reviewed target mapping; closed, flat, straight-line Python "
                    "subset with snapshot-local imports and a clean interpreter"
                )
                return result(
                    ReachabilityState.NOT_FOUND_IN_SCOPE,
                    analyzer="RiskOutpost closed-subset analyzer",
                    version="1.0",
                )
            raise _AnalysisError(
                "No path found; complete supported analysis could not be established"
            )
        except (_AnalysisError, _GitError, OSError) as exc:
            return result(ReachabilityState.UNKNOWN, str(exc) or "Analysis failed")
