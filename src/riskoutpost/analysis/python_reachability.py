"""Conservatively identify Python imports and calls in a committed Git tree."""

import ast
import os
import re
import subprocess
import threading
from pathlib import Path, PurePosixPath
from typing import Literal

from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CallSite,
    DependencyRecord,
    DependencyScope,
    ReachabilityEvidence,
    ReachabilityState,
)
from riskoutpost.domain.ports import ReachabilityAnalyzer

_ANALYZER = "RiskOutpost Python AST import/call scanner"
_VERSION = "1.0"
_TIMEOUT = 15
_MAX_TREE_OUTPUT = 8 * 1024 * 1024
_MAX_PYTHON_FILES = 500
_MAX_FILE_SIZE = 1024 * 1024
_MAX_TOTAL_SOURCE = 8 * 1024 * 1024
_IGNORED_SOURCE_DIRS = {
    ".git", ".venv", "venv", ".env", "env", "__pycache__", ".tox", ".nox",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis", ".cache",
    "__pypackages__", "site-packages", "build", "dist",
}
_SCOPE = (
    "tracked lowercase .py files at the requested commit; import roots are inferred by replacing "
    "hyphens and dots in the PyPI name with underscores; test/development scope is inferred "
    "from conventional paths and filenames; only statically observed imports and calls "
    "are reported, and vulnerability-level reachability remains unknown"
)


class _GitError(RuntimeError):
    """Report an incomplete or unavailable committed-source lookup."""


def _git_environment() -> dict[str, str]:
    """Prevent inherited Git settings, optional writes, and lazy network fetches."""
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "HOME", "USERPROFILE", "TMP", "TEMP"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }
    )
    return env


def _git(root: Path, *args: str, limit: int) -> bytes:
    """Run a bounded read-only Git lookup without shell interpretation."""
    command = ["git", "--no-optional-locks", "--literal-pathspecs", "-C", str(root), *args]
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_git_environment(),
        )
    except OSError as exc:
        raise _GitError("Committed source lookup failed or timed out") from exc
    output = bytearray()
    reader_errors: list[OSError] = []

    def read_bounded() -> None:
        """Read at most one byte past the declared output limit."""
        assert process.stdout is not None
        try:
            while len(output) <= limit:
                chunk = process.stdout.read(min(65536, limit + 1 - len(output)))
                if not chunk:
                    return
                output.extend(chunk)
        except OSError as exc:
            reader_errors.append(exc)

    def stop_process() -> None:
        """Stop Git only when it has not exited already."""
        try:
            if process.poll() is None:
                process.kill()
        except ProcessLookupError:
            pass

    reader = threading.Thread(target=read_bounded, daemon=True)
    reader.start()
    reader.join(_TIMEOUT)
    if reader.is_alive():
        stop_process()
        reader.join()
        process.wait()
        raise _GitError("Committed source lookup timed out")
    if len(output) > limit:
        stop_process()
        process.wait()
        raise _GitError("Committed source exceeds the analysis size limit")
    if process.stdout is not None:
        process.stdout.close()
    if reader_errors:
        process.wait()
        raise _GitError("Committed source lookup failed") from reader_errors[0]
    try:
        if process.wait(timeout=_TIMEOUT) != 0:
            raise _GitError("Committed source lookup failed")
    except subprocess.TimeoutExpired as exc:
        stop_process()
        process.wait()
        raise _GitError("Committed source lookup timed out") from exc
    return bytes(output)


def _file_scope(
    path: str,
) -> Literal[DependencyScope.RUNTIME, DependencyScope.TEST, DependencyScope.DEVELOPMENT]:
    """Infer conventional test and development paths; default to runtime."""
    parsed = PurePosixPath(path)
    parts = [part.casefold() for part in parsed.parts]
    filename = parts[-1]
    if (
        any(part in {"test", "tests", "testing"} or part.endswith("_tests") for part in parts)
        or filename == "conftest.py"
        or filename.startswith("test_")
        or filename.endswith("_test.py")
    ):
        return DependencyScope.TEST
    if any(
        part in {"benchmarks", "dev", "development", "docs", "examples", "scripts", "tools"}
        or part == ".github"
        for part in parts
    ):
        return DependencyScope.DEVELOPMENT
    return DependencyScope.RUNTIME


def _production_source(path: str) -> bool:
    """Exclude conventional nonproduction files and environment directories."""
    parts = PurePosixPath(path).parts
    return (
        not any(part.casefold() in _IGNORED_SOURCE_DIRS for part in parts[:-1])
        and parts[-1].casefold() not in {"test.py", "tests.py"}
        and not parts[-1].casefold().endswith("_tests.py")
        and _file_scope(path) is DependencyScope.RUNTIME
    )


def _production_directory(name: str) -> bool:
    """Prune directories whose contents are conventionally nonproduction."""
    return _production_source(f"{name}/__init__.py")


def _expression_name(node: ast.expr) -> str | None:
    """Return a dotted name for a statically named expression."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _expression_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _parse_file(path: str, source: bytes, import_root: str) -> tuple[list[CallSite], bool]:
    """Find imports and calls through imported aliases; flag dynamic imports."""
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return [], True

    scope = _file_scope(path)
    imports: dict[str, str] = {}
    importlib_modules: set[str] = set()
    importlib_functions: set[str] = set()
    sites: dict[tuple[str, int, str], CallSite] = {}
    incomplete = False

    def add_site(line: int, symbol: str) -> None:
        """Deduplicate one location while preserving its inferred scope."""
        site = CallSite(path=path, line=line, symbol=symbol, scope=scope)
        sites[(path, line, symbol)] = site

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib":
                    importlib_modules.add(alias.asname or "importlib")
                root = alias.name.partition(".")[0]
                if root == import_root:
                    local = alias.asname or root
                    imports[local] = root
                    add_site(node.lineno, f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "importlib":
                importlib_functions.update(
                    alias.asname or alias.name
                    for alias in node.names
                    if alias.name == "import_module"
                )
            if module.partition(".")[0] == import_root:
                for alias in node.names:
                    if alias.name == "*":
                        incomplete = True
                        add_site(node.lineno, f"from {module} import *")
                        continue
                    local = alias.asname or alias.name
                    imports[local] = f"{module}.{alias.name}"
                    add_site(node.lineno, f"from {module} import {alias.name}")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = _expression_name(node.func)
        if called is None:
            continue

        if called in imports:
            target = imports[called]
            add_site(node.lineno, target)
            continue

        imported_name, separator, suffix = called.partition(".")
        if separator and imported_name in imports:
            target = imports[imported_name]
            symbol = f"{target}.{suffix}"
            if target.partition(".")[0] == import_root:
                add_site(node.lineno, symbol)

        dynamic_import = (
            called == "__import__"
            or called in importlib_functions
            or any(called == f"{module}.import_module" for module in importlib_modules)
        )
        if dynamic_import:
            if not node.args or not isinstance(node.args[0], ast.Constant):
                incomplete = True
            elif (
                isinstance(node.args[0].value, str)
                and node.args[0].value.partition(".")[0] == import_root
            ):
                add_site(node.lineno, f"{called}({node.args[0].value!r})")
    ordered_sites = sorted(
        sites.values(), key=lambda site: (site.path, site.line or 0, site.symbol or "")
    )
    return ordered_sites, incomplete


class LocalPythonReachabilityAnalyzer:
    """Scan local Python files for informational dependency references."""

    def __init__(self, *, production_only: bool = False) -> None:
        """Select whether to limit references to conventional production paths."""
        self._production_only = production_only

    def analyze(self, repository: Path, dependency: DependencyRecord) -> ReachabilityEvidence:
        """Return observed call sites without claiming vulnerability reachability."""
        import_root = re.sub(r"[-.]+", "_", dependency.name).casefold()
        sites: list[CallSite] = []
        incomplete = not import_root.isidentifier() or dependency.ecosystem != "PyPI"
        count = 0
        total = 0

        def walk_error(exc: OSError) -> None:
            """Record inaccessible directories as incomplete."""
            nonlocal incomplete
            incomplete = True

        if not incomplete:
            for current, directories, files in os.walk(
                repository, followlinks=False, onerror=walk_error
            ):
                # Exclude ignored trees before checking for symlinks or reading source.
                directories[:] = [
                    name for name in directories
                    if name != ".git" and (
                        not self._production_only or _production_directory(name)
                    )
                ]
                if any((Path(current) / name).is_symlink() for name in directories):
                    incomplete = True
                    directories[:] = [
                        name for name in directories if not (Path(current) / name).is_symlink()
                    ]
                for name in files:
                    relative = (Path(current) / name).relative_to(repository).as_posix()
                    if not name.endswith(".py") or (
                        self._production_only and not _production_source(relative)
                    ):
                        continue
                    count += 1
                    if count > _MAX_PYTHON_FILES:
                        incomplete = True
                        break
                    path = Path(current) / name
                    try:
                        if path.is_symlink() or not path.is_file():
                            incomplete = True
                            continue
                        with path.open("rb") as stream:
                            source = stream.read(_MAX_FILE_SIZE + 1)
                    except OSError:
                        incomplete = True
                        continue
                    total += len(source)
                    if len(source) > _MAX_FILE_SIZE or total > _MAX_TOTAL_SOURCE:
                        incomplete = True
                        break
                    found, parse_incomplete = _parse_file(relative, source, import_root)
                    sites.extend(found)
                    incomplete = incomplete or parse_incomplete
                if count > _MAX_PYTHON_FILES or total > _MAX_TOTAL_SOURCE:
                    break

        return ReachabilityEvidence(
            state=ReachabilityState.UNKNOWN,
            analysis_scope="Local Python source files observed during this run; not a Git commit",
            analyzer=_ANALYZER,
            analyzer_version=_VERSION,
            commit_sha=None,
            call_sites=sorted(
                sites, key=lambda site: (site.path, site.line or 0, site.symbol or "")
            ),
            unknown_reason=(
                "Local source scan was incomplete"
                if incomplete
                else "Static references do not establish a path to the vulnerable location"
            ),
        )


class PythonReachabilityAnalyzer(ReachabilityAnalyzer):
    """Report positive static evidence without treating an empty scan as proof."""

    def __init__(self, *, production_only: bool = False) -> None:
        """Select whether to limit references to conventional production paths."""
        self._production_only = production_only

    def analyze(
        self,
        repository: Path,
        commit_sha: str,
        dependency: DependencyRecord,
        advisory: AdvisoryEvidence,
    ) -> ReachabilityEvidence:
        """Analyze committed Python source; incomplete or negative scans stay unknown."""
        del advisory
        if dependency.ecosystem != "PyPI":
            return self._unknown(commit_sha, "Only PyPI dependencies are supported")
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit_sha):
            raise ValueError("A full lowercase commit SHA is required")
        try:
            checkout_root = Path(
                os.fsdecode(_git(repository, "rev-parse", "--show-toplevel", limit=4096)).strip()
            ).resolve(strict=True)
            if checkout_root != repository.resolve(strict=True):
                return self._unknown(commit_sha, "Repository path must be the Git checkout root")
            try:
                commit = _git(
                    repository, "rev-parse", "--verify", f"{commit_sha}^{{commit}}", limit=128
                )
            except _GitError:
                return self._unknown(
                    commit_sha, "Requested commit is not available in the checkout"
                )
            if commit.strip() != commit_sha.encode("ascii"):
                return self._unknown(
                    commit_sha, "Requested commit is not available in the checkout"
                )
            tree = _git(repository, "ls-tree", "-r", "-z", commit_sha, limit=_MAX_TREE_OUTPUT)
        except (OSError, RuntimeError, _GitError) as exc:
            return self._unknown(commit_sha, str(exc) or "Committed source lookup failed")

        import_root = re.sub(r"[-.]+", "_", dependency.name).casefold()
        if not import_root.isidentifier():
            return self._unknown(commit_sha, "Dependency name cannot be mapped to a Python import")

        records: list[tuple[str, str, str]] = []
        incomplete = False
        for record in tree.split(b"\0"):
            if not record:
                continue
            try:
                metadata, raw_path = record.split(b"\t", 1)
                mode, kind, object_id = metadata.decode("ascii").split(" ")
                path = raw_path.decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                return self._unknown(commit_sha, "Git tree contains an unsupported entry")
            if not path.endswith(".py") or (
                self._production_only and not _production_source(path)
            ):
                continue
            if mode != "100644" and mode != "100755":
                incomplete = True
                continue
            if kind != "blob" or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", object_id):
                return self._unknown(commit_sha, "Git tree contains an unsupported Python entry")
            records.append((path, mode, object_id))

        if len(records) > _MAX_PYTHON_FILES:
            records = records[:_MAX_PYTHON_FILES]
            incomplete = True

        sites: dict[tuple[str, int | None, str | None], CallSite] = {}
        total_source = 0
        for path, _, object_id in records:
            try:
                source = _git(repository, "cat-file", "blob", object_id, limit=_MAX_FILE_SIZE)
            except _GitError:
                incomplete = True
                continue
            total_source += len(source)
            if total_source > _MAX_TOTAL_SOURCE:
                incomplete = True
                break
            parsed_sites, parse_incomplete = _parse_file(path, source, import_root)
            for site in parsed_sites:
                sites[(site.path, site.line, site.symbol)] = site
            incomplete = incomplete or parse_incomplete

        if sites:
            return self._unknown(
                commit_sha,
                "Static references do not establish a call path to an advisory's "
                "vulnerable location",
                call_sites=sorted(
                    sites.values(),
                    key=lambda site: (site.path, site.line or 0, site.symbol or ""),
                ),
            )
        reason = (
            "The committed Python source could not be analyzed completely"
            if incomplete
            else "No matching static import or call was observed; absence is not established"
        )
        return self._unknown(commit_sha, reason)

    @staticmethod
    def _unknown(
        commit_sha: str, reason: str, *, call_sites: list[CallSite] | None = None
    ) -> ReachabilityEvidence:
        """Build a valid unknown result for unsupported or incomplete analysis."""
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit_sha):
            raise ValueError("A full lowercase commit SHA is required")
        return ReachabilityEvidence(
            state=ReachabilityState.UNKNOWN,
            analysis_scope=_SCOPE,
            analyzer=_ANALYZER,
            analyzer_version=_VERSION,
            commit_sha=commit_sha,
            call_sites=call_sites if call_sites is not None else [],
            unknown_reason=reason,
        )
