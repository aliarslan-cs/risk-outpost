"""Prepare bounded project snapshots and hash-verified Python wheel sources."""

import hashlib
import json
import os
import re
import stat
import tomllib
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from urllib.error import URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZipFile, ZipInfo

from packaging.tags import Tag, sys_tags
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from riskoutpost.analysis.python_call_graph import (
    _MAX_GRAPH_FILES,
    _MAX_GRAPH_SOURCE,
    PythonEntryPoint,
)
from riskoutpost.analysis.python_reachability import (
    _file_scope,
    _git,
    _GitError,
    _production_directory,
    _production_source,
)
from riskoutpost.domain.models import DependencyRecord
from riskoutpost.settings import get_settings

_MAX_FILES = 500
_MAX_FILE = 1024 * 1024
_MAX_TOTAL = 8 * 1024 * 1024
_MAX_DOWNLOAD = 64 * 1024 * 1024
_MAX_WHEEL_ENTRIES = 20_000
_MAX_WHEEL_CONTENT = 256 * 1024 * 1024


class SnapshotError(RuntimeError):
    """Report source that cannot be safely bound to the project inventory."""


def _wheel_metadata_entries(entries: list[ZipInfo]) -> list[ZipInfo]:
    """Find top-level distribution metadata, excluding vendored distributions."""
    return [
        entry for entry in entries
        if len(PurePosixPath(entry.filename).parts) == 2
        and entry.filename.endswith(".dist-info/METADATA")
    ]


def _committed_file(repository: Path, commit: str, name: str) -> bytes | None:
    """Read one regular file from the selected commit without consulting the worktree."""
    try:
        entry = _git(repository, "ls-tree", "-z", commit, "--", name, limit=4096)
        if not entry:
            return None
        metadata, raw_name = entry.rstrip(b"\0").split(b"\t", 1)
        mode, kind, object_id = metadata.decode("ascii").split(" ")
        if raw_name.decode("utf-8") != name or kind != "blob" or mode not in {"100644", "100755"}:
            raise SnapshotError(f"Committed {name} is not a regular file")
        return _git(repository, "cat-file", "blob", object_id, limit=_MAX_TOTAL)
    except (_GitError, UnicodeError, ValueError) as exc:
        raise SnapshotError(f"Cannot read committed {name}") from exc


def _project_file(repository: Path, commit: str | None, name: str) -> bytes | None:
    """Read a bounded local or committed project file."""
    if commit is not None:
        return _committed_file(repository, commit, name)
    path = repository / name
    try:
        relative = path.relative_to(repository)
        current = repository
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise SnapshotError(f"{name} must not contain symlinks")
        if not path.resolve().is_relative_to(repository):
            raise SnapshotError(f"{name} must be a regular project file")
        with path.open("rb") as stream:
            content = stream.read(_MAX_TOTAL + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SnapshotError(f"Cannot read {name}") from exc
    if len(content) > _MAX_TOTAL:
        raise SnapshotError(f"{name} exceeds the size limit")
    return content


def _lock_hashes(
    repository: Path, commit: str | None, manifest: str | None
) -> dict[tuple[str, str], dict[str, str]]:
    """Extract exact wheel hashes from the selected uv or Poetry lockfile."""
    if manifest:
        path = (repository / manifest).resolve()
        if not path.is_relative_to(repository):
            raise SnapshotError("Manifest must be inside the project")
        names = [path.relative_to(repository).as_posix()]
    else:
        names = ["uv.lock", "poetry.lock", "requirements.txt", "pyproject.toml"]
    selected = None
    content = None
    for candidate_name in names:
        content = _project_file(repository, commit, candidate_name)
        if content is not None:
            selected = candidate_name
            break
    if selected is None or content is None:
        raise SnapshotError("Selected dependency manifest is unavailable")
    if PurePosixPath(selected).name not in {"uv.lock", "poetry.lock"}:
        raise SnapshotError("Dependency source cannot be verified without a hashed lockfile")
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise SnapshotError("Cannot parse the selected lockfile") from exc
    packages = data.get("package")
    if not isinstance(packages, list):
        raise SnapshotError("Lockfile package entries are invalid")
    result: dict[tuple[str, str], dict[str, str]] = {}
    for package in packages:
        if not isinstance(package, dict):
            raise SnapshotError("Lockfile package entry is invalid")
        package_name, package_version = package.get("name"), package.get("version")
        if not isinstance(package_name, str) or not isinstance(package_version, str):
            raise SnapshotError("Lockfile package identity is invalid")
        items = (
            package.get("wheels", []) if selected.endswith("uv.lock") else package.get("files", [])
        )
        if not isinstance(items, list):
            raise SnapshotError(f"Lockfile wheel entries for {package_name} are invalid")
        hashes: dict[str, str] = {}
        for item in items:
            if not isinstance(item, dict):
                raise SnapshotError(f"Lockfile wheel entry for {package_name} is invalid")
            filename = item.get("file")
            if filename is None and isinstance(item.get("url"), str):
                filename = PurePosixPath(urlsplit(item["url"]).path).name
            digest = item.get("hash")
            if (
                isinstance(filename, str)
                and filename.endswith(".whl")
                and isinstance(digest, str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            ):
                if filename in hashes and hashes[filename] != digest[7:]:
                    raise SnapshotError(f"Conflicting lockfile hashes for {filename}")
                hashes[filename] = digest[7:]
        try:
            key = (canonicalize_name(package_name), str(Version(package_version)))
        except InvalidVersion as exc:
            raise SnapshotError(f"Invalid locked version for {package_name}") from exc
        if key in result:
            raise SnapshotError(f"Ambiguous locked source for {package_name}")
        result[key] = hashes
    return result


def _copy_project(
    repository: Path, commit: str | None, destination: Path,
    project_aliases: dict[str, str] | None = None,
) -> tuple[PythonEntryPoint, ...]:
    """Copy bounded production-scoped Python files without executing them."""
    files: list[tuple[str, bytes]] = []
    total = 0

    def add_source(name: str, content: bytes) -> None:
        """Bound aggregate project input before retaining it in memory."""
        nonlocal total
        total += len(content)
        if len(content) > _MAX_FILE or total > _MAX_TOTAL or len(files) >= _MAX_FILES:
            raise SnapshotError("Project source exceeds the size or file limit")
        files.append((name, content))

    if commit is not None:
        try:
            tree = _git(repository, "ls-tree", "-r", "-z", commit, limit=_MAX_TOTAL)
            for record in tree.split(b"\0"):
                if not record:
                    continue
                metadata, raw_path = record.split(b"\t", 1)
                mode, kind, object_id = metadata.decode("ascii").split(" ")
                name = raw_path.decode("utf-8")
                if not name.endswith(".py") or not _production_source(name):
                    continue
                if kind != "blob" or mode not in {"100644", "100755"}:
                    raise SnapshotError("Committed Python source must be a regular file")
                add_source(name, _git(repository, "cat-file", "blob", object_id, limit=_MAX_FILE))
        except (_GitError, UnicodeError, ValueError) as exc:
            raise SnapshotError("Cannot read committed Python source") from exc
    else:

        def walk_error(exc: OSError) -> None:
            """Reject incomplete filesystem traversal."""
            raise SnapshotError("Cannot read project source") from exc

        for current, directories, names in os.walk(
            repository, followlinks=False, onerror=walk_error
        ):
            directories[:] = [name for name in directories if _production_directory(name)]
            if any((Path(current) / name).is_symlink() for name in directories):
                raise SnapshotError("Project source contains a symlinked directory")
            for name in names:
                relative = (Path(current) / name).relative_to(repository).as_posix()
                if not name.endswith(".py") or not _production_source(relative):
                    continue
                path = Path(current) / name
                if path.is_symlink():
                    raise SnapshotError("Project source contains a symlinked file")
                try:
                    with path.open("rb") as stream:
                        content = stream.read(_MAX_FILE + 1)
                except OSError as exc:
                    raise SnapshotError("Cannot read project source") from exc
                add_source(relative, content)
    if not files:
        raise SnapshotError("Project contains no production-scoped Python source files")
    if project_aliases is not None and not any(name == "src/__init__.py" for name, _ in files):
        existing_names = {name.casefold() for name, _ in files}
        aliases = [(name[4:], name, content) for name, content in files if name.startswith("src/")]
        if any(alias.casefold() in existing_names for alias, _, _ in aliases):
            raise SnapshotError("Project src import root overlaps another project file")
        for alias, original, content in aliases:
            project_aliases[alias] = original
            files.append((alias, content))
    for name, content in files:
        target = destination.joinpath(*PurePosixPath(name).parts)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        except OSError as exc:
            raise SnapshotError("Cannot create project source snapshot") from exc
    return tuple(
        PythonEntryPoint(name, _file_scope(name))
        for name, _ in sorted(files) if project_aliases is None or name not in project_aliases
    )


def _fetch(url: str, limit: int) -> bytes:
    """Fetch bounded public metadata or wheel bytes without uploading source."""
    try:
        with urlopen(
            Request(
                url, headers={"Accept": "application/json" if url.endswith("/json") else "*/*"}
            ),
            timeout=get_settings().provider_timeout_seconds,
        ) as response:
            data = response.read(limit + 1)
    except (URLError, TimeoutError, OSError) as exc:
        raise SnapshotError("PyPI source download unavailable") from exc
    if len(data) > limit:
        raise SnapshotError("PyPI source download exceeds the size limit")
    return data


def _cache_path(digest: str) -> Path:
    """Choose a per-user cache file named by the locked wheel digest."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        directory = base / "RiskOutpost" / "wheels"
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache")))
        directory = base / "riskoutpost" / "wheels"
    if not base.is_absolute():
        raise SnapshotError("Wheel cache directory must be absolute")
    if directory.parent.is_symlink() or directory.is_symlink():
        raise SnapshotError("Wheel cache directory must not be a symlink")
    return directory / f"{digest}.whl"


def _read_cached_wheel(path: Path, expected: str) -> bytes | None:
    """Read a regular cached wheel and verify its lockfile digest on every use."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        if path.is_symlink():
            raise SnapshotError(f"Cached wheel is a symlink: {path}")
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SnapshotError(f"Cannot read cached wheel: {path}") from exc
    try:
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise SnapshotError(f"Cached wheel is not a regular file: {path}")
            data = stream.read(_MAX_DOWNLOAD + 1)
    except OSError as exc:
        raise SnapshotError(f"Cannot read cached wheel: {path}") from exc
    if len(data) > _MAX_DOWNLOAD or hashlib.sha256(data).hexdigest() != expected:
        raise SnapshotError(f"Cached wheel failed SHA-256 verification; remove {path}")
    return data


def _store_cached_wheel(path: Path, data: bytes, expected: str) -> None:
    """Atomically publish a verified wheel without overwriting another cache entry."""
    temporary: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.parent.is_symlink() or path.parent.parent.is_symlink():
            raise SnapshotError("Wheel cache directory must not be a symlink")
        with NamedTemporaryFile(prefix=".wheel-", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
        try:
            os.link(temporary, path)
        except FileExistsError:
            if _read_cached_wheel(path, expected) is None:
                raise SnapshotError("Wheel cache entry changed during publication")
    except OSError as exc:
        raise SnapshotError(f"Cannot write wheel cache: {path.parent}") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _wheel(
    dependency: DependencyRecord, hashes: dict[str, str], wheelhouse: Path | None,
    target_tags: tuple[Tag, ...] | None = None,
) -> tuple[str, bytes]:
    """Select one compatible locked wheel and verify its SHA-256 digest."""
    tags = set(target_tags if target_tags is not None else sys_tags())
    compatible: dict[str, str] = {}
    for filename, digest in hashes.items():
        try:
            wheel_name, wheel_version, _, wheel_tags = parse_wheel_filename(filename)
        except InvalidWheelFilename:
            continue
        if (
            wheel_name == canonicalize_name(dependency.name)
            and wheel_version == Version(dependency.version)
            and tags.intersection(wheel_tags)
        ):
            compatible[filename] = digest
    if len(compatible) != 1:
        raise SnapshotError("No unique compatible wheel with a lockfile SHA-256 is available")
    filename, expected = next(iter(compatible.items()))
    if wheelhouse is not None:
        path = wheelhouse / filename
        try:
            if path.is_symlink():
                raise SnapshotError("Wheelhouse wheel must not be a symlink")
            with path.open("rb") as stream:
                data = stream.read(_MAX_DOWNLOAD + 1)
        except OSError as exc:
            raise SnapshotError(
                f"Locked wheel {filename} is unavailable in the wheelhouse"
            ) from exc
        if len(data) > _MAX_DOWNLOAD:
            raise SnapshotError("Wheel exceeds the size limit")
    else:
        cache_path = _cache_path(expected)
        cached = _read_cached_wheel(cache_path, expected)
        if cached is not None:
            return filename, cached
        name = quote(canonicalize_name(dependency.name), safe="")
        version = quote(dependency.version, safe="")
        try:
            metadata = json.loads(
                _fetch(f"https://pypi.org/pypi/{name}/{version}/json", _MAX_TOTAL)
            )
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise SnapshotError("PyPI release metadata is invalid") from exc
        info = metadata.get("info") if isinstance(metadata, dict) else None
        urls = metadata.get("urls") if isinstance(metadata, dict) else None
        if (
            not isinstance(info, dict)
            or not isinstance(info.get("name"), str)
            or canonicalize_name(info["name"]) != canonicalize_name(dependency.name)
            or info.get("version") != dependency.version
            or not isinstance(urls, list)
        ):
            raise SnapshotError("PyPI release identity does not match the lockfile")
        matches = [
            item for item in urls if isinstance(item, dict) and item.get("filename") == filename
        ]
        if len(matches) != 1 or not isinstance(matches[0].get("url"), str):
            raise SnapshotError("Locked wheel is unavailable from PyPI")
        url = matches[0]["url"]
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != "files.pythonhosted.org":
            raise SnapshotError("PyPI returned an unsupported wheel URL")
        data = _fetch(url, _MAX_DOWNLOAD)
    if hashlib.sha256(data).hexdigest() != expected:
        raise SnapshotError(f"Locked wheel {filename} failed SHA-256 verification")
    if wheelhouse is None:
        _store_cached_wheel(cache_path, data, expected)
    return filename, data


def _extract_wheel(dependency: DependencyRecord, data: bytes, root: Path) -> tuple[str, ...]:
    """Copy verified wheel Python files, rejecting collisions and unsupported binaries."""
    from io import BytesIO

    try:
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if (
                len(entries) > _MAX_WHEEL_ENTRIES
                or sum(item.file_size for item in entries) > _MAX_WHEEL_CONTENT
            ):
                raise SnapshotError("Wheel contents exceed the size limit")
            if any(item.flag_bits & 1 or item.compress_type not in {0, 8} for item in entries):
                raise SnapshotError("Wheel uses unsupported encryption or compression")
            metadata_entries = _wheel_metadata_entries(entries)
            if len(metadata_entries) != 1:
                raise SnapshotError("Wheel has ambiguous distribution metadata")
            if metadata_entries[0].file_size > _MAX_FILE:
                raise SnapshotError("Wheel distribution metadata exceeds the size limit")
            metadata = BytesParser().parsebytes(archive.read(metadata_entries[0]))
            names, versions = metadata.get_all("Name", []), metadata.get_all("Version", [])
            if (
                len(names) != 1
                or len(versions) != 1
                or canonicalize_name(names[0]) != canonicalize_name(dependency.name)
                or Version(versions[0]) != Version(dependency.version)
            ):
                raise SnapshotError("Wheel metadata does not match the dependency")
            contents: dict[str, bytes] = {}
            source_size = 0
            for item in entries:
                name = item.filename
                parts = PurePosixPath(name).parts
                if (
                    not parts
                    or name.startswith("/")
                    or "\\" in name
                    or any(part in {"..", "."} or ":" in part for part in parts)
                    or stat.S_ISLNK(item.external_attr >> 16)
                ):
                    raise SnapshotError("Wheel contains an unsafe path")
                if item.is_dir() or any(part.endswith(".dist-info") for part in parts):
                    continue
                if parts[0].endswith(".data"):
                    if len(parts) < 3 or parts[1] not in {"purelib", "platlib"}:
                        continue
                    parts = parts[2:]
                relative = PurePosixPath(*parts)
                if relative.suffix.casefold() in {".so", ".pyd", ".dll", ".pth"}:
                    raise SnapshotError("Wheel contains unsupported native or startup code")
                if relative.suffix != ".py":
                    continue
                if item.file_size > _MAX_FILE or str(relative) in contents:
                    raise SnapshotError("Wheel has oversized or duplicate Python files")
                source_size += item.file_size
                if len(contents) >= _MAX_GRAPH_FILES or source_size > _MAX_GRAPH_SOURCE:
                    raise SnapshotError("Wheel Python source exceeds the size or file limit")
                target = root.joinpath(*relative.parts)
                if target.exists() or target.is_symlink():
                    raise SnapshotError("Wheel source overlaps project or another dependency")
                contents[str(relative)] = archive.read(item)
            if not contents:
                raise SnapshotError("Wheel contains no Python source")
            for name, content in contents.items():
                target = root.joinpath(*PurePosixPath(name).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            return tuple(contents)
    except (BadZipFile, OSError, ValueError) as exc:
        raise SnapshotError("Cannot read verified wheel source") from exc
