"""Read bounded project manifests and public package metadata."""

from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from riskoutpost.analysis.git_access import _git, _GitError
from riskoutpost.settings import get_settings

_MAX_TOTAL = 8 * 1024 * 1024


class SnapshotError(RuntimeError):
    """Report source metadata that cannot be read safely."""


def _project_file(repository: Path, commit: str | None, name: str) -> bytes | None:
    """Read a bounded local or committed project file."""
    if commit is not None:
        try:
            entry = _git(repository, "ls-tree", "-z", commit, "--", name, limit=4096)
            if not entry:
                return None
            metadata, raw_name = entry.rstrip(b"\0").split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            if raw_name.decode("utf-8") != name or kind != "blob" or mode not in {
                "100644", "100755"
            }:
                raise SnapshotError(f"Committed {name} is not a regular file")
            return _git(repository, "cat-file", "blob", object_id, limit=_MAX_TOTAL)
        except (_GitError, UnicodeError, ValueError) as exc:
            raise SnapshotError(f"Cannot read committed {name}") from exc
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


def _fetch(url: str, limit: int) -> bytes:
    """Fetch bounded public metadata without uploading project source."""
    try:
        with urlopen(
            Request(
                url,
                headers={
                    "Accept": (
                        "application/vnd.pypi.simple.v1+json"
                        if url.startswith("https://pypi.org/simple/")
                        else "application/json" if url.endswith("/json") else "*/*"
                    )
                },
            ),
            timeout=get_settings().provider_timeout_seconds,
        ) as response:
            data = response.read(limit + 1)
    except (URLError, TimeoutError, OSError) as exc:
        raise SnapshotError("PyPI source download unavailable") from exc
    if len(data) > limit:
        raise SnapshotError("PyPI source download exceeds the size limit")
    return data
