"""Load explicit, expiring risk acceptances without suppressing input errors."""

from datetime import UTC, datetime
from pathlib import Path

import yaml  # type: ignore[import-untyped]
from pydantic import TypeAdapter

from riskoutpost.analysis.git_access import _git, _GitError
from riskoutpost.domain.models import RiskAcceptance

_MAX_SIZE = 64 * 1024


def load_risk_acceptances(repository: Path, commit_sha: str | None) -> list[RiskAcceptance]:
    """Read the local or committed .riskignore, validating every acceptance."""
    try:
        if commit_sha is not None:
            entry = _git(repository, "ls-tree", "-z", commit_sha, "--", ".riskignore", limit=4096)
            if not entry:
                return []
            metadata, git_path = entry.rstrip(b"\0").split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            if git_path != b".riskignore" or kind != "blob" or mode not in {"100644", "100755"}:
                raise ValueError("Committed .riskignore must be a regular file")
            content = _git(repository, "cat-file", "blob", object_id, limit=_MAX_SIZE)
        else:
            path = repository / ".riskignore"
            if path.is_symlink():
                raise ValueError(".riskignore must not be a symlink")
            try:
                with path.open("rb") as stream:
                    content = stream.read(_MAX_SIZE + 1)
            except FileNotFoundError:
                return []
            if len(content) > _MAX_SIZE:
                raise ValueError(".riskignore exceeds the size limit")
        document = yaml.safe_load(content)
    except (_GitError, OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot read .riskignore: {exc}") from exc

    if not isinstance(document, dict) or set(document) != {"risks"}:
        raise ValueError(".riskignore must contain only a risks list")
    entries = TypeAdapter(list[RiskAcceptance]).validate_python(document["risks"])
    if len({(item.finding_id, item.package) for item in entries}) != len(entries):
        raise ValueError(".riskignore contains duplicate acceptance selectors")
    if any(item.expires < datetime.now(UTC).date() for item in entries):
        raise ValueError(".riskignore contains an expired acceptance")
    return entries
