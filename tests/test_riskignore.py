"""Verify .riskignore parsing and explicit rejection of unsafe entries."""

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from riskoutpost.riskignore import load_risk_acceptances


@pytest.mark.parametrize(
    "content",
    [
        "risks:\n- finding_id: one\n  reason: approved\n",
        "risks:\n- finding_id: one\n  reason: approved\n  expires: invalid\n",
        "risks:\n- finding_id: one\n  reason: approved\n  expires: 2000-01-01\n",
        "risks:\n- finding_id: one\n  reason: ' '\n  expires: 2099-01-01\n",
        "risks: [\n",
        "risks:\n- finding_id: one\n  reason: approved\n  expires: 2099-01-01\n"
        "- finding_id: one\n  reason: duplicate\n  expires: 2099-01-01\n",
    ],
)
def test_invalid_riskignore_is_rejected(tmp_path: Path, content: str) -> None:
    """Invalid, expired, malformed and ambiguous entries are never applied."""
    (tmp_path / ".riskignore").write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_risk_acceptances(tmp_path, None)


def test_current_utc_expiry_is_inclusive(tmp_path: Path) -> None:
    """An acceptance expires at the end of its stated UTC date."""
    today = datetime.now(UTC).date()
    (tmp_path / ".riskignore").write_text(
        f"risks:\n- finding_id: one\n  reason: approved\n  expires: {today}\n",
        encoding="utf-8",
    )
    result = load_risk_acceptances(tmp_path, None)
    assert len(result) == 1
    assert result[0].expires == today


def test_commit_mode_uses_committed_riskignore(tmp_path: Path) -> None:
    """Uncommitted edits cannot change exceptions for a selected commit."""
    ignore = tmp_path / ".riskignore"
    ignore.write_text(
        "risks:\n- finding_id: one\n  reason: approved\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    for args in (
        ["init", "-q"],
        ["config", "user.email", "test@example.invalid"],
        ["config", "user.name", "Test"],
        ["add", ".riskignore"],
        ["commit", "-qm", "test"],
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    ignore.write_text("invalid", encoding="utf-8")
    assert load_risk_acceptances(tmp_path, commit)[0].reason == "approved"
    with pytest.raises(ValueError):
        load_risk_acceptances(tmp_path, None)


def test_package_acceptance_normalizes_name_and_version(tmp_path: Path) -> None:
    (tmp_path / ".riskignore").write_text(
        "risks:\n- package: Example_Package:1.0.0\n"
        "  reason: approved\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    result = load_risk_acceptances(tmp_path, None)
    assert result[0].package == "example-package:1.0.0"
    assert result[0].finding_id is None


@pytest.mark.parametrize(
    "selectors",
    [
        "package: example",
        "package: example:not-a-version",
        "package: example:*",
        "package: example:1\n  finding_id: one",
        "package: example:1\n  extra: invalid",
    ],
)
def test_invalid_package_acceptance_is_rejected(tmp_path: Path, selectors: str) -> None:
    (tmp_path / ".riskignore").write_text(
        f"risks:\n- {selectors}\n  reason: approved\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_risk_acceptances(tmp_path, None)


def test_duplicate_normalized_package_acceptances_are_rejected(tmp_path: Path) -> None:
    (tmp_path / ".riskignore").write_text(
        "risks:\n- package: Example_Package:1.0\n"
        "  reason: approved\n  expires: 2099-01-01\n"
        "- package: example-package:1.0\n"
        "  reason: approved\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_risk_acceptances(tmp_path, None)
