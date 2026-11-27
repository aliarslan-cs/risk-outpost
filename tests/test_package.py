"""Smoke tests for the RiskOutpost package."""

from importlib.metadata import version

import riskoutpost


def test_installed_package_version_matches_module_version() -> None:
    """Keep package metadata and the importable version in sync."""
    assert version("riskoutpost") == riskoutpost.__version__
