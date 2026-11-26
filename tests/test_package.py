"""Smoke tests for the ReachGate package."""

from importlib.metadata import version

import reachgate


def test_installed_package_version_matches_module_version() -> None:
    """Keep package metadata and the importable version in sync."""
    assert version("reachgate") == reachgate.__version__
