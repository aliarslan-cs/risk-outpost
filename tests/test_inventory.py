"""Tests for dependency inventory from Python project inputs."""

from pathlib import Path

import pytest

from riskoutpost.analysis import inventory as inventory_module
from riskoutpost.analysis.inventory import (
    InventoryError,
    UnsupportedEcosystemError,
    inventory_dependencies,
    inventory_with_parents,
)
from riskoutpost.analysis.python_inventory import inventory_dependencies as python_inventory
from riskoutpost.domain.models import DependencyRecord, DependencyScope
from riskoutpost.domain.ports import DependencyInventory


def test_python_inventory_satisfies_port_and_preserves_existing_entry_point(tmp_path: Path) -> None:
    """Use the Python implementation via the generic callable and old import path."""
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.32.0\n", encoding="utf-8")
    inventory: DependencyInventory = python_inventory

    assert inventory(manifest) == inventory_dependencies(manifest)
    assert inventory(manifest) == inventory_dependencies(manifest, ecosystem="PyPI")
    with pytest.raises(InventoryError):
        inventory(tmp_path / "unsupported.txt")


def test_inventory_selects_requested_ecosystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dispatch a single request to its selected adapter without Python normalization."""
    manifest = tmp_path / "package-lock.json"
    expected = DependencyRecord(
        name="@example/package", ecosystem="npm", version="1.0.0", is_direct=True
    )

    def fake_inventory(path: Path) -> list[DependencyRecord]:
        """Return a representative result from another ecosystem's adapter."""
        assert path == manifest
        return [expected]

    monkeypatch.setitem(inventory_module._INVENTORIES, "npm", fake_inventory)
    assert inventory_dependencies(manifest, ecosystem="npm") == [expected]


@pytest.mark.parametrize("ecosystem", ["npm", "", "pypi"])
def test_inventory_rejects_unsupported_ecosystems(tmp_path: Path, ecosystem: str) -> None:
    """Do not silently use PyPI for an unsupported or misspelled ecosystem."""
    with pytest.raises(UnsupportedEcosystemError, match="Unsupported inventory ecosystem"):
        inventory_dependencies(tmp_path / "requirements.txt", ecosystem=ecosystem)


def test_pinned_pyproject_inventory(tmp_path: Path) -> None:
    """Parse direct PEP 621 and dependency-group pins with their scopes."""
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(
        """
[project]
name = "example"
version = "1.0"
dependencies = ["My_Package==1.2"]
[project.optional-dependencies]
cli = ["click==8.1"]
[dependency-groups]
test = ["pytest==8.0"]
""",
        encoding="utf-8",
    )
    records = {record.name: record for record in inventory_dependencies(manifest)}
    assert set(records) == {"my-package", "click", "pytest"}
    assert records["my-package"].version == "1.2"
    assert records["my-package"].scope is DependencyScope.RUNTIME
    assert records["click"].scope is DependencyScope.OPTIONAL
    assert records["pytest"].scope is DependencyScope.TEST
    assert all(record.is_direct for record in records.values())


def test_requirements_requires_concrete_direct_pins(tmp_path: Path) -> None:
    """Normalize pinned requirements without asserting a production scope."""
    path = tmp_path / "requirements.txt"
    path.write_text("# local requirements\nMy_Package==1.2 # comment\n", encoding="utf-8")
    record = inventory_dependencies(path)[0]
    assert (record.name, record.version, record.scope, record.is_direct) == (
        "my-package",
        "1.2",
        DependencyScope.UNKNOWN,
        True,
    )
    path.write_text("requests>=2\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="exact =="):
        inventory_dependencies(path)


def test_uv_lock_walks_transitive_graph_and_retains_scope(tmp_path: Path) -> None:
    """Inventory direct and transitive lockfile dependencies by root scope."""
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "app"
version = "1.0"
dependencies = ["requests>=2"]
[dependency-groups]
test = ["pytest>=8"]
""",
        encoding="utf-8",
    )
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """
version = 1
[[package]]
name = "requests"
version = "2.32.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]
[[package]]
name = "urllib3"
version = "2.2.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "pytest"
version = "8.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]
""",
        encoding="utf-8",
    )
    records = {record.name: record for record in inventory_dependencies(lock)}
    assert set(records) == {"requests", "urllib3", "pytest"}
    assert records["requests"].is_direct
    assert records["pytest"].scope is DependencyScope.TEST
    assert records["urllib3"].scope is DependencyScope.RUNTIME
    assert not records["urllib3"].is_direct
    _, parents = inventory_with_parents(lock)
    assert parents["urllib3"] == {"requests", "pytest"}


def test_poetry_lock_resolves_legacy_manifest_and_transitives(tmp_path: Path) -> None:
    """Resolve common Poetry version constraints against locked dependencies."""
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.poetry]
name = "app"
version = "1.0"
[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31"
[tool.poetry.group.dev.dependencies]
pytest = "~8.0"
""",
        encoding="utf-8",
    )
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        """
[[package]]
name = "requests"
version = "2.32.0"
[package.dependencies]
urllib3 = ">=1.21,<3"
[[package]]
name = "urllib3"
version = "2.2.0"
[[package]]
name = "pytest"
version = "8.0.2"
""",
        encoding="utf-8",
    )
    records = {record.name: record for record in inventory_dependencies(lock)}
    assert records["requests"].is_direct
    assert records["urllib3"].scope is DependencyScope.RUNTIME
    assert not records["urllib3"].is_direct
    assert records["pytest"].scope is DependencyScope.DEVELOPMENT
    _, parents = inventory_with_parents(lock)
    assert parents["urllib3"] == {"requests"}


@pytest.mark.parametrize(
    "content",
    [
        "requests>=2\n",
        "requests==2; python_version < '3.12'\n",
        "-r other.txt\n",
        "requests @ https://example.com/requests.whl\n",
    ],
)
def test_unsupported_requirements_are_explicit_errors(tmp_path: Path, content: str) -> None:
    """Never claim an exact inventory for unresolved or conditional inputs."""
    path = tmp_path / "requirements.txt"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InventoryError):
        inventory_dependencies(path)


def test_lockfile_rejects_missing_or_conditional_graph_edges(tmp_path: Path) -> None:
    """Reject incomplete and environment-specific graphs instead of omitting nodes."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["requests>=2"]\n', encoding="utf-8"
    )
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """
[[package]]
name = "requests"
version = "2.32"
source = { registry = "https://pypi.org/simple" }
dependencies = [{name = "urllib3", marker = "python_version >= '3.12'"}]
""",
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="conditional"):
        inventory_dependencies(lock)
    lock.write_text(
        lock.read_text(encoding="utf-8").replace(", marker = \"python_version >= '3.12'\"", ""),
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="missing locked package"):
        inventory_dependencies(lock)


def test_invalid_or_ambiguous_inputs_are_errors(tmp_path: Path) -> None:
    """Surface invalid TOML, unsupported formats, and duplicate locked versions."""
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text("[project\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="Cannot read"):
        inventory_dependencies(manifest)
    with pytest.raises(InventoryError, match="unsupported dependency file"):
        inventory_dependencies(tmp_path / "unknown.lock")
    manifest.write_text('[project]\ndependencies = ["a>=1"]\n', encoding="utf-8")
    lock = tmp_path / "uv.lock"
    lock.write_text(
        '[[package]]\nname = "a"\nversion = "1"\n[[package]]\nname = "a"\nversion = "2"\n',
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="multiple locked"):
        inventory_dependencies(lock)


def test_stale_lock_and_legacy_uv_groups_are_errors(tmp_path: Path) -> None:
    """Reject mismatched versions and declarations the parser cannot cover."""
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text('[project]\ndependencies = ["a>=2"]\n', encoding="utf-8")
    lock = tmp_path / "uv.lock"
    lock.write_text(
        '[[package]]\nname = "a"\nversion = "1"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="does not satisfy"):
        inventory_dependencies(lock)
    manifest.write_text(
        '[project]\ndependencies = []\n[tool.uv]\ndev-dependencies = ["pytest"]\n',
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="legacy tool.uv"):
        inventory_dependencies(manifest)
    manifest.write_text(
        '[project]\ndependencies = ["a==1"]\n[tool.uv.sources]\n'
        'a = { git = "https://example.com/a.git" }\n',
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="tool.uv.sources"):
        inventory_dependencies(manifest)
