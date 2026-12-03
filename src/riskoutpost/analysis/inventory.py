"""Select one ecosystem-specific dependency inventory per invocation."""

from pathlib import Path

from riskoutpost.analysis import python_inventory
from riskoutpost.analysis.python_inventory import InventoryError as InventoryError
from riskoutpost.domain.models import DependencyRecord
from riskoutpost.domain.ports import DependencyInventory

_INVENTORIES: dict[str, DependencyInventory] = {
    "PyPI": python_inventory.inventory_dependencies,
}


class UnsupportedEcosystemError(ValueError):
    """Report an ecosystem for which no inventory adapter is available."""


def select_inventory(ecosystem: str) -> DependencyInventory:
    """Return the inventory adapter for an explicitly supported ecosystem."""
    if ecosystem not in _INVENTORIES:
        raise UnsupportedEcosystemError(f"Unsupported inventory ecosystem: {ecosystem!r}")
    return _INVENTORIES[ecosystem]


def inventory_dependencies(path: Path, *, ecosystem: str = "PyPI") -> list[DependencyRecord]:
    """Inventory a file using the selected ecosystem; default to PyPI for compatibility."""
    return select_inventory(ecosystem)(path)


def inventory_with_parents(
    path: Path, *, ecosystem: str = "PyPI"
) -> tuple[list[DependencyRecord], dict[str, set[str]]]:
    """Inventory dependencies and their parent edges for the selected ecosystem."""
    select_inventory(ecosystem)
    return python_inventory.inventory_with_parents(path)
