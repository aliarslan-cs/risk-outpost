"""Verify that static checks enforce the inventory adapter contract."""

import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("compatible", [True, False])
def test_inventory_adapter_signature_is_checked(tmp_path: Path, compatible: bool) -> None:
    """Accept the PyPI adapter and reject an adapter with an incompatible signature."""
    source = tmp_path / "adapter.py"
    if compatible:
        adapter = (
            "from riskoutpost.analysis.python_inventory import inventory_dependencies as adapter"
        )
    else:
        adapter = (
            "def adapter(path: int) -> str:\n"
            '    """Provide an intentionally incompatible adapter."""\n'
            "    return str(path)\n"
        )
    source.write_text(
        "from riskoutpost.domain.ports import DependencyInventory\n"
        f"{adapter}\n"
        "inventory: DependencyInventory = adapter\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-m", "mypy", "--no-incremental", str(source)],
        capture_output=True,
        text=True,
        check=False,
    )
    if compatible:
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode == 1, result.stdout + result.stderr
        assert "Incompatible types in assignment" in result.stdout
