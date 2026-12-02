"""Exercise recursive requirements resolution with mocked PyPI metadata."""

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from riskoutpost.analysis import requirements_resolution
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    resolve_requirements,
)


@pytest.fixture
def index(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, list[dict]], list[str]]:
    """Provide an offline PyPI Simple index and verified metadata sidecars."""
    projects: dict[str, list[dict]] = {}
    sidecars: dict[str, bytes] = {}
    requests: list[str] = []

    def publish(
        name: str,
        version: str,
        requires: tuple[str, ...] = (),
        *,
        extras: tuple[str, ...] = (),
        sdist: bool = False,
    ) -> None:
        """Publish a synthetic release and its core metadata."""
        distribution = name.replace("-", "_")
        filename = (
            f"{distribution}-{version}.tar.gz"
            if sdist
            else f"{distribution}-{version}-py3-none-any.whl"
        )
        url = f"https://files.pythonhosted.org/packages/{filename}"
        metadata = (
            f"Metadata-Version: 2.3\nName: {name}\nVersion: {version}\n"
            + "".join(f"Provides-Extra: {extra}\n" for extra in extras)
            + "".join(f"Requires-Dist: {requirement}\n" for requirement in requires)
            + "\n"
        ).encode()
        sidecars[url + ".metadata"] = metadata
        projects.setdefault(name, []).append(
            {
                "filename": filename,
                "url": url,
                "hashes": {"sha256": "a" * 64},
                "core-metadata": {"sha256": hashlib.sha256(metadata).hexdigest()},
            }
        )

    publish(
        "root",
        "1.0",
        ("child>=1", "optional; extra == 'feature'", "windows-only; sys_platform == 'win32'"),
        extras=("feature",),
    )
    publish("child", "1.0")
    publish("child", "2.0")
    publish("optional", "1.0", sdist=True)
    publish("windows-only", "1.0")

    def fetch(url: str, limit: int) -> bytes:
        """Serve only Simple JSON and sidecar requests, never distributions."""
        requests.append(url)
        if url in sidecars:
            return sidecars[url]
        if urlsplit(url).hostname == "pypi.org":
            name = urlsplit(url).path.strip("/").split("/")[-1]
            return json.dumps({"name": name, "files": projects.get(name, [])}).encode()
        raise AssertionError(f"Unexpected artifact download: {url}")

    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    return projects, requests


def test_recursive_resolution_uses_sidecars_and_extras(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Resolve transitive dependencies and extras without downloading artifacts."""
    (tmp_path / "requirements.txt").write_text("root[feature]==1.0\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt")
    versions = {item.name: item.version for item in result.dependencies}
    assert versions["root"] == "1.0"
    assert versions["child"] == "2.0"
    assert versions["optional"] == "1.0"
    assert next(item for item in result.dependencies if item.name == "root").is_direct
    assert not next(item for item in result.dependencies if item.name == "child").is_direct
    assert all(
        url.startswith("https://pypi.org/simple/") or url.endswith(".metadata") for url in index[1]
    )


@pytest.mark.parametrize("value", ["--no-index", "--index-url https://example.invalid/simple"])
def test_unsupported_indexes_fail(tmp_path: Path, value: str) -> None:
    """Reject local-only and custom indexes rather than silently ignoring them."""
    (tmp_path / "requirements.txt").write_text(f"{value}\nroot==1.0\n", encoding="utf-8")
    with pytest.raises(InventoryError):
        resolve_requirements(tmp_path, None, "requirements.txt")


@pytest.mark.parametrize("missing", [True, False])
def test_missing_or_unverified_sidecar_is_an_error(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]], missing: bool
) -> None:
    """Reject missing metadata and sidecars with a mismatching advertised digest."""
    (tmp_path / "requirements.txt").write_text("root==1.0\n", encoding="utf-8")
    index[0]["root"][0]["core-metadata"] = None if missing else {"sha256": "b" * 64}
    with pytest.raises(RequirementsResolutionError, match="verified metadata|SHA-256"):
        resolve_requirements(tmp_path, None, "requirements.txt")


def test_uses_an_alternative_distribution_with_verified_metadata(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Choose available sidecar metadata over an equally compatible artifact without it."""
    project = index[0]["root"]
    project.append({**project[0], "filename": "root-1.0-1-py3-none-any.whl", "core-metadata": None})
    (tmp_path / "requirements.txt").write_text("root==1.0\n", encoding="utf-8")
    assert resolve_requirements(tmp_path, None, "requirements.txt").dependencies


def test_dynamic_dependency_metadata_is_not_treated_as_complete(
    tmp_path: Path,
    index: tuple[dict[str, list[dict]], list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject dynamic dependencies rather than silently omitting build-time requirements."""
    original = requirements_resolution._fetch
    metadata_url = index[0]["optional"][0]["url"] + ".metadata"
    data = original(metadata_url, 1024 * 1024) + b"Dynamic: Requires-Dist\n"
    # Insert the dynamic header before the metadata body separator.
    data = data.replace(b"\n\nDynamic: Requires-Dist\n", b"\nDynamic: Requires-Dist\n\n")
    index[0]["optional"][0]["core-metadata"] = {"sha256": hashlib.sha256(data).hexdigest()}
    monkeypatch.setattr(
        requirements_resolution,
        "_fetch",
        lambda url, limit: data if url == metadata_url else original(url, limit),
    )
    (tmp_path / "requirements.txt").write_text("root[feature]==1.0\n", encoding="utf-8")
    with pytest.raises(RequirementsResolutionError, match="dynamic"):
        resolve_requirements(tmp_path, None, "requirements.txt")


def test_target_python_selects_compatible_release(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Skip distributions whose advertised Python requirement excludes the target."""
    index[0]["child"][1]["requires-python"] = ">=3.13"
    (tmp_path / "requirements.txt").write_text("root==1.0\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", target=python_target("3.12"))
    assert next(item.version for item in result.dependencies if item.name == "child") == "1.0"
