"""Exercise recursive requirements resolution with mocked PyPI metadata."""

import hashlib
import json
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from riskoutpost.analysis import requirements_resolution
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    resolve_lockfile_upgrade,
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
    publish("root", "2.0", ("child>=2",), extras=("feature",))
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
    assert result.parents["child"] == {"root"}
    assert result.parents["optional"] == {"root"}
    assert all(
        url.startswith("https://pypi.org/simple/") or url.endswith(".metadata") for url in index[1]
    )


def test_large_requirements_resolve_without_fixed_count_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resolve 1,100 pinned projects and sidecars through the real resolver."""
    names = [f"package-{i:04}" for i in range(1100)]
    (tmp_path / "requirements.txt").write_text(
        "".join(f"{name}==1.0\n" for name in names), encoding="utf-8"
    )
    calls = {"projects": 0, "sidecars": 0}

    def metadata(name: str) -> bytes:
        """Create matching core metadata for a synthetic package."""
        return f"Metadata-Version: 2.3\nName: {name}\nVersion: 1.0\n\n".encode()

    def fetch(url: str, limit: int) -> bytes:
        """Serve synthetic PyPI project and verified sidecar responses."""
        parsed = urlsplit(url)
        if parsed.hostname == "pypi.org":
            calls["projects"] += 1
            name = parsed.path.strip("/").split("/")[-1]
            filename = f"{name.replace('-', '_')}-1.0-py3-none-any.whl"
            artifact = f"https://files.pythonhosted.org/packages/{filename}"
            return json.dumps(
                {
                    "name": name,
                    "files": [
                        {
                            "filename": filename,
                            "url": artifact,
                            "hashes": {"sha256": "a" * 64},
                            "core-metadata": {"sha256": hashlib.sha256(metadata(name)).hexdigest()},
                        }
                    ],
                }
            ).encode()
        assert parsed.hostname == "files.pythonhosted.org" and url.endswith(".whl.metadata")
        calls["sidecars"] += 1
        name = parsed.path.rsplit("/", 1)[-1].split("-", 1)[0].replace("_", "-")
        return metadata(name)

    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    result = resolve_requirements(tmp_path, None, "requirements.txt", python_target("3.12.0"))
    assert [item.name for item in result.dependencies] == names
    assert calls == {"projects": 1100, "sidecars": 1100}


def test_resolution_deadline_still_fails_explicitly(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep stalled resolution bounded after removing fixed package-count limits."""
    (tmp_path / "requirements.txt").write_text("root==1.0\n", encoding="utf-8")
    monkeypatch.setattr(requirements_resolution, "_RESOLUTION_TIMEOUT", 0)
    with pytest.raises(RequirementsResolutionError, match="timed out"):
        resolve_requirements(tmp_path, None, "requirements.txt")


def test_upgrade_simulation_changes_only_the_requested_root(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Resolve a candidate root upgrade without editing the project's requirements."""
    manifest = tmp_path / "requirements.txt"
    original = "root[feature]==1.0\n"
    manifest.write_text(original, encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", upgrade=("root", "2.0"))
    assert {item.name: item.version for item in result.dependencies} == {
        "root": "2.0",
        "child": "2.0",
    }
    assert result.parents["child"] == {"root"}
    assert manifest.read_text(encoding="utf-8") == original


@pytest.mark.parametrize("lock_name", ["uv.lock", "poetry.lock"])
def test_lockfile_upgrade_simulation_preserves_project_declarations(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]], lock_name: str
) -> None:
    """Re-resolve an upgraded root without changing the project's TOML or lockfile."""
    project = tmp_path / "pyproject.toml"
    original = '[project]\nname = "app"\nversion = "1"\ndependencies = ["root==1.0"]\n'
    project.write_text(original, encoding="utf-8")
    lock = tmp_path / lock_name
    lock.write_text("version = 1\n", encoding="utf-8")

    result = resolve_lockfile_upgrade(
        tmp_path, None, lock_name, python_target("3.12"), ("root", "2.0")
    )

    assert {item.name: item.version for item in result.dependencies} == {
        "root": "2.0",
        "child": "2.0",
    }
    assert project.read_text(encoding="utf-8") == original
    assert lock.read_text(encoding="utf-8") == "version = 1\n"


def test_lockfile_upgrade_rejects_unmodeled_constraints(tmp_path: Path) -> None:
    """Do not propose upgrades while ignoring uv-specific constraints."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["root==1"]\n[tool.uv]\nconstraint-dependencies = ["child<2"]\n',
        encoding="utf-8",
    )
    with pytest.raises(InventoryError, match="constraint-dependencies"):
        resolve_lockfile_upgrade(tmp_path, None, "uv.lock", python_target("3.12"), ("root", "2"))


def test_lockfile_upgrade_uses_committed_project(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Resolve the manifest from the selected commit rather than the worktree."""
    project = tmp_path / "pyproject.toml"
    project.write_text('[project]\ndependencies = ["root==1"]\n', encoding="utf-8")
    for args in (
        ["init", "-q"],
        ["add", "pyproject.toml"],
        ["-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "test"],
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    project.write_text('[project]\ndependencies = ["other==1"]\n', encoding="utf-8")

    result = resolve_lockfile_upgrade(
        tmp_path, commit, "uv.lock", python_target("3.12"), ("root", "2.0")
    )

    assert {item.name for item in result.dependencies} == {"root", "child"}
    assert project.read_text(encoding="utf-8") == '[project]\ndependencies = ["other==1"]\n'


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
