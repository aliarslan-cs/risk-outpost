"""Exercise recursive requirements resolution with mocked PyPI metadata."""

import hashlib
import io
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from riskoutpost import cli
from riskoutpost.analysis import requirements_resolution
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    resolve_lockfile_upgrade,
    resolve_project,
    resolve_requirements,
)
from riskoutpost.domain.models import DependencyScope
from riskoutpost.intelligence.cache import CachedResult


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
    publish(
        "crewai",
        "1.15.45",
        ("google-sdk>=1; extra == 'google-genai'",),
        extras=("google-genai",),
    )
    publish("google-sdk", "1.0")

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


def test_project_resolves_extras_markers_ranges_and_scopes(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Resolve active project roots and propagate their scopes through the graph."""
    project = tmp_path / "pyproject.toml"
    project.write_text(
        """
[project]
dependencies = [
  "root[feature]>=1,<2; python_version >= '3.12'",
  "missing==1; python_version < '3.0'",
]
[project.optional-dependencies]
cli = ["windows-only==1.0"]
[dependency-groups]
test = ["child>=2"]
""",
        encoding="utf-8",
    )
    result = resolve_project(tmp_path, None, "pyproject.toml", python_target("3.12"))
    dependencies = {item.name: item for item in result.dependencies}
    assert set(dependencies) == {"root", "child", "optional", "windows-only"}
    assert dependencies["root"].version == "1.0"
    assert dependencies["root"].scope is DependencyScope.RUNTIME
    assert dependencies["optional"].scope is DependencyScope.RUNTIME
    assert not dependencies["optional"].is_direct
    assert dependencies["child"].is_direct
    assert dependencies["child"].scope is DependencyScope.RUNTIME
    assert result.parents["optional"] == {"root"}
    assert result.assumed
    assert not any("/missing/" in url for url in index[1])


def test_project_propagates_optional_and_test_scopes(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Keep distinct declaration scopes when dependencies do not share paths."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["root==2.0"]\n'
        '[project.optional-dependencies]\ncli = ["optional==1.0"]\n'
        '[dependency-groups]\ntest = ["windows-only==1.0"]\n',
        encoding="utf-8",
    )
    result = resolve_project(tmp_path, None, "pyproject.toml")
    scopes = {item.name: item.scope for item in result.dependencies}
    assert scopes["root"] is DependencyScope.RUNTIME
    assert scopes["child"] is DependencyScope.RUNTIME
    assert scopes["optional"] is DependencyScope.OPTIONAL
    assert scopes["windows-only"] is DependencyScope.TEST


def test_project_upgrade_preserves_extras_and_does_not_change_manifest(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Re-resolve an upgraded TOML root with its requested extras."""
    project = tmp_path / "pyproject.toml"
    original = '[project]\ndependencies = ["root[feature]>=1,<2"]\n'
    project.write_text(original, encoding="utf-8")
    result = resolve_project(tmp_path, None, "pyproject.toml", upgrade=("root", "2.0"))
    assert {item.name: item.version for item in result.dependencies} == {
        "root": "2.0",
        "child": "2.0",
    }
    assert result.parents["child"] == {"root"}
    assert project.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    ("declarations", "message"),
    [
        ('dependencies = ["root @ https://example.invalid/root.whl"]', "direct URLs"),
        ('dependencies = ["root[missing]==1.0"]', "cannot be resolved"),
    ],
)
def test_project_rejects_unsupported_or_unresolvable_inputs(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]], declarations: str, message: str
) -> None:
    """Do not skip direct URLs or extras absent from the distribution metadata."""
    (tmp_path / "pyproject.toml").write_text(f"[project]\n{declarations}\n", encoding="utf-8")
    with pytest.raises(InventoryError, match=message):
        resolve_project(tmp_path, None, "pyproject.toml")


def test_project_resolution_uses_committed_toml(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]]
) -> None:
    """Resolve the selected commit instead of a modified working-tree manifest."""
    project = tmp_path / "pyproject.toml"
    project.write_text('[project]\ndependencies = ["root[feature]==1.0"]\n', encoding="utf-8")
    for args in (
        ["init", "-q"],
        ["add", "pyproject.toml"],
        ["-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "test"],
    ):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    project.write_text('[project]\ndependencies = ["missing==1"]\n', encoding="utf-8")
    result = resolve_project(tmp_path, commit, "pyproject.toml")
    assert {item.name for item in result.dependencies}.issuperset({"root", "optional"})
    assert not any("/missing/" in url for url in index[1])


def test_cli_scans_project_extras_using_the_real_resolver(
    tmp_path: Path, index: tuple[dict[str, list[dict]], list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scan TOML roots and their extra dependencies without contacting providers."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["crewai[google-genai]==1.15.45"]\n', encoding="utf-8"
    )
    observed: list[str] = []

    class OfflineCache:
        ttl_seconds = 3600

        def query_advisories(self, dependency):
            observed.append(dependency.name)
            return CachedResult([], datetime.now(UTC), 0, False)

    monkeypatch.setattr(cli, "IntelligenceCache", lambda: OfflineCache())
    args = cli.create_parser().parse_args(["check", str(tmp_path), "--no-ai", "--json"])
    output = io.StringIO()
    assert cli.check_command(args, output) == 0
    assert json.loads(output.getvalue())["decision"]["status"] == "PASS"
    assert set(observed) == {"crewai", "google-sdk"}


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
