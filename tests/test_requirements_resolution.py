"""Exercise safe requirements resolution using local wheel metadata."""

import hashlib
import json
import subprocess
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from riskoutpost.analysis import requirements_resolution
from riskoutpost.analysis.cli_python_snapshot import _extract_wheel
from riskoutpost.analysis.python_inventory import InventoryError
from riskoutpost.analysis.python_target import python_target
from riskoutpost.analysis.requirements_resolution import (
    RequirementsResolutionError,
    resolve_requirements,
)
from riskoutpost.domain.models import DependencyRecord


def _wheel(
    directory: Path, name: str, version: str, requirements: tuple[str, ...] = (),
    requires_python: str | None = None, extras: tuple[str, ...] = (),
) -> Path:
    """Create one wheel with static dependency metadata."""
    path = directory / f"{name}-{version}-py3-none-any.whl"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    metadata += "".join(f"Requires-Dist: {item}\n" for item in requirements)
    if requires_python:
        metadata += f"Requires-Python: {requires_python}\n"
    metadata += "".join(f"Provides-Extra: {extra}\n" for extra in extras)
    with ZipFile(path, "w") as archive:
        archive.writestr(f"{name}.py", "def vulnerable():\n    pass\n")
        archive.writestr(f"{name}-{version}.dist-info/METADATA", metadata + "\n")
    return path


def test_resolves_ranges_extras_transitives_and_constraints(tmp_path: Path) -> None:
    """Backtrack across compatible wheels and honor includes, markers and extras."""
    project = tmp_path / "project"
    project.mkdir()
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "root", "1.0", ("dep>=2", "feature>=1; extra == 'cli'"), extras=("cli",))
    _wheel(wheels, "root", "2.0", ("dep<2",), extras=("cli",))
    _wheel(wheels, "dep", "1.0")
    _wheel(wheels, "dep", "2.0")
    _wheel(wheels, "feature", "1.0")
    (project / "requirements.txt").write_text(
        "-r direct.txt\n-c constraints.txt\nmissing; python_version < '2'\n",
        encoding="utf-8",
    )
    (project / "direct.txt").write_text("root[cli]>=1\n", encoding="utf-8")
    (project / "constraints.txt").write_text("dep>=2\n", encoding="utf-8")

    result = resolve_requirements(project, None, "requirements.txt", wheels)

    records = {item.name: item for item in result.dependencies}
    assert {name: item.version for name, item in records.items()} == {
        "root": "1.0", "dep": "2.0", "feature": "1.0"
    }
    assert records["root"].is_direct
    assert not records["dep"].is_direct
    assert result.assumed


def test_requirement_hashes_choose_matching_wheel_and_reject_mismatch(tmp_path: Path) -> None:
    """Enforce declared SHA-256 hashes against the selected local artifact."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = _wheel(wheels, "example", "1.0")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    manifest = tmp_path / "requirements.txt"
    manifest.write_text(
        f"example==1.0 \\\n    --hash=sha256:{digest}\n", encoding="utf-8"
    )
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert not result.assumed
    assert result.wheels[("example", "1.0")][wheel.name] == digest
    manifest.write_text(f"example==1.0 --hash=sha256:{'0' * 64}\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="cannot be resolved"):
        resolve_requirements(tmp_path, None, "requirements.txt", wheels)


def test_large_wheel_contents_do_not_prevent_bounded_metadata_resolution(tmp_path: Path) -> None:
    """Resolve and extract source from a wheel larger than the previous download limit."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = wheels / "example-1.0-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        # Model a large artifact without allocating its entire payload at once.
        with archive.open("example/data.bin", "w") as payload:
            for _ in range(55):
                payload.write(b"x" * (1024 * 1024))
        for index in range(501):
            archive.writestr(f"example/data/module_{index}.py", "pass\n")
        archive.writestr(
            "example-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: example\nVersion: 1.0\n\n",
        )
    assert wheel.stat().st_size > 32 * 1024 * 1024
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert result.dependencies[0].version == "1.0"
    output = tmp_path / "source"
    output.mkdir()
    paths = _extract_wheel(
        DependencyRecord(name="example", ecosystem="PyPI", version="1.0", is_direct=True),
        wheel.read_bytes(), output,
    )
    assert len(paths) == 501


def test_oversized_wheel_metadata_is_rejected_with_filename(tmp_path: Path) -> None:
    """Reject oversized metadata while identifying the responsible wheel."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = wheels / "example-1.0-py3-none-any.whl"
    with ZipFile(wheel, "w", ZIP_DEFLATED) as archive:
        archive.writestr(
            "example-1.0.dist-info/METADATA",
            b"Name: example\nVersion: 1.0\n" + b"x" * (1024 * 1024),
        )
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    with pytest.raises(RequirementsResolutionError, match="example-1.0.*oversized metadata"):
        resolve_requirements(tmp_path, None, "requirements.txt", wheels)


def test_vendored_distribution_metadata_is_not_treated_as_wheel_metadata(tmp_path: Path) -> None:
    """Read the root distribution rather than metadata for vendored packages."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = _wheel(wheels, "example", "1.0")
    with ZipFile(wheel, "a") as archive:
        archive.writestr(
            "example/_vendor/other-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: other\nVersion: 2.0\n\n",
        )
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert result.dependencies[0].name == "example"


def test_multiple_root_distribution_metadata_entries_are_rejected(tmp_path: Path) -> None:
    """Do not guess which distribution owns an ambiguous wheel."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = _wheel(wheels, "example", "1.0")
    with ZipFile(wheel, "a") as archive:
        archive.writestr(
            "other-2.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: other\nVersion: 2.0\n\n",
        )
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    with pytest.raises(RequirementsResolutionError, match="ambiguous metadata"):
        resolve_requirements(tmp_path, None, "requirements.txt", wheels)


def test_hashes_can_select_an_alternative_compatible_wheel(tmp_path: Path) -> None:
    """Choose a hash-allowed artifact even when another compatible wheel exists."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "1.0")
    alternative = wheels / "example-1.0-py2.py3-none-any.whl"
    with ZipFile(alternative, "w") as archive:
        archive.writestr("example.py", "def vulnerable():\n    return 1\n")
        archive.writestr(
            "example-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: example\nVersion: 1.0\n"
        )
    digest = hashlib.sha256(alternative.read_bytes()).hexdigest()
    (tmp_path / "requirements.txt").write_text(
        f"example==1.0 --hash=sha256:{digest}\n", encoding="utf-8"
    )
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert result.wheels[("example", "1.0")] == {alternative.name: digest}


def test_requested_extra_can_select_an_older_release(tmp_path: Path) -> None:
    """Skip a newer wheel that cannot provide a requested extra."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "1.0", extras=("cli",))
    _wheel(wheels, "example", "2.0")
    (tmp_path / "requirements.txt").write_text("example[cli]>=1\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert result.dependencies[0].version == "1.0"


def test_requested_extra_only_downloads_candidates_as_needed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Avoid downloading every older release merely to inspect requested extras."""
    wheels = [_wheel(tmp_path, "example", f"{i}.0", extras=("cli",)) for i in range(1, 6)]
    urls = {f"https://files.pythonhosted.org/{wheel.name}": wheel for wheel in wheels}
    releases = {
        f"{i}.0": [{
            "filename": wheel.name, "url": url,
            "digests": {"sha256": hashlib.sha256(wheel.read_bytes()).hexdigest()},
            "yanked": False,
        }]
        for i, (url, wheel) in enumerate(urls.items(), start=1)
    }
    downloads: list[str] = []

    def fetch(url: str, limit: int) -> bytes:
        """Serve package metadata and count requested wheel downloads."""
        if url == "https://pypi.org/pypi/example/json":
            return json.dumps({"info": {"name": "example"}, "releases": releases}).encode()
        downloads.append(url)
        return urls[url].read_bytes()

    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    (tmp_path / "requirements.txt").write_text("example[cli]>=1\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", None)
    assert result.dependencies[0].version == "5.0"
    assert downloads == [f"https://files.pythonhosted.org/{wheels[-1].name}"]


def test_hash_mode_rejects_unhashed_transitive_dependencies(tmp_path: Path) -> None:
    """Enforce hash-checking mode for every resolved dependency."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    wheel = _wheel(wheels, "root", "1.0", ("dep==1.0",))
    _wheel(wheels, "dep", "1.0")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (tmp_path / "requirements.txt").write_text(
        f"root==1.0 --hash=sha256:{digest}\n", encoding="utf-8"
    )
    with pytest.raises(InventoryError, match="pinned hash for dep"):
        resolve_requirements(tmp_path, None, "requirements.txt", wheels)


def test_resolution_respects_wheel_python_version_and_prereleases(tmp_path: Path) -> None:
    """Ignore incompatible wheels and allow prereleases when no final release applies."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "2.0", requires_python="<2")
    _wheel(wheels, "example", "1.0rc1")
    (tmp_path / "requirements.in").write_text("example>=1.0rc1\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.in", wheels)
    assert result.dependencies[0].version == "1.0rc1"


@pytest.mark.parametrize(
    ("version", "expected"), [("3.8.12", "1.0"), ("3.12.4", "2.0")]
)
def test_target_python_controls_markers_requires_python_and_wheels(
    tmp_path: Path, version: str, expected: str
) -> None:
    """Resolve root and transitive markers using the requested Python, not the host."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(
        wheels, "root", "1.0",
        ("dep==1.0; python_version < '3.10'", "dep==2.0; python_version >= '3.10'"),
    )
    old = _wheel(wheels, "dep", "1.0", requires_python="<3.10")
    old.rename(wheels / "dep-1.0-cp38-none-any.whl")
    _wheel(wheels, "dep", "2.0", requires_python=">=3.10")
    _wheel(wheels, "legacy", "1.0")
    (tmp_path / "requirements.txt").write_text(
        "root==1.0\nlegacy==1.0; python_full_version < '3.9.0'\n", encoding="utf-8"
    )

    result = resolve_requirements(
        tmp_path, None, "requirements.txt", wheels, python_target(version)
    )

    versions = {item.name: item.version for item in result.dependencies}
    assert versions["dep"] == expected
    assert ("legacy" in versions) == (expected == "1.0")
    if expected == "1.0":
        assert "dep-1.0-cp38-none-any.whl" in result.wheels[("dep", "1.0")]


def test_target_python_filters_pypi_release_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Select an older release when PyPI's latest requires a newer target Python."""
    wheel = _wheel(tmp_path, "example", "1.0")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    url = f"https://files.pythonhosted.org/{wheel.name}"
    releases = {
        "1.0": [{
            "filename": wheel.name, "url": url, "digests": {"sha256": digest},
            "requires_python": ">=3.8", "yanked": False,
        }],
        "2.0": [{
            "filename": "example-2.0-py3-none-any.whl", "url": url,
            "digests": {"sha256": digest}, "requires_python": ">=3.10", "yanked": False,
        }],
    }

    def fetch(request_url: str, limit: int) -> bytes:
        """Serve the metadata and the selected wheel locally."""
        if request_url == "https://pypi.org/pypi/example/json":
            return json.dumps({"info": {"name": "example"}, "releases": releases}).encode()
        assert request_url == url
        return wheel.read_bytes()

    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    (tmp_path / "requirements.txt").write_text("example>=1\n", encoding="utf-8")
    result = resolve_requirements(
        tmp_path, None, "requirements.txt", None, python_target("3.8.12")
    )
    assert result.dependencies[0].version == "1.0"


def test_unused_release_with_invalid_python_metadata_does_not_abort_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validate Python constraints only for releases the resolver actually considers."""
    wheel = _wheel(tmp_path, "example", "2.0")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    url = f"https://files.pythonhosted.org/{wheel.name}"
    old = {
        "filename": "example-1.0-py3-none-any.whl", "url": url,
        "digests": {"sha256": digest}, "requires_python": ">=3.3.*", "yanked": False,
    }
    new = {
        "filename": wheel.name, "url": url, "digests": {"sha256": digest},
        "requires_python": ">=3.8", "yanked": False,
    }

    def fetch(request_url: str, limit: int) -> bytes:
        """Serve a valid release and an unrelated invalid older release."""
        if request_url == "https://pypi.org/pypi/example/json":
            return json.dumps({
                "info": {"name": "example"}, "releases": {"1.0": [old], "2.0": [new]}
            }).encode()
        if request_url == "https://pypi.org/pypi/example/1.0/json":
            return json.dumps({
                "info": {"name": "example", "version": "1.0"}, "urls": [old]
            }).encode()
        assert request_url == url
        return wheel.read_bytes()

    monkeypatch.setattr(requirements_resolution, "_fetch", fetch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("example>=1\n", encoding="utf-8")
    result = resolve_requirements(tmp_path, None, "requirements.txt", None)
    assert result.dependencies[0].version == "2.0"
    manifest.write_text("example==1.0\n", encoding="utf-8")
    with pytest.raises(RequirementsResolutionError, match="Invalid Python requirement"):
        resolve_requirements(tmp_path, None, "requirements.txt", None)


def test_target_patch_version_controls_compatibility(tmp_path: Path) -> None:
    """Apply patch-specific Requires-Python metadata to the target version."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "1.0")
    _wheel(wheels, "example", "2.0", requires_python=">=3.8.10")
    (tmp_path / "requirements.txt").write_text("example>=1\n", encoding="utf-8")
    older = resolve_requirements(
        tmp_path, None, "requirements.txt", wheels, python_target("3.8.9")
    )
    newer = resolve_requirements(
        tmp_path, None, "requirements.txt", wheels, python_target("3.8.12")
    )
    assert older.dependencies[0].version == "1.0"
    assert newer.dependencies[0].version == "2.0"


@pytest.mark.parametrize("version", ["3", "3.12rc1", "3.12.1.1", "3.1000", "bogus"])
def test_target_python_rejects_invalid_versions(version: str) -> None:
    """Reject malformed target versions instead of silently using the host."""
    with pytest.raises(ValueError, match="Python version"):
        python_target(version)


def test_common_pip_flags_and_marker_assumptions(tmp_path: Path) -> None:
    """Honor no-index, prerelease selection, public index and environment markers."""
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "0.9")
    _wheel(wheels, "example", "1.0rc1")
    manifest = tmp_path / "requirements.txt"
    manifest.write_text(
        "--no-index\n--index-url https://pypi.org/simple\n--pre\n"
        "example; python_version >= '3'\n",
        encoding="utf-8",
    )
    result = resolve_requirements(tmp_path, None, "requirements.txt", wheels)
    assert result.dependencies[0].version == "1.0rc1"
    assert result.assumed
    with pytest.raises(InventoryError, match="requires a local --wheelhouse"):
        resolve_requirements(tmp_path, None, "requirements.txt", None)


@pytest.mark.parametrize(
    "content",
    [
        "-r requirements.txt\n",
        "-r ../outside.txt\n",
        "--extra-index-url https://example.invalid/simple\n",
        "example @ https://example.invalid/example.whl\n",
    ],
)
def test_unsafe_or_cyclic_requirements_are_explicit_errors(tmp_path: Path, content: str) -> None:
    """Reject unsupported sources and includes rather than following them."""
    (tmp_path / "requirements.txt").write_text(content, encoding="utf-8")
    with pytest.raises(InventoryError):
        resolve_requirements(tmp_path, None, "requirements.txt", tmp_path)


def test_commit_mode_reads_included_requirements_from_commit(tmp_path: Path) -> None:
    """Do not mix included requirements from the worktree into a commit scan."""
    project = tmp_path / "project"
    project.mkdir()
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "example", "1.0")
    _wheel(wheels, "example", "2.0")
    (project / "requirements.txt").write_text("-r nested.txt\n", encoding="utf-8")
    (project / "nested.txt").write_text("example==1.0\n", encoding="utf-8")
    for args in (
        ["init", "-q"], ["config", "user.email", "test@example.invalid"],
        ["config", "user.name", "Test"], ["add", "."], ["commit", "-qm", "snapshot"],
    ):
        subprocess.run(["git", "-C", str(project), *args], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(project), "rev-parse", "HEAD"], text=True
    ).strip()
    (project / "nested.txt").write_text("example==2.0\n", encoding="utf-8")
    result = resolve_requirements(project, commit, "requirements.txt", wheels)
    assert result.dependencies[0].version == "1.0"
