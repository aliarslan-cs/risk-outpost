"""Contract tests for the independently callable PyPI registry adapter."""

import json
from io import BytesIO
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from riskoutpost.domain.models import DependencyRecord
from riskoutpost.domain.ports import PackageRegistry
from riskoutpost.intelligence import pypi


@pytest.fixture(autouse=True)
def settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic settings without loading local credentials."""
    monkeypatch.setattr(pypi, "get_settings", lambda: SimpleNamespace(provider_timeout_seconds=4.0))


@pytest.fixture
def dependency() -> DependencyRecord:
    """Provide a PyPI dependency with a name requiring normalization."""
    return DependencyRecord(name="Example_Pkg", ecosystem="PyPI", version="1", is_direct=True)


def project_response(releases: dict, name: str = "example-pkg") -> bytes:
    """Encode a PyPI project response for the given releases."""
    return json.dumps({"info": {"name": name}, "releases": releases}).encode()


def test_project_releases_and_version_contract(
    monkeypatch: pytest.MonkeyPatch, dependency: DependencyRecord
) -> None:
    """Return all release states and use PEP 440 equality for existence."""
    payload = project_response(
        {
            "2.0": [{"filename": "b.whl", "yanked": True}],
            "1.0": [{"filename": "a.whl", "yanked": False}],
            "3.0": [],
            "4.0": [
                {"filename": "c.whl", "yanked": True},
                {"filename": "d.whl", "yanked": False},
            ],
        }
    )

    def open_project(request: Request, *, timeout: float) -> BytesIO:
        """Check the bounded project's request and return registry metadata."""
        assert request.full_url == "https://pypi.org/pypi/example-pkg/json"
        assert request.get_header("Accept") == "application/json"
        assert timeout == 4.0
        return BytesIO(payload)

    monkeypatch.setattr(pypi, "urlopen", open_project)
    adapter = pypi.PyPIRegistry()
    registry: PackageRegistry = adapter
    result = adapter.get_project(dependency.name)
    assert result.name == "example-pkg" and result.exists
    assert [(release.version, release.available) for release in result.releases] == [
        ("1.0", True),
        ("2.0", False),
        ("3.0", False),
        ("4.0", True),
    ]
    assert result.provenance.provider == "PyPI"
    assert str(result.provenance.source_url) == "https://pypi.org/pypi/example-pkg/json"
    assert result.provenance.retrieved_at.utcoffset().total_seconds() == 0
    assert registry.check_version(dependency, "1.0.0").exists
    assert registry.check_version(dependency, "2").exists
    assert registry.check_version(dependency, "3").exists
    assert not registry.check_version(dependency, "5").exists


def test_missing_project_is_explicit(
    monkeypatch: pytest.MonkeyPatch, dependency: DependencyRecord
) -> None:
    """Represent an HTTP 404 as a missing project and version with provenance."""

    def not_found(request: Request, *, timeout: float) -> BytesIO:
        """Simulate PyPI's missing-project response."""
        raise HTTPError(request.full_url, 404, "not found", None, None)

    monkeypatch.setattr(pypi, "urlopen", not_found)
    adapter = pypi.PyPIRegistry()
    project = adapter.get_project(dependency.name)
    assert not project.exists and project.releases == []
    assert not adapter.check_version(dependency, "1").exists
    assert project.provenance.provider == "PyPI"


def test_latest_available_version_ignores_yanked_and_prereleases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Choose the highest stable release with an available distribution."""
    payload = project_response(
        {
            "1.9": [{"filename": "old.whl", "yanked": False}],
            "1.10": [{"filename": "stable.tar.gz", "yanked": False}],
            "2.0": [{"filename": "yanked.whl", "yanked": True}],
            "3.0rc1": [{"filename": "preview.whl", "yanked": False}],
            "4.0.dev1": [{"filename": "dev.whl", "yanked": False}],
        }
    )
    monkeypatch.setattr(pypi, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    assert pypi.PyPIRegistry().latest_available_version("example-pkg") == "1.10"


def test_latest_available_version_reports_absence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Do not claim a version exists when only pre-releases are available."""
    payload = project_response({"2.0rc1": [{"filename": "pre.whl", "yanked": False}]})
    monkeypatch.setattr(pypi, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(pypi.PyPIError, match="No available stable"):
        pypi.PyPIRegistry().latest_available_version("example-pkg")


@pytest.mark.parametrize(
    "payload",
    [
        b"bad",
        b'{"value":' + b"9" * 5000 + b"}",
        b"[" * 1100 + b"]" * 1100,
        b"{}",
        project_response({}, name="other"),
        project_response({"1.0": [{"filename": "a.whl"}]}),
        project_response({"1.0": [{"filename": " ", "yanked": False}]}),
        project_response({"1.0": [{"filename": "a.whl", "yanked": "false"}]}),
        project_response({"bad version": []}),
        project_response({"1" * 257: []}),
    ],
)
def test_malformed_or_mismatched_metadata_fails(
    monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    """Reject incomplete, mismatched, or non-PEP-440 metadata."""
    monkeypatch.setattr(pypi, "urlopen", lambda *args, **kwargs: BytesIO(payload))
    with pytest.raises(pypi.PyPIError):
        pypi.PyPIRegistry().get_project("example-pkg")


def test_response_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read at most the configured limit plus one byte and reject larger responses."""
    monkeypatch.setattr(pypi, "_MAX_RESPONSE_BYTES", 8)

    class BoundedResponse(BytesIO):
        """Check the maximum amount requested from the response stream."""

        def read(self, size: int = -1) -> bytes:
            """Record that the reader requested a bounded number of bytes."""
            assert size == 9
            return super().read(size)

    monkeypatch.setattr(pypi, "urlopen", lambda *args, **kwargs: BoundedResponse(b"x" * 100))
    with pytest.raises(pypi.PyPIError, match="size limit"):
        pypi.PyPIRegistry().get_project("example-pkg")


@pytest.mark.parametrize(
    "error",
    [
        HTTPError("https://pypi.org", 503, "unavailable", None, None),
        URLError("unavailable"),
        TimeoutError("timeout"),
    ],
)
def test_registry_failures_are_explicit(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    """Surface HTTP, network, and timeout errors instead of a negative result."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Raise the simulated provider failure."""
        raise error

    monkeypatch.setattr(pypi, "urlopen", fail)
    with pytest.raises(pypi.PyPIError):
        pypi.PyPIRegistry().get_project("example-pkg")


def test_invalid_inputs_are_rejected_before_network(
    monkeypatch: pytest.MonkeyPatch, dependency: DependencyRecord
) -> None:
    """Reject unsafe names, invalid versions, and non-PyPI dependencies."""

    def fail(request: Request, *, timeout: float) -> BytesIO:
        """Fail if invalid input reaches the network."""
        raise AssertionError("Unexpected network request")

    monkeypatch.setattr(pypi, "urlopen", fail)
    adapter = pypi.PyPIRegistry()
    for name in ("", "../example", "a" * 257):
        with pytest.raises(ValueError):
            adapter.get_project(name)
    for version in ("bad version", "1" * 257):
        with pytest.raises(ValueError):
            adapter.check_version(dependency, version)
    with pytest.raises(ValueError):
        adapter.check_version(dependency.model_copy(update={"ecosystem": "npm"}), "1.0")
