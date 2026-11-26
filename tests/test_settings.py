"""Tests for environment-backed application settings."""

import pytest
from pydantic import ValidationError

from reachgate.settings import PolicyAction, Settings


def test_settings_provide_documented_safe_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use explicit prototype defaults for thresholds and degraded behavior."""
    for name in (
        "REACHGATE_EPSS_THRESHOLD",
        "REACHGATE_STRICT_UNKNOWN_EVIDENCE",
        "REACHGATE_MAJOR_VERSION_POLICY",
        "REACHGATE_TEST_FAILURE_POLICY",
    ):
        monkeypatch.delenv(name, raising=False)

    settings = Settings()

    assert settings.epss_threshold == 0.1
    assert settings.strict_unknown_evidence is False
    assert settings.major_version_policy is PolicyAction.WARN
    assert settings.test_failure_policy is PolicyAction.BLOCK


def test_settings_read_prefixed_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow deployments and CI to override validated configuration."""
    monkeypatch.setenv("REACHGATE_EPSS_THRESHOLD", "0.35")
    monkeypatch.setenv("REACHGATE_STRICT_UNKNOWN_EVIDENCE", "true")
    monkeypatch.setenv("REACHGATE_MAJOR_VERSION_POLICY", "block")

    settings = Settings()

    assert settings.epss_threshold == 0.35
    assert settings.strict_unknown_evidence is True
    assert settings.major_version_policy is PolicyAction.BLOCK


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("REACHGATE_EPSS_THRESHOLD", "1.1"),
        ("REACHGATE_PROVIDER_TIMEOUT_SECONDS", "0"),
        ("REACHGATE_MAJOR_VERSION_POLICY", "ignore"),
        ("REACHGATE_STRICT_UNKNOWN_EVIDENCE", "not-a-bool"),
    ],
)
def test_settings_reject_invalid_environment_values(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    value: str,
) -> None:
    """Fail explicitly when an environment override is invalid."""
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        Settings()


def test_secret_settings_are_masked_in_representations() -> None:
    """Keep credentials available to clients without exposing them in repr output."""
    token = "github-token-for-tests"
    settings = Settings(github_token=token)

    assert settings.github_token is not None
    assert settings.github_token.get_secret_value() == token
    assert token not in repr(settings)
