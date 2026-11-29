"""Tests for environment-backed application settings."""

from pathlib import Path
from shutil import copyfile

import pytest
from pydantic import ValidationError

from riskoutpost.settings import PolicyAction, Settings


def test_settings_provide_documented_safe_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Use explicit prototype defaults for thresholds and degraded behavior."""
    monkeypatch.chdir(tmp_path)
    for name in (
        "RISKOUTPOST_EPSS_THRESHOLD",
        "RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE",
        "RISKOUTPOST_MAJOR_VERSION_POLICY",
        "RISKOUTPOST_TEST_FAILURE_POLICY",
    ):
        monkeypatch.delenv(name, raising=False)

    settings = Settings()

    assert settings.epss_threshold == 0.1
    assert settings.strict_unknown_evidence is False
    assert settings.major_version_policy is PolicyAction.WARN
    assert settings.test_failure_policy is PolicyAction.BLOCK


def test_settings_read_prefixed_environment_variables(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Allow deployments and CI to override validated configuration."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RISKOUTPOST_EPSS_THRESHOLD", "0.35")
    monkeypatch.setenv("RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE", "true")
    monkeypatch.setenv("RISKOUTPOST_MAJOR_VERSION_POLICY", "block")

    settings = Settings()

    assert settings.epss_threshold == 0.35
    assert settings.strict_unknown_evidence is True
    assert settings.major_version_policy is PolicyAction.BLOCK


def test_settings_read_dotenv_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Load local configuration from .env in the working directory."""
    dotenv = tmp_path / ".env"
    dotenv.write_text("RISKOUTPOST_EPSS_THRESHOLD=0.42\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RISKOUTPOST_EPSS_THRESHOLD", raising=False)

    assert Settings().epss_threshold == 0.42


def test_environment_variables_override_dotenv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prefer process environment values over local dotenv values."""
    dotenv = tmp_path / ".env"
    dotenv.write_text("RISKOUTPOST_EPSS_THRESHOLD=0.42\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RISKOUTPOST_EPSS_THRESHOLD", "0.75")

    assert Settings().epss_threshold == 0.75


def test_example_env_is_a_valid_local_configuration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep the checked-in template compatible with the settings schema."""
    template = Path(__file__).parents[1] / "example.env"
    copyfile(template, tmp_path / ".env")
    monkeypatch.chdir(tmp_path)

    settings = Settings()

    assert settings.epss_threshold == 0.1
    assert settings.major_version_policy is PolicyAction.WARN
    assert settings.github_token is None


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("RISKOUTPOST_EPSS_THRESHOLD", "1.1"),
        ("RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS", "0"),
        ("RISKOUTPOST_MAJOR_VERSION_POLICY", "ignore"),
        ("RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE", "not-a-bool"),
    ],
)
def test_settings_reject_invalid_environment_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    value: str,
) -> None:
    """Fail explicitly when an environment override is invalid."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        Settings()


def test_secret_settings_are_masked_in_representations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep credentials available to clients without exposing them in repr output."""
    monkeypatch.chdir(tmp_path)
    token = "github-token-for-tests"
    settings = Settings(github_token=token)

    assert settings.github_token is not None
    assert settings.github_token.get_secret_value() == token
    assert token not in repr(settings)


def test_gemini_configuration_is_loaded_without_exposing_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RISKOUTPOST_GEMINI_API_KEY", "local-test-key")
    monkeypatch.setenv("RISKOUTPOST_GEMINI_MODEL", "custom-model")
    settings = Settings()
    assert settings.gemini_api_key is not None
    assert settings.gemini_api_key.get_secret_value() == "local-test-key"
    assert settings.gemini_model == "custom-model"
    assert "local-test-key" not in repr(settings)
