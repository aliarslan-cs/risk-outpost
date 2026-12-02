"""Test the CLI interface."""

import tempfile

import pytest

from riskoutpost.cli import create_parser, main


class TestArgumentParser:
    """Test argument parsing."""

    def test_check_command_accepts_path_without_commit(self) -> None:
        """A project directory does not require Git commit context."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            assert parser.parse_args(["check", tmpdir]).repository == tmpdir

    def test_check_command_requires_repository(self) -> None:
        """Test that the check command requires a repository path."""
        parser = create_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["check"])

    def test_check_command_valid_arguments(self) -> None:
        """Test parsing valid check command arguments."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(["check", tmpdir])
            assert args.command == "check"
            assert args.repository == tmpdir
            assert args.ecosystem == "PyPI"
            assert not args.json

    def test_ecosystem_option(self) -> None:
        """Test ecosystem option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(["check", tmpdir, "--ecosystem", "PyPI"])
            assert args.ecosystem == "PyPI"

    def test_proposed_versions_option(self) -> None:
        """Test proposed versions option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                [
                    "check",
                    tmpdir,
                    "--proposed",
                    "PyPI:pkg:CVE-2025-1234:1.2.3",
                ]
            )
            assert args.proposed == "PyPI:pkg:CVE-2025-1234:1.2.3"

    def test_json_output_flag(self) -> None:
        """Test JSON output flag parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(["check", tmpdir, "--json"])
            assert args.json

    def test_policy_file_option(self) -> None:
        """Test policy file option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                [
                    "check",
                    tmpdir,
                    "--policy-file",
                    "policy.yaml",
                ]
            )
            assert args.policy_file == "policy.yaml"

    def test_manifest_option(self) -> None:
        """Test manifest option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                [
                    "check",
                    tmpdir,
                    "--manifest",
                    "pyproject.toml",
                ]
            )
            assert args.manifest == "pyproject.toml"


class TestMainEntry:
    """Test the main entry point."""

    def test_main_no_args(self) -> None:
        """Test main with no arguments shows help."""
        result = main([])
        assert result == 0
