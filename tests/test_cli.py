"""Test the CLI interface."""

import io
import json
import tempfile

import pytest

from riskoutpost.cli import check_command, create_parser, main


class TestArgumentParser:
    """Test argument parsing."""

    def test_check_command_requires_commit(self) -> None:
        """Test that the check command requires --commit."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            with pytest.raises(SystemExit):
                parser.parse_args(["check", tmpdir])

    def test_check_command_requires_repository(self) -> None:
        """Test that the check command requires a repository path."""
        parser = create_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["check"])

    def test_check_command_valid_arguments(self) -> None:
        """Test parsing valid check command arguments."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                ["check", tmpdir, "--commit", "a" * 40]
            )
            assert args.command == "check"
            assert args.repository == tmpdir
            assert args.commit == "a" * 40
            assert args.ecosystem == "PyPI"
            assert not args.json

    def test_ecosystem_option(self) -> None:
        """Test ecosystem option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                ["check", tmpdir, "--commit", "a" * 40, "--ecosystem", "PyPI"]
            )
            assert args.ecosystem == "PyPI"

    def test_proposed_versions_option(self) -> None:
        """Test proposed versions option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                [
                    "check",
                    tmpdir,
                    "--commit",
                    "a" * 40,
                    "--proposed",
                    "PyPI:pkg:CVE-2025-1234:1.2.3",
                ]
            )
            assert args.proposed == "PyPI:pkg:CVE-2025-1234:1.2.3"

    def test_json_output_flag(self) -> None:
        """Test JSON output flag parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                ["check", tmpdir, "--commit", "a" * 40, "--json"]
            )
            assert args.json

    def test_policy_file_option(self) -> None:
        """Test policy file option parsing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parser = create_parser()
            args = parser.parse_args(
                [
                    "check",
                    tmpdir,
                    "--commit",
                    "a" * 40,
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
                    "--commit",
                    "a" * 40,
                    "--manifest",
                    "pyproject.toml",
                ]
            )
            assert args.manifest == "pyproject.toml"


class TestCheckCommand:
    """Test the check command implementation."""

    def test_check_command_repository_not_found(self) -> None:
        """Test error when repository path does not exist."""
        output = io.StringIO()
        args_obj = type(
            "Args",
            (),
            {
                "repository": "/nonexistent/path",
                "commit": "a" * 40,
                "ecosystem": "PyPI",
                "json": False,
                "proposed": None,
            },
        )()
        result = check_command(args_obj, output)
        assert result == 2
        assert "does not exist" in output.getvalue()

    def test_check_command_unsupported_ecosystem(self) -> None:
        """Test error when ecosystem is unsupported."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "UnsupportedEcosystem",
                    "json": False,
                    "proposed": None,
                },
            )()
            result = check_command(args_obj, output)
            assert result == 2
            assert "unsupported ecosystem" in output.getvalue()

    def test_check_command_invalid_proposed_format(self) -> None:
        """Test error when proposed versions format is invalid."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": False,
                    "proposed": "invalid:format",  # Missing parts
                },
            )()
            result = check_command(args_obj, output)
            assert result == 2
            assert "Invalid proposed version format" in output.getvalue()

    def test_check_command_human_readable_output(self) -> None:
        """Test human-readable output format."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": False,
                    "proposed": None,
                },
            )()
            result = check_command(args_obj, output)
            assert result == 0
            assert "RiskOutpost CI Evaluation" in output.getvalue()
            assert "Status: PASS" in output.getvalue()

    def test_check_command_json_output(self) -> None:
        """Test JSON output format."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": True,
                    "proposed": None,
                },
            )()
            result = check_command(args_obj, output)
            assert result == 0
            result_json = json.loads(output.getvalue())
            assert result_json["schema_version"] == "1.0"
            assert "decision" in result_json
            assert result_json["decision"]["status"] == "PASS"


class TestMainEntry:
    """Test the main entry point."""

    def test_main_no_args(self) -> None:
        """Test main with no arguments shows help."""
        result = main([])
        assert result == 0

    def test_main_check_command_valid(self) -> None:
        """Test main with valid check command."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(["check", tmpdir, "--commit", "a" * 40])
            assert result == 0

    def test_main_check_command_invalid_repo(self) -> None:
        """Test main with invalid repository path."""
        result = main(["check", "/nonexistent", "--commit", "a" * 40])
        assert result == 2

    def test_main_check_command_invalid_ecosystem(self) -> None:
        """Test main with invalid ecosystem."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(
                ["check", tmpdir, "--commit", "a" * 40, "--ecosystem", "Invalid"]
            )
            assert result == 2

    def test_main_check_command_exit_codes_pass(self) -> None:
        """Test that PASS status returns exit code 0."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(["check", tmpdir, "--commit", "a" * 40])
            assert result == 0


class TestExitCodes:
    """Test exit code mapping."""

    def test_pass_status_returns_zero(self) -> None:
        """Test that PASS status results in exit code 0."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # TODO: When full implementation is done, verify PASS = 0
            result = main(["check", tmpdir, "--commit", "a" * 40])
            assert result == 0

    def test_invalid_ecosystem_returns_two(self) -> None:
        """Test that invalid ecosystem returns exit code 2."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(
                ["check", tmpdir, "--commit", "a" * 40, "--ecosystem", "Invalid"]
            )
            assert result == 2

    def test_nonexistent_repository_returns_two(self) -> None:
        """Test that nonexistent repository returns exit code 2."""
        result = main(["check", "/nonexistent", "--commit", "a" * 40])
        assert result == 2


class TestOutputSchemas:
    """Test output schema validation."""

    def test_json_output_schema(self) -> None:
        """Test that JSON output follows the expected schema."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": True,
                    "proposed": None,
                },
            )()
            check_command(args_obj, output)
            result = json.loads(output.getvalue())
            
            # Verify required fields
            assert "schema_version" in result
            assert result["schema_version"] == "1.0"
            assert "decision" in result
            assert "status" in result["decision"]
            assert result["decision"]["status"] in ("PASS", "WARN", "BLOCK")

    def test_human_readable_output_format(self) -> None:
        """Test that human-readable output includes expected sections."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": False,
                    "proposed": None,
                },
            )()
            check_command(args_obj, output)
            output_text = output.getvalue()
            
            assert "RiskOutpost CI Evaluation" in output_text
            assert "Status:" in output_text
            assert "Schema Version:" in output_text
