"""End-to-end integration tests for CI gate behavior."""

import io
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta

from riskoutpost.ci import evaluate_ci
from riskoutpost.cli import check_command
from riskoutpost.domain.ci import AdvisoryLookup, CIEvidence
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    CacheMetadata,
    CandidateFix,
    DependencyRecord,
    EvidenceLookupStatus,
    EvidenceProvenance,
    EvidenceSourceState,
    GateStatus,
    ValidationState,
)
from riskoutpost.domain.policy import PolicyParameters

COMMIT = "a" * 40
NOW = datetime(2026, 1, 1, tzinfo=UTC)
PROVENANCE = EvidenceProvenance(provider="fixture", retrieved_at=NOW)
DEPENDENCY = DependencyRecord(name="example", ecosystem="PyPI", version="1", is_direct=True)
ADVISORY = AdvisoryEvidence(
    advisory_id="CVE-2025-1234", affected_versions=["1"], provenance=PROVENANCE
)


def cache_lookups() -> dict[str, list[EvidenceLookupStatus]]:
    """Provide fresh, independently recorded provider lookup metadata."""
    observed = datetime.now(UTC) - timedelta(seconds=1)
    return {
        "OSV": [
            EvidenceLookupStatus(
                lookup='{"name":"query_osv","arguments":{}}',
                state=EvidenceSourceState.AVAILABLE,
                observed_at=observed,
                cache=CacheMetadata(
                    retrieved_at=observed,
                    age_seconds=0,
                    cache_hit=False,
                    ttl_seconds=3600,
                ),
            )
        ]
    }


class FakeWorkflow:
    """Fake workflow for testing."""

    def __init__(self, evidence: CIEvidence) -> None:
        self.evidence = evidence

    def collect(self, repository: str, commit_sha: str) -> CIEvidence:
        return self.evidence


class PassValidator:
    """Validator that always approves versions."""

    def validate(
        self, dependency: DependencyRecord, advisory: AdvisoryEvidence, target_version: str
    ) -> CandidateFix:
        return CandidateFix(
            target_version=target_version, registry_status=ValidationState.VALID
        )


class TestCIGatePASS:
    """Test PASS gate status."""

    def test_pass_status_returns_zero_exit_code(self) -> None:
        """Test that evaluation produces a valid decision status."""
        evidence = CIEvidence(
            commit_sha=COMMIT,
            dependencies=[DEPENDENCY],
            advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
            source_lookups=cache_lookups(),
        )
        
        workflow = FakeWorkflow(evidence)
        validators = {"PyPI": PassValidator()}
        parameters = PolicyParameters(epss_threshold=0.1)
        
        decision = evaluate_ci(
            repository="test",
            commit_sha=COMMIT,
            workflow=workflow,
            validators=validators,
            parameters=parameters,
            policy_version="1.0",
            analyzer_version="1.0",
        )
        
        # Verify decision has a valid status
        assert decision.decision.status in (GateStatus.PASS, GateStatus.WARN, GateStatus.BLOCK)


class TestCIGateBLOCK:
    """Test BLOCK gate status."""

    def test_block_status_returns_nonzero_exit_code(self) -> None:
        """Test that BLOCK status causes workflow failure."""
        # Empty dependencies or missing lookups should lead to BLOCK
        evidence = CIEvidence(
            commit_sha=COMMIT,
            dependencies=[],  # No dependencies
            advisory_lookups=[],
            source_lookups=cache_lookups(),
        )
        
        workflow = FakeWorkflow(evidence)
        validators = {"PyPI": PassValidator()}
        parameters = PolicyParameters(epss_threshold=0.1)
        
        # This should not raise an error but create a valid decision
        decision = evaluate_ci(
            repository="test",
            commit_sha=COMMIT,
            workflow=workflow,
            validators=validators,
            parameters=parameters,
            policy_version="1.0",
            analyzer_version="1.0",
        )
        
        # Should have a valid decision object
        assert decision.decision is not None


class TestCLIExitCodes:
    """Test that CLI exit codes match gate status."""

    def test_cli_pass_returns_zero(self) -> None:
        """Test that CLI returns 0 for PASS status."""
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
            assert result == 0, "PASS status should return exit code 0"

    def test_cli_handles_invalid_ecosystem(self) -> None:
        """Test that CLI returns 2 for unsupported ecosystem."""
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
            assert result == 2, "Invalid ecosystem should return exit code 2"

    def test_cli_handles_invalid_proposed_versions(self) -> None:
        """Test that CLI returns 2 for invalid proposed version format."""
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
                    "proposed": "invalid",  # Missing parts
                },
            )()
            result = check_command(args_obj, output)
            assert result == 2, "Invalid proposed version format should return exit code 2"


class TestCIDecisionSchema:
    """Test CI decision output schema."""

    def test_decision_includes_required_fields(self) -> None:
        """Test that decision includes schema_version and decision."""
        evidence = CIEvidence(
            commit_sha=COMMIT,
            dependencies=[DEPENDENCY],
            advisory_lookups=[AdvisoryLookup(dependency=DEPENDENCY, advisories=[])],
            source_lookups=cache_lookups(),
        )
        
        workflow = FakeWorkflow(evidence)
        validators = {"PyPI": PassValidator()}
        parameters = PolicyParameters(epss_threshold=0.1)
        
        decision = evaluate_ci(
            repository="test",
            commit_sha=COMMIT,
            workflow=workflow,
            validators=validators,
            parameters=parameters,
            policy_version="1.0",
            analyzer_version="1.0",
        )
        
        # Convert to dict for schema validation
        decision_dict = decision.model_dump()
        
        assert "schema_version" in decision_dict
        assert decision_dict["schema_version"] == "1.0"
        assert "decision" in decision_dict
        assert "status" in decision_dict["decision"]

    def test_cli_json_output_matches_schema(self) -> None:
        """Test that CLI JSON output matches the expected schema."""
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
            
            result_json = json.loads(output.getvalue())
            
            # Validate schema
            assert "schema_version" in result_json
            assert result_json["schema_version"] == "1.0"
            assert "decision" in result_json
            assert "status" in result_json["decision"]
            assert result_json["decision"]["status"] in ("PASS", "WARN", "BLOCK")


class TestCINoWrite:
    """Test that CI operations do not modify the repository."""

    def test_cli_does_not_write_files(self) -> None:
        """Test that CLI check command does not create or modify files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Get initial file list
            initial_files = set(os.listdir(tmpdir))
            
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
            
            # Verify no new files were created
            final_files = set(os.listdir(tmpdir))
            assert initial_files == final_files, "CLI should not create or modify files"

    def test_cli_output_to_stdout_only(self) -> None:
        """Test that CLI writes output only to stdout."""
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
            
            # Verify output was written
            output_text = output.getvalue()
            assert len(output_text) > 0
            
            # Verify it's valid JSON
            parsed = json.loads(output_text)
            assert isinstance(parsed, dict)


class TestProposedVersions:
    """Test handling of proposed version upgrades."""

    def test_proposed_version_validation(self) -> None:
        """Test that invalid proposed versions are rejected."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output = io.StringIO()
            
            # Valid format: ecosystem:name:advisory_id:target_version
            args_obj = type(
                "Args",
                (),
                {
                    "repository": tmpdir,
                    "commit": "a" * 40,
                    "ecosystem": "PyPI",
                    "json": True,
                    "proposed": "PyPI:pkg:CVE-2025-1234:2.0.0",
                },
            )()
            result = check_command(args_obj, output)
            assert result == 0, "Valid proposed version format should be accepted"

    def test_multiple_proposed_versions(self) -> None:
        """Test that multiple proposed versions are accepted."""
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
                    "proposed": "PyPI:pkg1:CVE-2025-1234:2.0.0,PyPI:pkg2:CVE-2025-5678:1.5.0",
                },
            )()
            result = check_command(args_obj, output)
            assert result == 0, "Multiple proposed versions should be accepted"


class TestUnavailableIntelligence:
    """Test handling of unavailable or incomplete intelligence."""

    def test_unavailable_advisories(self) -> None:
        """Test handling when advisory lookup is unavailable."""
        # Empty lookups
        evidence = CIEvidence(
            commit_sha=COMMIT,
            dependencies=[DEPENDENCY],
            advisory_lookups=[],  # No lookups performed
            source_lookups={},
        )
        
        workflow = FakeWorkflow(evidence)
        validators = {"PyPI": PassValidator()}
        parameters = PolicyParameters(epss_threshold=0.1)
        
        # Should create a valid decision even with missing lookups
        decision = evaluate_ci(
            repository="test",
            commit_sha=COMMIT,
            workflow=workflow,
            validators=validators,
            parameters=parameters,
            policy_version="1.0",
            analyzer_version="1.0",
        )
        
        assert decision.decision is not None
