"""Exercise the CLI's CrewAI path without external providers or model calls."""

import io
import json
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from crewai.llms.base_llm import BaseLLM
from pydantic import PrivateAttr

from riskoutpost import cli
from riskoutpost.analysis.inventory import inventory_dependencies
from riskoutpost.analysis.requirements_resolution import RequirementsResult
from riskoutpost.crewai_local import LocalAgentTools, LocalCrewAICIEvidenceWorkflow
from riskoutpost.crewai_tools import MCPToolError
from riskoutpost.crewai_workflow import WorkflowError, _BatchOSVTool, _Ledger, _RecordedTool
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    AdvisoryRange,
    AdvisoryRangeEvent,
    CandidateFix,
    DependencyRecord,
    EpssEvidence,
    EvidenceProvenance,
    KevEvidence,
    ValidationState,
)
from riskoutpost.domain.ports import RegistryVersionEvidence
from riskoutpost.intelligence.cache import CachedResult, IntelligenceCache
from riskoutpost.intelligence.epss import EPSSError, EPSSResult
from riskoutpost.intelligence.kev import KEVError, KEVResult
from riskoutpost.intelligence.osv import OSVError
from riskoutpost.settings import Settings
from riskoutpost.triage import TriageResult


class ScriptedLLM(BaseLLM):
    """Supply tool calls and final answers to a real offline CrewAI run."""

    _responses: list[str] = PrivateAttr(default_factory=list)

    def call(self, *args: Any, **kwargs: Any) -> str:
        """Return the next scripted model response."""
        return self._responses.pop(0)


class OfflineCache:
    """Return a successful empty OSV result without network access."""

    ttl_seconds = 3600

    def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
        """Return fresh empty advisory evidence."""
        return CachedResult([], datetime.now(UTC), 0, False)


def test_batch_tool_reports_progress_and_rejects_invalid_start(tmp_path: Path) -> None:
    """Expose the next batch index and reject requests beyond the inventory."""
    dependencies = [
        DependencyRecord(name=f"package-{i}", ecosystem="PyPI", version="1", is_direct=True)
        for i in range(11)
    ]
    ledger = _Ledger(requirements=12, inventory_bytes=0)
    gateway = LocalAgentTools(
        tmp_path, None, dependencies, OfflineCache(), allow_repository_content=False
    )
    query = next(tool for tool in gateway.tools() if tool.name == "query_osv")
    batch = _BatchOSVTool(
        dependencies=dependencies, query=_RecordedTool(delegate=query, ledger=ledger)
    )
    first = json.loads(batch._run(start=0))
    last = json.loads(batch._run(start=first["next_start"]))
    assert len(first["results"]) == 10
    assert len(last["results"]) == 1
    assert last["results"][0]["dependency"]["name"] == "package-10"
    assert last["next_start"] is None
    with pytest.raises(ValueError, match="outside"):
        batch._run(start=11)


@pytest.mark.parametrize(
    ("query_osv", "provider_fails"), [(True, False), (False, False), (True, True)]
)
def test_cli_runs_crew_and_tracks_required_calls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    query_osv: bool,
    provider_fails: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Require successful OSV calls even if the agent claims that all checks passed."""
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    dependency = inventory_dependencies(tmp_path / "requirements.txt")[0]
    script = ["Thought: inspect inventory\nAction: inventory_dependencies\nAction Input: {}"]
    if query_osv:
        script.append(
            "Thought: query advisories\nAction: query_osv\nAction Input: "
            + json.dumps({"dependency": dependency.model_dump(mode="json")})
        )
    script.extend(
        [
            "Final Answer: Inventory examined.",
            'Final Answer: {"status":"PASS","rationale":"Crew assessment","candidates":[]}',
        ]
    )
    model = ScriptedLLM(model="fixture")
    model._responses = script

    class RunCache(OfflineCache):
        """Return the chosen OSV outcome for this run."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Raise a provider error or return fresh empty evidence."""
            if provider_fails:
                raise OSVError("offline provider failure")
            return super().query_advisories(dependency)

    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: RunCache())
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            [dependency], False
        ),
    )
    output = io.StringIO()
    args = cli.create_parser().parse_args(["check", str(tmp_path), "--json"])

    code = cli.check_command(args, output)

    report = json.loads(output.getvalue())
    assert code == 0
    assert report["recommendation"]["rationale"] == "Crew assessment"
    complete = query_osv and not provider_fails
    assert report["decision"]["status"] == ("PASS" if complete else "WARN")
    assert report["decision"]["evidence_complete"] is complete
    if provider_fails:
        assert "OSV unavailable" in capsys.readouterr().err
    assert model._responses == []


def test_cli_requires_model_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail explicitly when CrewAI is selected without a Gemini key."""
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(_env_file=None, gemini_api_key=""))
    assert cli.main(["check", str(tmp_path)]) == 1


def test_crew_output_does_not_corrupt_json_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """Keep actual CLI stdout parseable when CrewAI runs."""
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        "Final Answer: No dependencies.",
        'Final Answer: {"status":"PASS","rationale":"Nothing to check","candidates":[]}',
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: OfflineCache())
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult([], False),
    )
    assert cli.main(["check", str(tmp_path), "--json"]) == 0
    captured = capfd.readouterr()
    assert json.loads(captured.out)["decision"]["status"] == "PASS"
    assert "Dependency and advisory investigator" in captured.err
    assert "inventory_dependencies" in captured.err


@pytest.mark.parametrize("command", ["triage", "check"])
def test_native_crew_output_does_not_corrupt_json_stdout(tmp_path: Path, command: str) -> None:
    """Keep the entire subprocess output parseable after background events finish."""
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    script = textwrap.dedent(
        """
        import os
        import sys

        os.environ["CREWAI_DISABLE_VERSION_CHECK"] = "true"
        os.environ["CREWAI_TRACING_ENABLED"] = "false"

        import httpx
        from google import genai
        from riskoutpost import cli
        from riskoutpost.analysis.requirements_resolution import RequirementsResult
        from riskoutpost.crewai_workflow import create_gemini_llm
        from riskoutpost.settings import Settings

        model = create_gemini_llm(Settings(
            _env_file=None, gemini_api_key="dummy-fixture-key", gemini_model="gemini-test"
        ))
        responses = [
            {
                "functionCall": {"name": "inventory_dependencies", "args": {}},
                "thoughtSignature": "c2lnLTE=",
            },
            {"text": "No dependencies."},
            {"text": '{"status":"PASS","rationale":"Nothing to check","candidates":[]}'},
        ]

        def respond(request):
            if request.url.path.endswith(":countTokens"):
                return httpx.Response(200, json={"totalTokens": 100})
            return httpx.Response(200, json={"candidates": [{
                "content": {"role": "model", "parts": [responses.pop(0)]},
                "finishReason": "STOP",
            }]})

        model._client = genai.Client(
            api_key="dummy-fixture-key",
            http_options={"client_args": {"transport": httpx.MockTransport(respond)}},
        )
        cli.create_gemini_llm = lambda settings: model
        cli.resolve_requirements = lambda *args, **kwargs: RequirementsResult([], False)
        arguments = [sys.argv[2], sys.argv[1]]
        if sys.argv[2] == "check":
            arguments.append("--json")
        sys.exit(cli.main(arguments))
        """
    )
    process = subprocess.run(
        [sys.executable, "-u", "-c", script, str(tmp_path), command],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    if command == "triage":
        report = TriageResult.model_validate_json(process.stdout)
        assert report.decision.decision.status.value == "WARN"
    else:
        assert json.loads(process.stdout)["decision"]["status"] == "WARN"
    assert "Dependency and advisory investigator" in process.stderr


def test_crew_event_timeout_fails_instead_of_emitting_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Report a stalled event handler rather than emitting potentially corrupted JSON."""
    import riskoutpost.crewai_local as local

    gateway = LocalAgentTools(tmp_path, None, [], OfflineCache(), allow_repository_content=False)
    workflow = LocalCrewAICIEvidenceWorkflow(
        tmp_path, None, "requirements.txt", [], gateway, ScriptedLLM(model="fixture")
    )
    monkeypatch.setattr(local, "investigate", lambda **kwargs: None)
    monkeypatch.setattr(local.crewai_event_bus, "flush", lambda: False)
    with pytest.raises(WorkflowError, match="event handlers did not finish"):
        workflow.collect(str(tmp_path), None)


@pytest.mark.parametrize(
    ("as_json", "scope", "fenced"),
    [(True, "direct", True), (False, "transitive/unknown", True), (True, "runtime", False)],
)
def test_crew_suggestion_is_validated_and_cannot_override_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, as_json: bool, scope: str, fenced: bool
) -> None:
    """Correct and report candidate metadata while retaining the deterministic gate."""
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    dependency = inventory_dependencies(tmp_path / "requirements.txt")[0]
    advisory = AdvisoryEvidence(
        advisory_id="TEST-1",
        affected_versions=["1.0"],
        fixed_versions=["2.0"],
        provenance=EvidenceProvenance(provider="fixture", retrieved_at=datetime.now(UTC)),
    )

    class AdvisoryCache(OfflineCache):
        """Return the fixture advisory."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Provide the observed advisory to the agent."""
            return CachedResult([advisory], datetime.now(UTC), 0, False)

    class InvalidValidator:
        """Reject the agent's candidate independently."""

        def validate(
            self, dependency: DependencyRecord, advisory: AdvisoryEvidence, version: str
        ) -> CandidateFix:
            """Record that the suggested release is invalid."""
            assert dependency == inventory_dependencies(tmp_path / "requirements.txt")[0]
            return CandidateFix(target_version=version, registry_status=ValidationState.INVALID)

    suggested_dependency = dependency.model_dump(mode="json")
    suggested_dependency.update({"scope": scope, "is_direct": not dependency.is_direct})
    recommendation = json.dumps(
        {
            "status": "PASS",
            "rationale": "Upgrade suggested",
            "candidates": [
                {
                    "dependency": suggested_dependency,
                    "advisory_id": "TEST-1",
                    "target_version": "2.0",
                }
            ],
        }
    )
    if fenced:
        recommendation = f"```json\n{recommendation}\n```"
    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        "Thought: query\nAction: query_osv\nAction Input: "
        + json.dumps({"dependency": dependency.model_dump(mode="json")}),
        "Final Answer: Found an advisory.",
        "Final Answer: " + recommendation,
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: AdvisoryCache())
    monkeypatch.setattr(cli, "PyPICandidateVersionValidator", lambda registry: InvalidValidator())
    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", lambda self, name: "2.0")
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            [dependency], False
        ),
    )
    args = cli.create_parser().parse_args(
        ["check", str(tmp_path), *(["--json"] if as_json else [])]
    )
    output = io.StringIO()

    assert cli.check_command(args, output) == 3
    if as_json:
        report = json.loads(output.getvalue())
        assert report["recommendation"]["status"] == "PASS"
        assert report["recommendation"]["candidates"][0]["dependency"] == dependency.model_dump(
            mode="json"
        )
        assert len(report["recommendation_warnings"]) == 1
        assert "trusted inventory metadata was used" in report["recommendation_warnings"][0]
        assert report["decision"]["status"] == "BLOCK"
        vulnerability = report["decision"]["dependencies"][0]["vulnerabilities"][0]
        assert vulnerability["direct_dependency_name"] == "example"
        assert vulnerability["direct_dependency_proposed_fix_version"] == "2.0"
        finding = vulnerability["findings"][0]
        assert finding["candidate_fix"]["registry_status"] == "invalid"
    else:
        assert "Status: BLOCK" in output.getvalue()
        assert "Warning: PyPI:example:1.0" in output.getvalue()
        assert "trusted inventory metadata was used" in output.getvalue()


@pytest.mark.parametrize("matches", [True, False])
def test_crew_ci_applies_only_matching_risk_acceptances(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, matches: bool
) -> None:
    """Keep accepted findings visible while an unmatched finding still blocks."""
    (tmp_path / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
    (tmp_path / ".riskignore").write_text(
        f"risks:\n- finding_id: PyPI:example:1.0:{'TEST-1' if matches else 'OTHER'}\n"
        "  reason: Reviewed risk\n  expires: 2099-01-01\n",
        encoding="utf-8",
    )
    dependency = inventory_dependencies(tmp_path / "requirements.txt")[0]
    advisory = AdvisoryEvidence(
        advisory_id="TEST-1",
        affected_versions=["1.0"],
        fixed_versions=["2.0"],
        provenance=EvidenceProvenance(provider="fixture", retrieved_at=datetime.now(UTC)),
    )

    class AdvisoryCache(OfflineCache):
        """Return the observed vulnerability without calling a provider."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Provide the fixture advisory with fresh cache metadata."""
            return CachedResult([advisory], datetime.now(UTC), 0, False)

    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        "Thought: query\nAction: query_osv\nAction Input: "
        + json.dumps({"dependency": dependency.model_dump(mode="json")}),
        "Final Answer: Found an advisory.",
        'Final Answer: {"status":"BLOCK","rationale":"Found a fix","candidates":[]}',
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: AdvisoryCache())
    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", lambda self, name: "2.0")
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            [dependency], False
        ),
    )
    output = io.StringIO()
    args = cli.create_parser().parse_args(["check", str(tmp_path), "--json"])

    assert cli.check_command(args, output) == (0 if matches else 3)
    report = json.loads(output.getvalue())
    assert report["recommendation"]["status"] == "BLOCK"
    assert report["decision"]["status"] == ("WARN" if matches else "BLOCK")
    assert report["decision"]["evidence_complete"]
    assert len(report["decision"]["accepted_risks"]) == (1 if matches else 0)
    assert report["decision"]["dependencies"][0]["vulnerabilities"][0]["findings"]


@pytest.mark.parametrize("fail_osv", [False, True])
@pytest.mark.parametrize("fail_intelligence", [False, True])
def test_manual_triage_ranks_exploitation_and_reports_partial_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_osv: bool, fail_intelligence: bool
) -> None:
    """Run a real offline crew and retain ordering and provider failures in JSON."""
    (tmp_path / "requirements.txt").write_text("gamma==1\n", encoding="utf-8")
    dependencies = [
        DependencyRecord(name=name, ecosystem="PyPI", version="1", is_direct=True)
        for name in ("alpha", "beta", "gamma", "delta")
    ]
    now = datetime.now(UTC)
    provenance = EvidenceProvenance(provider="fixture", retrieved_at=now)
    cves = {
        name: f"CVE-2025-{1000 + index}"
        for index, name in enumerate(("alpha", "beta", "gamma", "delta"), 1)
    }
    scores = {
        cves["alpha"]: 0.8,
        cves["beta"]: 0.9,
        cves["gamma"]: 0.1,
        cves["delta"]: 0.3,
    }

    class TriageCache(OfflineCache):
        """Return synthetic OSV, EPSS and KEV results."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Omit one advisory lookup when requested."""
            if fail_osv and dependency.name == "alpha":
                raise OSVError("fixture OSV failure")
            return CachedResult(
                [
                    AdvisoryEvidence(
                        advisory_id=f"GHSA-{dependency.name}",
                        aliases=[cves[dependency.name]],
                        affected_versions=["1"],
                        affected_ranges=(
                            [
                                AdvisoryRange(
                                    type="ECOSYSTEM",
                                    events=[
                                        AdvisoryRangeEvent(kind="introduced", version="0"),
                                        AdvisoryRangeEvent(kind="fixed", version="2"),
                                    ],
                                )
                            ]
                            if dependency.name == "gamma"
                            else []
                        ),
                        fixed_versions=["2"] if dependency.name == "gamma" else [],
                        provenance=provenance,
                    )
                ],
                now,
                0,
                False,
            )

        def get_score(self, cve: str) -> CachedResult[EPSSResult]:
            """Return the chosen score without contacting FIRST."""
            if fail_intelligence and cve == cves["delta"]:
                raise EPSSError("fixture EPSS failure")
            result = EPSSResult(
                cve_id=cve,
                score_date=now.date(),
                evidence=EpssEvidence(score=scores[cve], provenance=provenance),
                provenance=provenance,
            )
            return CachedResult(result, now, 0, False)

        def get_kev(self, cve: str) -> CachedResult[KEVResult]:
            """Provide a KEV match, non-match, or explicit provider failure."""
            if fail_intelligence and cve == cves["delta"]:
                raise KEVError("fixture KEV failure")
            result = KEVResult(
                cve_id=cve,
                catalog_version="fixture",
                catalog_released_at=now,
                evidence=KevEvidence(listed=cve == cves["gamma"], provenance=provenance),
            )
            return CachedResult(result, now, 0, False)

    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        'Thought: check advisories\nAction: query_osv_batch\nAction Input: {"start": 0}',
        "Final Answer: Found advisories.",
        'Final Answer: {"status":"PASS","rationale":"Review findings","candidates":[]}',
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: TriageCache())
    monkeypatch.setattr(
        cli.PyPIRegistry,
        "check_version",
        lambda self, dependency, version: RegistryVersionEvidence(
            exists=True, provenance=provenance
        ),
    )
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            dependencies, False
        ),
    )
    output = io.StringIO()
    args = cli.create_parser().parse_args(["triage", str(tmp_path)])

    assert cli.check_command(args, output) == 3
    report = json.loads(output.getvalue())
    names = [item["finding"]["dependency"]["name"] for item in report["ranked_findings"]]
    expected = (
        ["gamma", "delta", "beta", "alpha"]
        if fail_intelligence
        else ["gamma", "beta", "alpha", "delta"]
    )
    assert names == [name for name in expected if name != "alpha" or not fail_osv]
    assert report["decision"]["decision"]["evidence_complete"] is not fail_osv
    assert report["intelligence_complete"] is not (fail_osv or fail_intelligence)
    gamma = next(item for item in report["remediation"] if ":gamma:" in item["finding_id"])
    if fail_osv:
        assert not gamma["proposals"]
        assert "human" in gamma["human_help"][0]
    else:
        assert gamma["proposals"][0]["affected_manifests"] == ["requirements.txt"]
        assert gamma["proposals"][0]["target_version"] == "2"
    assert report["schema_version"] == "2.1"
    assert all(
        item["dependency_paths"][0][0]["name"] == item["finding"]["dependency"]["name"]
        for item in report["ranked_findings"]
    )
    if fail_intelligence:
        errors = report["ranked_findings"][1]["intelligence"][0]["errors"]
        assert errors == {"KEV": "fixture KEV failure", "EPSS": "fixture EPSS failure"}
    assert model._responses == []


@pytest.mark.parametrize("scenario", ["complete", "omitted", "failed"])
def test_large_inventory_is_checked_in_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    """Track every OSV lookup in a 158-dependency crew investigation."""
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    dependencies = [
        DependencyRecord(name=f"package-{i:03}", ecosystem="PyPI", version="1.0", is_direct=True)
        for i in range(158)
    ]
    queried: list[str] = []

    class BatchCache(OfflineCache):
        """Record batch lookups and optionally fail one package."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Return a final-package advisory or the configured provider failure."""
            queried.append(dependency.name)
            if scenario == "failed" and dependency.name == "package-042":
                raise OSVError("offline provider failure")
            if dependency.name == "package-157":
                now = datetime.now(UTC)
                return CachedResult(
                    [
                        AdvisoryEvidence(
                            advisory_id="TEST-158",
                            affected_versions=["1.0"],
                            fixed_versions=["2.0"],
                            provenance=EvidenceProvenance(provider="fixture", retrieved_at=now),
                        )
                    ],
                    now,
                    0,
                    False,
                )
            return super().query_advisories(dependency)

    starts = list(range(0, len(dependencies), 10))
    if scenario == "omitted":
        starts.pop()
    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        *[
            f'Thought: check batch\nAction: query_osv_batch\nAction Input: {{"start": {start}}}'
            for start in starts
        ],
        "Final Answer: Inventory investigated.",
        'Final Answer: {"status":"PASS","rationale":"Investigation complete","candidates":[]}',
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: BatchCache())
    monkeypatch.setattr(cli.PyPIRegistry, "latest_available_version", lambda self, name: "2.0")
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            dependencies, False
        ),
    )
    args = cli.create_parser().parse_args(["check", str(tmp_path), "--json"])
    output = io.StringIO()

    assert cli.check_command(args, output) == (0 if scenario == "omitted" else 3)
    report = json.loads(output.getvalue())
    complete = scenario == "complete"
    assert report["decision"]["status"] == ("WARN" if scenario == "omitted" else "BLOCK")
    assert report["decision"]["evidence_complete"] is complete
    assert len(queried) == (150 if scenario == "omitted" else 158)
    if scenario != "omitted":
        group = report["decision"]["dependencies"][0]
        assert group["dependency"]["name"] == "package-157"
        assert group["vulnerabilities"][0]["findings"][0]["advisory"]["advisory_id"] == "TEST-158"
    assert model._responses == []


def test_inventory_exceeding_previous_run_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scan 1,100 dependencies without fixed inventory, call, or observation limits."""
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    dependencies = [
        DependencyRecord(name=f"package-{i:04}", ecosystem="PyPI", version="1.0", is_direct=True)
        for i in range(1100)
    ]
    queried: list[str] = []

    class CountingCache(OfflineCache):
        """Track all calls without external provider requests."""

        def query_advisories(self, dependency: DependencyRecord) -> CachedResult[list[Any]]:
            """Record the queried package and return fresh empty evidence."""
            queried.append(dependency.name)
            return super().query_advisories(dependency)

    model = ScriptedLLM(model="fixture")
    model._responses = [
        "Thought: inventory\nAction: inventory_dependencies\nAction Input: {}",
        *[
            f'Thought: check batch\nAction: query_osv_batch\nAction Input: {{"start": {start}}}'
            for start in range(0, len(dependencies), 10)
        ],
        "Final Answer: Inventory investigated.",
        'Final Answer: {"status":"PASS","rationale":"Investigation complete","candidates":[]}',
    ]
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: model)
    monkeypatch.setattr(cli, "IntelligenceCache", lambda: CountingCache())
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda repository, commit, manifest, target, progress: RequirementsResult(
            dependencies, False
        ),
    )
    args = cli.create_parser().parse_args(["check", str(tmp_path), "--json"])
    output = io.StringIO()

    assert cli.check_command(args, output) == 0
    report = json.loads(output.getvalue())
    assert report["decision"]["status"] == "PASS"
    assert report["decision"]["evidence_complete"] is True
    assert queried == [item.name for item in dependencies]
    assert model._responses == []


def test_repository_tools_are_opt_in_and_scoped(tmp_path: Path) -> None:
    """Allow only explicitly authorized non-hidden Python files without symlinks."""
    (tmp_path / "app.py").write_text("import example\n", encoding="utf-8")
    (tmp_path / ".env").write_text("secret", encoding="utf-8")
    disabled = LocalAgentTools(
        tmp_path, None, [], IntelligenceCache(), allow_repository_content=False
    )
    assert "read_local_file" not in {tool.name for tool in disabled.tools()}
    with pytest.raises(MCPToolError):
        disabled.call("read_local_file", {"path": "app.py"})

    enabled = LocalAgentTools(
        tmp_path, None, [], IntelligenceCache(), allow_repository_content=True
    )
    result, _ = enabled.call("read_local_file", {"path": "app.py"})
    assert json.loads(result)["content"] == (tmp_path / "app.py").read_bytes().decode("utf-8")
    listing, _ = enabled.call("list_local_directory", {"path": ""})
    assert json.loads(listing)["entries"] == [{"name": "app.py", "kind": "blob"}]
    for path in ("../outside.py", ".env", ".hidden.py"):
        with pytest.raises((MCPToolError, ValueError)):
            enabled.call("read_local_file", {"path": path})


def test_repository_reads_selected_commit_not_worktree(tmp_path: Path) -> None:
    """Keep opted-in repository reads bound to the selected Git commit."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", "fixture@example.test"], check=True
    )
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Fixture"], check=True)
    path = tmp_path / "app.py"
    path.write_text("committed\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "fixture"], check=True)
    commit = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    path.write_text("uncommitted\n", encoding="utf-8")
    tools = LocalAgentTools(
        tmp_path, commit, [], IntelligenceCache(), allow_repository_content=True
    )
    result, _ = tools.call("read_local_file", {"path": "app.py"})
    assert json.loads(result)["content"] == "committed\n"
