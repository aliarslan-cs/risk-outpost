"""Exercise the local review console and its approved-edit boundary offline."""

import hashlib
import io
import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from crewai.llms.base_llm import BaseLLM
from pydantic import PrivateAttr
from streamlit.testing.v1 import AppTest

from riskoutpost import cli, triage_console
from riskoutpost.analysis.requirements_resolution import RequirementsResult
from riskoutpost.console_scan import ScanJob
from riskoutpost.domain.ci import CIDecision
from riskoutpost.domain.models import (
    AdvisoryEvidence,
    DependencyRecord,
    EvidenceProvenance,
    Finding,
    GateDecision,
    GateStatus,
    RunMetadata,
)
from riskoutpost.remediation import RemediationAssessment, RemediationProposal
from riskoutpost.review_apply import ReviewApplyError, _apply, apply_with_crew, prepare_change
from riskoutpost.triage import TriageFinding, TriageResult
from riskoutpost.triage_console import _group_findings, _highest_proposal, _source_freshness


@pytest.mark.parametrize(("platform", "flags"), [("win32", 0x08000000), ("linux", 0)])
def test_folder_picker_uses_platform_creation_flags(
    monkeypatch: pytest.MonkeyPatch, platform: str, flags: int
) -> None:
    calls: list[dict[str, Any]] = []

    def run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(kwargs)
        return subprocess.CompletedProcess(args, 0, stdout="chosen folder\n", stderr="")

    monkeypatch.setattr(
        triage_console, "sys", SimpleNamespace(platform=platform, executable=sys.executable)
    )
    monkeypatch.setattr(triage_console.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(triage_console.subprocess, "run", run)
    assert triage_console._choose_folder() == "chosen folder"
    assert calls[0]["creationflags"] == flags


def _proposal(owner: str = "requirements.txt") -> RemediationProposal:
    evidence = EvidenceProvenance(provider="fixture", retrieved_at=datetime.now(UTC))
    dependency = DependencyRecord(
        name="private-example", ecosystem="PyPI", version="1", is_direct=True
    )
    return RemediationProposal(
        finding_id="fixture-finding",
        direct_dependency=dependency,
        dependency_path=[dependency],
        target_version="2",
        affected_manifests=[owner],
        rationale="A suggested upgrade.",
        advisory_id="TEST-1",
        advisory_references=[],
        registry_evidence=evidence,
        advisory_evidence=evidence,
    )


def _report(root: Path) -> TriageResult:
    proposal = _proposal()
    advisory = AdvisoryEvidence(
        advisory_id="TEST-1",
        affected_versions=["1"],
        fixed_versions=["2"],
        provenance=proposal.advisory_evidence,
    )
    finding = Finding(
        finding_id=proposal.finding_id,
        dependency=proposal.direct_dependency,
        advisory=advisory,
    )
    decision = GateDecision(
        status="WARN",
        reasons=[{"code": "FIX_AVAILABLE", "message": "Review the available fix."}],
        findings=[finding],
        run=RunMetadata(
            run_id=uuid4(),
            repository=str(root),
            commit_sha=None,
            started_at=datetime.now(UTC),
            policy_version="1",
            analyzer_version="1",
        ),
        evidence_complete=False,
    )
    return TriageResult(
        manifest="requirements.txt",
        decision=CIDecision(decision=decision),
        intelligence_complete=False,
        ranked_findings=[TriageFinding(finding=finding)],
        remediation=[RemediationAssessment(finding_id=finding.finding_id, proposals=[proposal])],
    )


class _ToolLLM(BaseLLM):
    _calls: int = PrivateAttr(default=0)
    _messages: list[str] = PrivateAttr(default_factory=list)

    def call(self, *args: Any, **kwargs: Any) -> str:
        self._messages.append(repr((args, kwargs)))
        self._calls += 1
        if self._calls == 1:
            return "Thought: Apply it.\nAction: apply_approved_change\nAction Input: {}"
        return "Final Answer: The operation completed."


class _NoToolLLM(BaseLLM):
    def call(self, *args: Any, **kwargs: Any) -> str:
        return "Final Answer: The operation completed."


@pytest.mark.parametrize(
    ("owner", "original", "expected"),
    [
        (
            "requirements.txt",
            "private-example[extra]>=1 # secret-comment\n",
            "private-example[extra]==2 # secret-comment\n",
        ),
        (
            "pyproject.toml",
            '[project]\ndependencies = ["private-example>=1"]\n',
            '[project]\ndependencies = ["private-example==2"]\n',
        ),
        (
            "pyproject.toml",
            "[project]\ndependencies = ["
            "\"private-example[feature]>=1; python_version >= '3.12'\"]\n",
            "[project]\ndependencies = ["
            '"private-example[feature]==2; python_version >= \\"3.12\\""]\n',
        ),
        (
            "pyproject.toml",
            '[tool.poetry.dependencies]\nprivate-example = "^1.0"\n',
            '[tool.poetry.dependencies]\nprivate-example = "2"\n',
        ),
    ],
)
def test_crew_applies_only_the_preview_without_sending_file_contents(
    tmp_path: Path, owner: str, original: str, expected: str
) -> None:
    path = tmp_path / owner
    path.write_text(original, encoding="utf-8")
    preview = prepare_change(tmp_path, _proposal(owner))
    assert path.read_text(encoding="utf-8") == original
    model = _ToolLLM(model="offline")
    apply_with_crew(preview, model)
    assert path.read_text(encoding="utf-8") == expected
    assert model._calls >= 2
    for message in model._messages:
        assert original not in message
        assert "private-example" not in message
        assert str(tmp_path) not in message


def test_stale_preview_and_uninvoked_tool_never_write(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("private-example==1\n", encoding="utf-8")
    preview = prepare_change(tmp_path, _proposal())
    with pytest.raises(ReviewApplyError, match="did not invoke"):
        apply_with_crew(preview, _NoToolLLM(model="offline"))
    assert path.read_text(encoding="utf-8") == "private-example==1\n"
    path.write_text("private-example==1\nother==3\n", encoding="utf-8")
    with pytest.raises(ReviewApplyError, match="changed after preview"):
        apply_with_crew(preview, _ToolLLM(model="offline"))
    assert path.read_text(encoding="utf-8") == "private-example==1\nother==3\n"


def test_ambiguous_stale_and_lockfile_declarations_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("private-example==1\nprivate-example==1\n", encoding="utf-8")
    with pytest.raises(ReviewApplyError, match="exactly one"):
        prepare_change(tmp_path, _proposal())
    path.write_text("private-example==3\n", encoding="utf-8")
    with pytest.raises(ReviewApplyError, match="scanned version"):
        prepare_change(tmp_path, _proposal())
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["private-example==1"]\n', encoding="utf-8"
    )
    (tmp_path / "uv.lock").write_text("", encoding="utf-8")
    with pytest.raises(ReviewApplyError, match="lockfile"):
        prepare_change(tmp_path, _proposal("pyproject.toml"))
    with pytest.raises(ReviewApplyError, match="relative path"):
        prepare_change(tmp_path, _proposal("../requirements.txt"))


def test_missing_newline_is_unambiguously_displayed(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("private-example==1", encoding="utf-8")
    preview = prepare_change(tmp_path, _proposal())
    assert "-private-example==1\n\\ No newline at end of file\n" in preview.diff
    assert "+private-example==2\n\\ No newline at end of file\n" in preview.diff


def test_new_lockfile_after_preview_prevents_application(tmp_path: Path) -> None:
    path = tmp_path / "pyproject.toml"
    original = '[project]\ndependencies = ["private-example==1"]\n'
    path.write_text(original, encoding="utf-8")
    preview = prepare_change(tmp_path, _proposal("pyproject.toml"))
    (tmp_path / "uv.lock").write_text("", encoding="utf-8")
    with pytest.raises(ReviewApplyError, match="lockfile"):
        _apply(preview)
    assert path.read_text(encoding="utf-8") == original


def test_source_freshness_marks_expired_or_missing_records() -> None:
    from riskoutpost.domain.models import EvidenceSourceStatus

    now = datetime.now(UTC)
    source = EvidenceSourceStatus.model_validate(
        {
            "provider": "fixture",
            "state": "available",
            "retrieved_at": now,
            "lookups": [
                {
                    "lookup": "fixture",
                    "state": "available",
                    "observed_at": now,
                    "cache": {
                        "retrieved_at": now - timedelta(seconds=90),
                        "age_seconds": 90,
                        "cache_hit": True,
                        "ttl_seconds": 60,
                    },
                }
            ],
        }
    )
    assert _source_freshness(source) == "Stale"
    assert _source_freshness(source.model_copy(update={"lookups": []})) == "Unknown or unavailable"


def test_grouping_keeps_shared_and_untraced_findings_and_selects_highest_version(
    tmp_path: Path,
) -> None:
    report = _report(tmp_path)
    original = report.ranked_findings[0]
    root = original.finding.dependency
    other = root.model_copy(update={"name": "other-root"})
    child = root.model_copy(update={"name": "child", "is_direct": False})
    finding = original.finding.model_copy(
        update={"finding_id": "child-finding", "dependency": child}
    )
    shared = TriageFinding(finding=finding, dependency_paths=[[root, child], [other, child]])
    untraced = TriageFinding(
        finding=finding.model_copy(update={"finding_id": "untraced", "dependency": child})
    )
    report.ranked_findings.extend([shared, untraced])
    proposal = _proposal()
    high = proposal.model_copy(
        update={
            "finding_id": "child-finding",
            "dependency_path": [root, child],
            "target_version": "10",
        }
    )
    assert report.remediation is not None
    report.remediation.append(RemediationAssessment(finding_id="child-finding", proposals=[high]))

    groups, missing = _group_findings(report)
    assert [group.dependency.name for group in groups] == ["private-example", "other-root"]
    assert [item.finding.finding_id for item in groups[0].findings] == [
        "fixture-finding",
        "child-finding",
    ]
    assert [item.finding.finding_id for item in groups[1].findings] == ["child-finding"]
    assert [item.finding.finding_id for item in missing] == ["untraced"]
    assert _highest_proposal(groups[0]) == high
    assert _highest_proposal(groups[1]) is None


def test_legacy_triage_report_falls_back_to_proposal_paths(tmp_path: Path) -> None:
    report = _report(tmp_path)
    proposal = _proposal()
    child = proposal.direct_dependency.model_copy(update={"name": "child", "is_direct": False})
    report.ranked_findings[0].finding.dependency = child
    assert report.remediation is not None
    report.remediation[0].proposals[0].dependency_path = [proposal.direct_dependency, child]
    legacy = report.model_dump(mode="json")
    legacy["schema_version"] = "2.0"
    legacy["ranked_findings"][0].pop("dependency_paths")
    groups, missing = _group_findings(TriageResult.model_validate(legacy))
    assert groups[0].dependency.name == "private-example"
    assert not missing


def test_cli_triage_records_all_direct_root_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _report(tmp_path)
    root = report.ranked_findings[0].finding.dependency
    other = root.model_copy(update={"name": "other-root"})
    child = root.model_copy(update={"name": "child", "is_direct": False})
    report.ranked_findings[0].finding.dependency = child
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    monkeypatch.setattr(cli, "create_gemini_llm", lambda settings: _NoToolLLM(model="offline"))
    monkeypatch.setattr(
        cli,
        "resolve_requirements",
        lambda *args, **kwargs: RequirementsResult(
            [root, other, child], False, {"child": {root.name, other.name}}
        ),
    )
    monkeypatch.setattr(cli, "run_triage", lambda **kwargs: report)
    monkeypatch.setattr(cli, "generate_remediation", lambda **kwargs: [])
    output = io.StringIO()
    args = cli.create_parser().parse_args(["triage", str(tmp_path)])
    assert cli.check_command(args, output) == 0
    paths = json.loads(output.getvalue())["ranked_findings"][0]["dependency_paths"]
    assert {path[0]["name"] for path in paths} == {"private-example", "other-root"}
    assert all(path[-1]["name"] == "child" for path in paths)


class _FakeScan:
    report: TriageResult
    done = False

    def __init__(self, path: Path) -> None:
        self.repository = path
        self.stopped = False

    def snapshot(self) -> tuple[bool, str, str | None, TriageResult | None]:
        if self.stopped:
            return True, "fixture log\nScan stopped by user.\n", "Scan stopped by user.", None
        return self.done, "fixture log\n", None, self.report if self.done else None

    def is_stopping(self) -> bool:
        return False

    def stop(self) -> bool:
        self.stopped = True
        return True


def _wait_for(predicate: Any) -> None:
    deadline = time.monotonic() + 15
    while not predicate():
        if time.monotonic() > deadline:
            pytest.fail("Timed out waiting for the synthetic scanner")
        time.sleep(0.02)


def test_scan_streams_before_the_result_and_accepts_a_block_exit(tmp_path: Path) -> None:
    report = _report(tmp_path)
    report.decision.decision.status = "BLOCK"
    marker = tmp_path / "continue"
    script = (
        "import pathlib,sys,time; "
        "print('first log', file=sys.stderr, flush=True); "
        f"p=pathlib.Path({str(marker)!r}); "
        "exec('while not p.exists():\\n time.sleep(0.02)'); "
        "print('last log', file=sys.stderr, flush=True); "
        f"sys.stdout.write({report.model_dump_json()!r}); sys.exit(3)"
    )
    job = ScanJob(tmp_path, command=[sys.executable, "-u", "-c", script])
    try:
        _wait_for(lambda: "first log" in job.snapshot()[1])
        assert job.snapshot()[0] is False
    finally:
        marker.touch()
    _wait_for(lambda: job.snapshot()[0])
    done, log, error, result = job.snapshot()
    assert done and error is None and result is not None
    assert "last log" in log
    assert result.decision.decision.status.value == "BLOCK"


def test_stop_terminates_only_the_active_scan_and_retains_logs(tmp_path: Path) -> None:
    job = ScanJob(
        tmp_path,
        command=[
            sys.executable,
            "-u",
            "-c",
            "import sys,time; print('started', file=sys.stderr, flush=True); time.sleep(60)",
        ],
    )
    _wait_for(lambda: "started" in job.snapshot()[1])
    assert job.stop()
    _wait_for(lambda: job.snapshot()[0])
    _, log, error, result = job.snapshot()
    assert error == "Scan stopped by user."
    assert "started" in log and "Scan stopped by user." in log
    assert result is None and job._process.poll() is not None
    assert not job.stop()


def test_scan_reports_nonzero_failure_without_treating_it_as_a_report(tmp_path: Path) -> None:
    job = ScanJob(
        tmp_path,
        command=[
            sys.executable,
            "-u",
            "-c",
            "import sys; print('fixture failure', file=sys.stderr, flush=True); sys.exit(1)",
        ],
    )
    _wait_for(lambda: job.snapshot()[0])
    _, log, error, result = job.snapshot()
    assert "fixture failure" in log
    assert error and "exit code 1" in error
    assert result is None


def test_scan_bounds_multibyte_logs_and_reports_truncation(tmp_path: Path) -> None:
    job = ScanJob(
        tmp_path,
        command=[
            sys.executable,
            "-u",
            "-c",
            "import sys; sys.stderr.write('\\u00e9' * 200000); sys.exit(1)",
        ],
    )
    _wait_for(lambda: job.snapshot()[0])
    _, log, error, _ = job.snapshot()
    prefix = "[Earlier log output truncated]\n"
    assert log.startswith(prefix)
    assert len(log[len(prefix) :].encode("utf-8")) <= 256 * 1024
    assert error


def test_folder_picker_selection_starts_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import riskoutpost.console_scan

    _FakeScan.done = False
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=[], returncode=0, stdout=str(tmp_path), stderr=""
        ),
    )
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    app.button[0].click().run()
    assert not app.exception
    assert app.session_state["scan_job"].repository == tmp_path
    assert app.button[0].disabled


def test_streamlit_scan_and_preview(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import riskoutpost.console_scan

    (tmp_path / "requirements.txt").write_text("private-example==1\n", encoding="utf-8")
    _FakeScan.report = _report(tmp_path)
    _FakeScan.done = False
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    assert not app.exception
    app.text_input[0].set_value(str(tmp_path))
    app.button[1].click().run()
    assert not app.exception
    assert app.session_state["scan_job"].repository == tmp_path
    assert app.button[0].disabled and app.button[1].disabled
    assert app.expander[0].label == "Terminal log"
    assert any("SCANNING // IN PROGRESS" in element.value for element in app.get("html"))
    _FakeScan.done = True
    app.run()
    assert not app.exception
    report_key = hashlib.sha256(_FakeScan.report.model_dump_json().encode("utf-8")).hexdigest()
    app.session_state[f"finding-group-{report_key}-0"] = True
    app.run()
    text = " ".join(element.value for element in app.markdown)
    assert "private-example" in text
    assert any("Unknown" in element.value for element in app.get("html"))
    assert any("not revalidated" in caption.value for caption in app.caption)
    app.button[2].click().run()
    assert not app.exception
    assert "+private-example==2" in app.code[0].value
    assert app.button[3].disabled
    assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "private-example==1\n"


def test_streamlit_stop_button_stops_active_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import riskoutpost.console_scan

    _FakeScan.done = False
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    app.text_input[0].set_value(str(tmp_path))
    app.button[1].click().run()
    next(button for button in app.button if button.label == "Stop").click().run()
    assert not app.exception
    assert any("Scan stopped by user." in message.value for message in app.info)
    assert not app.button[1].disabled


@pytest.mark.parametrize("status", ["PASS", "WARN", "BLOCK"])
def test_report_styles_gate_and_folds_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    import riskoutpost.console_scan

    report = _report(tmp_path)
    report.decision.decision.status = GateStatus(status)
    report.decision.decision.reasons[0].message = "<unsafe> & details"
    _FakeScan.report = report
    _FakeScan.done = True
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    app.text_input[0].set_value(str(tmp_path))
    app.button[1].click().run()
    html = [element.value for element in app.get("html")]
    assert any(f"ro-stat-value ro-gate-{status.lower()}" in item for item in html)
    assert any("&lt;unsafe&gt; &amp; details" in item for item in html)
    assert not any("Exploitation evidence" in item for item in html)
    reasons = next(element for element in app.expander if element.label.startswith("Gate reasons"))
    assert not reasons.proto.expanded


@pytest.mark.parametrize("available", [True, False])
def test_unverified_latest_release_is_display_only_and_loaded_on_expand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, available: bool
) -> None:
    import riskoutpost.console_scan
    from riskoutpost.intelligence.pypi import PyPIError, PyPIRegistry

    calls: list[str] = []

    def latest(self: PyPIRegistry, name: str) -> str:
        calls.append(name)
        if not available:
            raise PyPIError("fixture registry failure")
        return "9.0"

    report = _report(tmp_path)
    report.ranked_findings[0].finding.dependency.name = f"fallback-{available}"
    report.remediation = [RemediationAssessment(finding_id="fixture-finding")]
    _FakeScan.report = report
    _FakeScan.done = True
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    monkeypatch.setattr(PyPIRegistry, "latest_available_version", latest)
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    app.text_input[0].set_value(str(tmp_path))
    app.button[1].click().run()
    assert calls == []
    report_key = hashlib.sha256(report.model_dump_json().encode("utf-8")).hexdigest()
    app.session_state[f"finding-group-{report_key}-0"] = True
    app.run()
    assert calls == [f"fallback-{available}"]
    assert not any(button.label == "Preview change" for button in app.button)
    if available:
        assert any("9.0 (unverified" in item.value for item in app.markdown)
    else:
        assert any("fixture registry failure" in item.value for item in app.warning)


def test_streamlit_requires_fresh_confirmation_and_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import riskoutpost.console_scan
    import riskoutpost.crewai_workflow
    import riskoutpost.settings

    path = tmp_path / "requirements.txt"
    path.write_text("private-example==1\n", encoding="utf-8")
    _FakeScan.report = _report(tmp_path)
    _FakeScan.done = True
    monkeypatch.setattr(riskoutpost.console_scan, "ScanJob", _FakeScan)
    monkeypatch.setattr(riskoutpost.settings, "get_settings", lambda: None)
    monkeypatch.setattr(
        riskoutpost.crewai_workflow, "create_gemini_llm", lambda settings: _ToolLLM(model="offline")
    )
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=30).run()
    app.text_input[0].set_value(str(tmp_path))
    app.button[1].click().run()
    report_key = hashlib.sha256(_FakeScan.report.model_dump_json().encode("utf-8")).hexdigest()
    app.session_state[f"finding-group-{report_key}-0"] = True
    app.run()
    app.button[2].click().run()
    app.checkbox[0].check().run()
    assert not app.button[3].disabled
    app.button[2].click().run()
    assert app.button[3].disabled
    app.checkbox[0].check().run()
    app.button[3].click().run()
    assert not app.exception
    assert any("applied locally" in item.value for item in app.success)
    assert path.read_text(encoding="utf-8") == "private-example==2\n"


def test_streamlit_rejects_invalid_folder() -> None:
    app_path = Path(__file__).resolve().parents[1] / "src" / "riskoutpost" / "triage_console.py"
    app = AppTest.from_file(app_path, default_timeout=20).run()
    app.button[1].click().run()
    assert not app.exception
    assert any("Select a folder" in error.value for error in app.error)
