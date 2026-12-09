"""Local Streamlit console for reviewing exported triage results."""

import base64
import hashlib
import os
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from html import escape
from pathlib import Path
from uuid import uuid4

import streamlit as st
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from riskoutpost.console_scan import ScanJob
from riskoutpost.crewai_workflow import WorkflowError, create_gemini_llm
from riskoutpost.domain.models import DependencyRecord, EvidenceSourceState, EvidenceSourceStatus
from riskoutpost.intelligence.pypi import PyPIError, PyPIRegistry
from riskoutpost.remediation import RemediationAssessment, RemediationProposal
from riskoutpost.review_apply import ReviewApplyError, apply_with_crew, prepare_change
from riskoutpost.settings import get_settings
from riskoutpost.triage import TriageFinding, TriageResult

_terminal = st.components.v1.declare_component(
    "riskoutpost_terminal", path=Path(__file__).parent / "assets"
)

_CONSOLE_STYLE = """
<style>
@font-face {
    font-family: Orbitron;
    src: url(data:font/ttf;base64,__ORBITRON_FONT__) format("truetype");
    font-weight: 400 900;
}
[data-testid="stAppViewContainer"] {
    background:
        radial-gradient(ellipse at 85% 0%, #122a2c 0%, transparent 42%),
        linear-gradient(#ffffff04 1px, transparent 1px),
        linear-gradient(90deg, #ffffff04 1px, transparent 1px),
        #101315;
    background-size: auto, 40px 40px, 40px 40px, auto;
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stAppDeployButton"] { display: none; }
[data-testid="stMainBlockContainer"] { max-width: 1440px; padding-top: 2rem; }
.ro-hero {
    position: relative;
    overflow: hidden;
    min-height: 220px;
    padding: 2.2rem 2.5rem;
    margin-bottom: 1.5rem;
    border: 1px solid #315458;
    border-left: 3px solid #48dccc;
    background: linear-gradient(110deg, #19252b 0%, #16282d 65%, #102326 100%);
}
.ro-eyebrow {
    color: #69e4d7;
    font-size: .73rem;
    font-weight: 700;
    letter-spacing: .18em;
    text-transform: uppercase;
}
.ro-hero h1 {
    color: #f0e5d1;
    font-size: clamp(2rem, 4vw, 3.2rem);
    line-height: 1.1;
    margin: .7rem 0;
    padding: 0;
}
.ro-hero p { color: #c2b9a8; margin: 0; max-width: 33rem; }
.ro-hero .ro-meta { color: #88aaa7; font-size: .72rem; letter-spacing: .14em; margin-top: 1.6rem; }
.ro-orbit {
    position: absolute;
    right: 7%;
    top: 50%;
    width: 185px;
    height: 185px;
    transform: translateY(-50%);
    border: 1px solid #4de2d1aa;
    border-radius: 50%;
    box-shadow: 0 0 25px #3ddfd11c, inset 0 0 24px #3ddfd119;
    background: repeating-conic-gradient(from 4deg, #47d9cd88 0 1deg, transparent 1deg 8deg);
}
.ro-orbit::before {
    content: "";
    position: absolute;
    inset: 14px;
    border: 7px solid #16282d;
    border-radius: 50%;
    background: #102124;
    box-shadow: 0 0 0 1px #47d9cd88;
}
.ro-orbit::after {
    content: "";
    position: absolute;
    inset: 42px;
    border: 2px solid #48dccc;
    border-right-color: #dbb878;
    border-bottom-color: #276663;
    border-radius: 50%;
    box-shadow: 0 0 18px #48dccc33, inset 0 0 18px #48dccc22;
}
.ro-wordmark {
    position: absolute;
    inset: 0;
    z-index: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    color: #e4faff;
    font-family: Orbitron, sans-serif;
    font-size: 9px;
    font-weight: 700;
    line-height: 1.65;
    letter-spacing: .03em;
    white-space: nowrap;
    text-shadow: 0 0 8px #48dccc88;
}
@media (max-width: 700px) {
    .ro-hero { padding: 1.5rem; min-height: 0; }
    .ro-orbit { opacity: .14; right: -40px; }
}
[data-testid="stMetric"], [data-testid="stExpander"] {
    background: #202a32;
    border: 1px solid #35434a;
    border-radius: 0.6rem;
}
[data-testid="stMetric"] { padding: 1rem 1.15rem; }
[data-testid="stMetricLabel"] { color: #b8b2a1; }
[data-testid="stMetricValue"] { color: #e8dcc5; }
.ro-stat {
    min-height: 100px;
    padding: 1rem 1.15rem;
    background: #202a32;
    border: 1px solid #35434a;
    border-radius: .6rem;
}
.ro-stat-label { color: #b8b2a1; font-size: .8rem; }
.ro-stat-value { color: #e8dcc5; font-size: 1.8rem; font-weight: 600; }
.ro-gate-pass { color: #6de6ad; }
.ro-gate-warn { color: #f0c77b; }
.ro-gate-block { color: #ff8e88; }
.ro-details {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: .75rem;
    padding: 1rem;
    background: #19242a;
    border: 1px solid #35434a;
    border-radius: .6rem;
}
.ro-details-label {
    color: #90b4b1;
    font-size: .7rem;
    letter-spacing: .08em;
    text-transform: uppercase;
}
.ro-details-value { color: #e8dcc5; overflow-wrap: anywhere; }
.ro-reasons { max-height: 12rem; overflow-y: auto; line-height: 1.5rem; }
.ro-reason { padding: .2rem .7rem; border-left: 2px solid #47716f; color: #ded4c2; }
.ro-reason + .ro-reason { margin-top: .35rem; }
.ro-reason-code { color: #74e6d9; font-weight: 700; }
.ro-finding {
    margin: .55rem 0;
    background: #182329;
    border: 1px solid #35434a;
    border-radius: .45rem;
}
.ro-finding summary {
    cursor: pointer;
    padding: .8rem 1rem;
    color: #e8dcc5;
    font-weight: 600;
}
.ro-finding-body { padding: 0 1rem 1rem; color: #d3cbbb; overflow-wrap: anywhere; }
.ro-finding-body p { margin: .35rem 0; }
.ro-finding-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: .55rem;
}
.ro-finding-field {
    background: #101b20;
    border-left: 2px solid #47716f;
    padding: .55rem .7rem;
}
.ro-finding-label { color: #90b4b1; font-size: .72rem; text-transform: uppercase; }
.ro-finding-value { color: #e8dcc5; }
[data-testid="stFileUploaderDropzone"] {
    background: #202a32;
    border: 1px dashed #47716f;
    border-radius: 0.6rem;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) {
    background: #193335;
    color: #b6e9df;
    border-left: 3px solid #48dccc;
}
[data-testid="stAlertContentInfo"] { color: #b6e9df; }
[data-testid="stExpander"]:hover { border-color: #48dccc; }
.stButton > button {
    border: 1px solid #48dccc;
    color: #bcf6eb;
    background: #173537;
}
.stButton > button:hover { border-color: #a4fff2; color: #ffffff; background: #245052; }
.stButton > button:disabled { border-color: #465354; color: #9caaa8; background: #202a32; }
[class*="st-key-terminal-card-"] { position: relative; }
[class*="st-key-stop-scan-"] {
    position: absolute;
    top: .25rem;
    right: .6rem;
    z-index: 3;
    width: auto;
}
[class*="st-key-stop-scan-"] button { min-height: 2rem; }
.ro-progress-label {
    color: #74e6d9;
    font: 700 .72rem Orbitron, sans-serif;
    letter-spacing: .12em;
    margin-bottom: .5rem;
}
.ro-progress-track {
    overflow: hidden;
    height: 8px;
    border: 1px solid #34706e;
    background: #0b181b;
}
.ro-progress-track::after {
    content: "";
    display: block;
    width: 35%;
    height: 100%;
    background: linear-gradient(90deg, transparent, #48dccc, #d9fbef);
    box-shadow: 0 0 12px #48dccc;
    animation: ro-scan 1.8s ease-in-out infinite;
}
@keyframes ro-scan { from { transform: translateX(-110%); } to { transform: translateX(300%); } }
@media (prefers-reduced-motion: reduce) {
    .ro-progress-track::after { animation: none; width: 100%; }
}
h1, h2, h3 { letter-spacing: -0.02em; }
a { color: #71e9d8; }
</style>
"""

_HERO = """
<header class="ro-hero">
    <div class="ro-eyebrow">RiskOutpost / Operator console</div>
    <h1>RiskOutpost triage</h1>
    <p>Review dependency intelligence. Make the next move with confidence.</p>
    <div class="ro-meta">01 // THREAT INTELLIGENCE &nbsp;&nbsp; · &nbsp;&nbsp; LOCAL REVIEW</div>
    <div class="ro-orbit" aria-hidden="true">
        <div class="ro-wordmark"><span>R.I.S.K</span><span>O.U.T.P.O.S.T</span></div>
    </div>
</header>
"""


def _source_freshness(source: EvidenceSourceStatus) -> str:
    """Label current cache freshness without treating missing metadata as fresh."""
    now = datetime.now(UTC)
    lookups = source.lookups
    if source.state is not EvidenceSourceState.AVAILABLE or not lookups:
        return "Unknown or unavailable"
    for lookup in lookups:
        cache = lookup.cache
        if lookup.state is not EvidenceSourceState.AVAILABLE or cache is None:
            return "Unknown or unavailable"
        ttl = cache.ttl_seconds or 3600
        if (
            cache.retrieved_at > now
            or now >= cache.retrieved_at + timedelta(seconds=ttl)
            or (cache.provider_expires_at is not None and now >= cache.provider_expires_at)
        ):
            return "Stale"
    return "Within recorded cache lifetime"


@dataclass
class _FindingGroup:
    dependency: DependencyRecord
    findings: list[TriageFinding] = field(default_factory=list)
    paths: dict[str, list[list[DependencyRecord]]] = field(default_factory=dict)
    proposals: list[RemediationProposal] = field(default_factory=list)


def _dependency_key(dependency: DependencyRecord) -> tuple[str, str, str]:
    return dependency.ecosystem.casefold(), canonicalize_name(dependency.name), dependency.version


def _group_findings(
    report: TriageResult,
) -> tuple[list[_FindingGroup], list[TriageFinding]]:
    assessments = {item.finding_id: item for item in report.remediation or []}
    groups: dict[tuple[str, str, str], _FindingGroup] = {}
    untraced: list[TriageFinding] = []
    for item in report.ranked_findings:
        finding = item.finding
        assessment = assessments.get(finding.finding_id)
        paths = list(getattr(item, "dependency_paths", []))
        if finding.dependency.is_direct:
            paths.append([finding.dependency])
        if assessment:
            paths.extend(proposal.dependency_path for proposal in assessment.proposals)
        roots: set[tuple[str, str, str]] = set()
        for path in paths:
            if (
                not path
                or not path[0].is_direct
                or _dependency_key(path[-1]) != _dependency_key(finding.dependency)
            ):
                continue
            key = _dependency_key(path[0])
            group = groups.setdefault(key, _FindingGroup(dependency=path[0]))
            if key not in roots:
                group.findings.append(item)
                roots.add(key)
            group_paths = group.paths.setdefault(finding.finding_id, [])
            if path not in group_paths:
                group_paths.append(path)
        if not roots:
            untraced.append(item)
        if assessment:
            for proposal in assessment.proposals:
                key = _dependency_key(proposal.direct_dependency)
                if (
                    key in roots
                    and proposal.direct_dependency.is_direct
                    and proposal.finding_id == finding.finding_id
                ):
                    groups[key].proposals.append(proposal)
    return list(groups.values()), untraced


def _highest_proposal(group: _FindingGroup) -> RemediationProposal | None:
    valid: list[tuple[Version, RemediationProposal]] = []
    for proposal in group.proposals:
        try:
            version = Version(proposal.target_version)
            if version > Version(group.dependency.version):
                valid.append((version, proposal))
        except InvalidVersion:
            continue
    return max(valid, key=lambda item: item[0])[1] if valid else None


@st.cache_data(ttl=3600, show_spinner=False)
def _latest_release(name: str) -> str:
    return PyPIRegistry().latest_available_version(name)


def _finding_card(item: TriageFinding, paths: list[list[DependencyRecord]]) -> str:
    finding = item.finding
    dependency = finding.dependency
    advisory = finding.advisory
    ranges = []
    for entry in advisory.affected_ranges:
        if isinstance(entry, str):
            ranges.append(entry)
        else:
            events = " → ".join(f"{event.kind} {event.version}" for event in entry.events)
            ranges.append(f"{entry.type}: {events}" + (f" ({entry.repo})" if entry.repo else ""))
    path_text = "; ".join(" → ".join(part.name for part in path) for path in paths) or "Unknown"
    fields = (
        ("Finding", finding.finding_id),
        ("Dependency path", path_text),
        (
            "Scope",
            f"{dependency.scope.value}; {'direct' if dependency.is_direct else 'transitive'}",
        ),
        ("Aliases", ", ".join(advisory.aliases) or "Unknown"),
        ("Documented fixes", ", ".join(advisory.fixed_versions) or "Unknown"),
        ("CVSS", str(finding.cvss.score) if finding.cvss else "Unknown"),
        ("Affected versions", ", ".join(advisory.affected_versions) or "Not specified"),
        ("Affected ranges", "; ".join(ranges) or "Not specified"),
        (
            "Source",
            f"{advisory.provenance.provider} · {advisory.provenance.retrieved_at.isoformat()}",
        ),
    )
    links = "".join(
        f'<p><a href="{escape(str(url), quote=True)}" target="_blank" rel="noopener noreferrer">'
        f"{escape(str(url))}</a></p>"
        for url in advisory.references
    )
    return (
        '<details class="ro-finding"><summary>'
        f"{escape(advisory.advisory_id)} · {escape(dependency.name)} "
        f"{escape(dependency.version)}</summary>"
        '<div class="ro-finding-body"><div class="ro-finding-grid">'
        + "".join(
            f'<div class="ro-finding-field"><div class="ro-finding-label">{escape(label)}</div>'
            f'<div class="ro-finding-value">{escape(value)}</div></div>'
            for label, value in fields
        )
        + f"</div>{links}</div></details>"
    )


def _render_proposal(proposal: RemediationProposal, repository_path: str, key: str) -> None:
    st.markdown("**Highest recommended direct upgrade**")
    st.write(
        f"{proposal.direct_dependency.name} {proposal.direct_dependency.version} "
        f"→ {proposal.target_version} · {proposal.affected_manifests[0]}"
    )
    st.write(proposal.rationale)
    st.caption(
        "The proposal is not revalidated by this UI. "
        "A version suggestion does not prove installation compatibility."
    )
    repository = st.text_input(
        "Local repository path", value=repository_path, key=f"repository-{key}"
    )
    if st.button("Preview change", key=f"preview-{key}"):
        try:
            root = Path(repository).resolve(strict=True)
            recorded = Path(repository_path).resolve(strict=True)
            if root != recorded:
                raise ReviewApplyError("The path does not match the report repository.")
            preview = prepare_change(root, proposal)
            st.session_state[f"change-{key}"] = (repository, preview)
            st.session_state[f"confirm-{key}"] = False
        except (OSError, ValueError, ReviewApplyError) as exc:
            st.session_state.pop(f"change-{key}", None)
            st.error(str(exc))
    saved = st.session_state.get(f"change-{key}")
    if saved and saved[0] == repository:
        preview = saved[1]
        st.code(preview.diff, language="diff")
        st.warning(
            "Approval changes this local file. The scanned file's contents cannot "
            "be verified against the scan; inspect the diff independently. "
            "No lockfile, installation, or application tests will be run."
        )
        confirmed = st.checkbox("I approve exactly this diff", key=f"confirm-{key}")
        if st.button("Approve and apply", key=f"apply-{key}", disabled=not confirmed):
            try:
                llm = create_gemini_llm(get_settings())
                apply_with_crew(preview, llm)
            except (OSError, ValueError, ReviewApplyError, WorkflowError) as exc:
                st.error(f"Could not apply the change: {exc}")
            else:
                st.session_state.pop(f"change-{key}", None)
                st.success("The approved change was applied locally.")


def _render_group(
    group: _FindingGroup,
    assessments: dict[str, RemediationAssessment],
    repository: str,
    key: str,
) -> None:
    proposal = _highest_proposal(group)
    if proposal:
        covered = {
            candidate.finding_id
            for candidate in group.proposals
            if candidate.target_version == proposal.target_version
        }
        st.info(
            f"This version has a proposal for {len(covered)} of {len(group.findings)} "
            "findings in this group; it is not proof that every finding or path is fixed."
        )
        _render_proposal(proposal, repository, key)
    else:
        st.warning("No validated direct upgrade is available. Manual review is required.")
        if group.dependency.ecosystem.casefold() == "pypi":
            try:
                with st.spinner("Looking up the latest available release..."):
                    latest = _latest_release(group.dependency.name)
                st.write(f"Latest available release: {latest} (unverified for these findings).")
            except (PyPIError, ValueError) as exc:
                st.warning(f"Latest release could not be checked: {exc}")
        else:
            st.info("Latest release lookup is unavailable for this ecosystem.")
    for item in group.findings:
        st.html(_finding_card(item, group.paths.get(item.finding.finding_id, [])))
        assessment = assessments.get(item.finding.finding_id)
        if assessment:
            for message in assessment.human_help:
                st.warning(f"{item.finding.advisory.advisory_id}: {message}")
        else:
            st.info(f"{item.finding.advisory.advisory_id}: no remediation assessment is available.")


def _render_report(report: TriageResult, report_key: str) -> None:
    decision = report.decision.decision
    st.subheader("Run overview")
    columns = st.columns(3)
    for column, label, value, style in (
        (columns[0], "Gate", decision.status.value, f"ro-gate-{decision.status.value.lower()}"),
        (columns[1], "Findings", str(len(report.ranked_findings)), ""),
        (
            columns[2],
            "Gate evidence at scan",
            "Complete" if decision.evidence_complete else "Incomplete",
            "",
        ),
    ):
        column.html(
            f'<div class="ro-stat"><div class="ro-stat-label">{escape(label)}</div>'
            f'<div class="ro-stat-value {style}">{escape(value)}</div></div>'
        )
    metadata = (
        ("Repository", decision.run.repository),
        ("Commit", decision.run.commit_sha or "Unknown (local workspace scan)"),
        ("Manifest", report.manifest),
        ("Run", str(decision.run.run_id)),
        ("Started", decision.run.started_at.isoformat()),
    )
    st.html(
        '<div class="ro-details">'
        + "".join(
            f'<div><div class="ro-details-label">{escape(label)}</div>'
            f'<div class="ro-details-value">{escape(value)}</div></div>'
            for label, value in metadata
        )
        + "</div>"
    )
    with st.expander(f"Gate reasons ({len(decision.reasons)})", expanded=False):
        if decision.reasons:
            st.html(
                '<div class="ro-reasons" tabindex="0" role="region" aria-label="Gate reasons">'
                + "".join(
                    f'<div class="ro-reason"><span class="ro-reason-code">'
                    f"{escape(reason.code)}</span> · {escape(reason.message)}</div>"
                    for reason in decision.reasons
                )
                + "</div>"
            )
        else:
            st.info("No gate reasons were recorded.")
    if report.decision.recommendation:
        with st.expander("CrewAI recommendation", expanded=False):
            st.write(report.decision.recommendation.rationale)
    with st.expander("Evidence source status", expanded=False):
        if not decision.run.evidence_sources:
            st.warning("Source freshness is unknown: this report has no source records.")
        for source in decision.run.evidence_sources:
            st.write(f"{source.provider}: {source.state.value} — {_source_freshness(source)}")
            if source.error:
                st.error(source.error)
            for lookup in source.lookups:
                if lookup.error:
                    st.write(f"Lookup failed: {lookup.error}")
    st.subheader("Ranked findings by direct dependency")
    if not report.ranked_findings:
        st.info("No findings were recorded in this report.")
    groups, untraced = _group_findings(report)
    assessments = {item.finding_id: item for item in report.remediation or []}
    for index, group in enumerate(groups):
        expander = st.expander(
            f"{group.dependency.name} {group.dependency.version} · "
            f"{len(group.findings)} finding{'s' if len(group.findings) != 1 else ''}",
            expanded=False,
            key=f"finding-group-{report_key}-{index}",
            on_change="rerun",
        )
        if expander.open:
            with expander:
                _render_group(group, assessments, decision.run.repository, f"{report_key}-{index}")
    if untraced:
        with st.expander(f"Unattributed findings ({len(untraced)})", expanded=False):
            st.warning(
                "These findings could not be traced to a direct dependency. "
                "Review them manually; no direct upgrade can be suggested. "
                "A fresh scan may identify their paths."
            )
            for item in untraced:
                st.html(_finding_card(item, []))
                assessment = assessments.get(item.finding.finding_id)
                if assessment:
                    for message in assessment.human_help:
                        st.warning(f"{item.finding.advisory.advisory_id}: {message}")
    st.caption(
        "Application reachability, installation diffs, and test logs are not in this report."
    )


def _choose_folder() -> str | None:
    """Open the local computer's native folder picker."""
    script = (
        "import tkinter as tk; from tkinter import filedialog; "
        "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
        "path = filedialog.askdirectory(parent=root, title='Select a project to scan', "
        "mustexist=True); root.destroy(); print(path)"
    )
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    if sys.platform == "win32":
        creationflags = subprocess.CREATE_NO_WINDOW
    else:
        creationflags = 0
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
        creationflags=creationflags,
    )
    if result.returncode:
        raise RuntimeError(f"Folder picker failed: {result.stderr.strip()}")
    return result.stdout.strip() or None


def _start_scan(folder: str) -> None:
    if not folder.strip():
        raise ValueError("Select a folder to scan.")
    job = ScanJob(Path(folder))
    st.session_state["scan_job"] = job
    st.session_state["scan_id"] = uuid4().hex
    st.session_state["scan_handled"] = False


def _scan_panel(job: ScanJob, scan_id: str, running: bool) -> None:
    @st.fragment(run_every=1 if running else None)
    def show() -> None:
        done, log, error, report = job.snapshot()
        if done and not st.session_state["scan_handled"]:
            st.session_state["scan_handled"] = True
            st.rerun()
        if not done and job.is_stopping():
            st.info("Stopping scan...")
        elif not done:
            st.html(
                '<div class="ro-progress-label">SCANNING // IN PROGRESS</div>'
                '<div class="ro-progress-track" role="progressbar" '
                'aria-label="Scan in progress"></div>'
            )
            st.caption("Expand the terminal to follow live output.")
        elif error == "Scan stopped by user.":
            st.info(error)
        elif error:
            st.error(error)
        else:
            st.success("Scan complete.")
        with st.container(key=f"terminal-card-{scan_id}"):
            with st.expander("Terminal log", expanded=False, key=f"terminal-expander-{scan_id}"):
                _terminal(log=log or "Waiting for scan output...", key=f"terminal-{scan_id}")
            if not done:
                if st.button("Stop", key=f"stop-scan-{scan_id}", disabled=job.is_stopping()):
                    try:
                        job.stop()
                    except OSError as exc:
                        st.error(f"Could not stop scan: {exc}")
                    st.rerun()
        if report is not None:
            report_key = hashlib.sha256(report.model_dump_json().encode("utf-8")).hexdigest()
            _render_report(report, report_key)

    show()


def main() -> None:
    st.set_page_config(page_title="RiskOutpost triage", page_icon="🛡", layout="wide")
    font = (Path(__file__).parent / "assets" / "Orbitron.ttf").read_bytes()
    st.html(_CONSOLE_STYLE.replace("__ORBITRON_FONT__", base64.b64encode(font).decode("ascii")))
    st.html(_HERO)
    st.info(
        "Scanning sends dependency metadata to Gemini and intelligence providers. "
        "Repository source files are not sent to the model."
    )
    job = st.session_state.get("scan_job")
    running = job is not None and not job.snapshot()[0]
    if st.button("Choose a folder and scan", disabled=running):
        try:
            folder = _choose_folder()
            if folder:
                _start_scan(folder)
                st.session_state["scan_folder"] = folder
                st.rerun()
        except (OSError, ValueError, RuntimeError) as exc:
            st.error(f"Could not start scan: {exc}")
    with st.form("scan-folder-form"):
        folder = st.text_input("Or enter a local folder path", key="scan_folder", disabled=running)
        submit = st.form_submit_button("Start scan", disabled=running)
    if submit:
        try:
            _start_scan(folder)
            st.rerun()
        except (OSError, ValueError) as exc:
            st.error(f"Could not start scan: {exc}")
    if job is not None:
        st.caption(f"Folder: {job.repository}")
        _scan_panel(job, st.session_state["scan_id"], running)


if __name__ == "__main__":
    main()
