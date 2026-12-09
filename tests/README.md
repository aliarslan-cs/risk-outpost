# Development, CLI, and testing guide

This guide covers setting up a development environment, running the `riskoutpost`
CLI against a local project, and running the test suite and static checks.

## 1. Set up the environment

Requires Python 3.12 or 3.13. Run these commands from the repository root.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

macOS or Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

The `dev` extra installs pytest, mypy, and ruff. The editable install also
registers the `riskoutpost` command in the active environment.

### Local configuration

Settings are read from `RISKOUTPOST_`-prefixed environment variables and from a
`.env` file in the current working directory. To create a local file from the
template:

```powershell
Copy-Item example.env .env
```

Process environment variables take precedence over `.env`. The `.env` file is
git-ignored; never commit tokens. The full list of settings is in the
[main README](../README.md#configuration).
Set `RISKOUTPOST_GEMINI_API_KEY` for the default CrewAI check. Use `--no-ai`
to run without a model or Gemini credential.

## 2. Run the CLI against a local project

By default the CLI evaluates the current files in a project directory; Git is not
required. Relative paths are resolved from the current working directory. To evaluate
a Git commit instead, provide `--commit` and the Git checkout root.

```text
riskoutpost check <repository> [--commit SHA] [--ecosystem PyPI] [--manifest PATH]
                  [--proposed ENTRIES] [--policy-file PATH]
                  [--python-version VERSION] [--json] [--no-ai]
                  [--allow-repository-content]
```

| Argument | Required | Description |
|---|---|---|
| `repository` | yes | Absolute or relative path to the project directory. |
| `--commit` | no | Full Git SHA; inventory and scan files from this commit instead of the current directory. |
| `--ecosystem` | no | Ecosystem to check. Defaults to `PyPI`; it is the only supported value. |
| `--manifest` | no | Manifest to analyze. Defaults to auto-detection. |
| `--proposed` | no | Comma-separated `ecosystem:name:advisory_id:target_version` entries. |
| `--policy-file` | no | JSON or YAML mapping of policy settings; overrides environment defaults. |
| `--python-version` | no | Target CPython version, `MAJOR.MINOR[.PATCH]`; defaults to the scanner interpreter. |
| `--json` | no | Emit JSON instead of human-readable text. |
| `--no-ai` | no | Run the deterministic scanner instead of CrewAI; no model is called. |
| `--allow-repository-content` | no | Let CrewAI list directories and read non-hidden Python files in the selected repository or commit. Cannot be combined with `--no-ai`. |

`check` runs the same CI evaluation as the composite action. By default, a
CrewAI investigator queries OSV and can consult NVD, EPSS, and CISA KEV; a
coordinator explains its assessment and suggests versions. The host tracks
required inventory and OSV calls independently, validates suggested versions,
and applies the deterministic gate. An omitted or failed call remains
incomplete even if the agent says otherwise. AI suggestions are not applied,
tested, or evidence of reachability.
The investigator can query OSV in batches of up to ten dependencies; every
package's result is tracked separately. There is no fixed dependency-count
limit, although provider timeouts, evidence freshness, model context and
per-call size limits can affect large investigations.

The model receives dependency inventory, tool outputs, and agent reasoning via
Gemini. Review your provider's data policies before running. Source files are
not sent unless `--allow-repository-content` is supplied; when enabled, Python
source and directory names may be sent to Gemini and included in its response.
Only enable it for repositories and data you are authorized to disclose.
Treat repository files and agent output as untrusted; do not put credentials in
source files. The crew cannot execute commands or write repository files.

Requirements resolution uses PyPI metadata and does not download wheels.
Provider and inventory failures are explicit; incomplete evidence cannot
produce a clean pass. AI failures fail the check rather than silently falling
back to the deterministic scanner.
Progress is written to standard error; the report, including `--json` output, is
written separately to standard output.
CrewAI's verbose agent and tool logs are also written to standard error. These
logs can contain dependency details, tool results and, when repository access
is enabled, source code; protect CI logs accordingly.

JSON reports use schema version `4.0`. `decision.dependencies` lists direct
project dependencies with direct or indirect vulnerabilities. Each group
contains its `dependency` and a `vulnerabilities` array. An empty dependencies
array means no findings were reported, not necessarily that evidence was
complete. Check `evidence_complete`.
`recommendation` contains the untrusted agent status, rationale, and candidate
suggestions; `guardrail_status` is the authoritative deterministic status.
Human output also displays the agent's rationale.
When an agent copies an observed package's scope or directness incorrectly,
the candidate is bound to the trusted inventory and `recommendation_warnings`
explains the correction. Package identity and advisory matches remain required.
Markdown-fenced JSON is accepted, and invalid scope labels are corrected only
when the package identity matches the inventory.
Each vulnerability has a `type` (`direct` or `indirect`), the affected
`dependency`, one shortest `path` from the direct root, and its advisory
`findings`. An indirect finding shared by several roots appears under each.

The direct dependency's `proposed_fix_version` is populated only when all its
vulnerabilities have the same proposed direct upgrade. The associated
`proposed_fix_covers_all_findings` identifies partial proposals. Each
vulnerability also carries `direct_dependency_name`, identifying the direct
root to upgrade, alongside its `direct_dependency_proposed_fix_version`,
`covers_all_findings`, and `resolved_dependency_version`. The name is present
even when no upgrade is proposed. The resolved version is `null`
if the indirect dependency is removed, an upgrade could not be verified, or the
finding is direct. A direct finding's proposal is a documented fix, not a
simulated upgrade. The affected dependency's own `proposed_fix_version` is the
latest documented fix boundary supported by its interpretable advisory fixes;
it is not necessarily the version to apply to the direct dependency.

For indirect findings, the scanner tests the latest stable direct release by
re-resolving project declarations without changing project files. It proposes
that release only if the affected dependency is removed or its interpretable
fixes are addressed. No interpretable fix makes coverage partial unless the
dependency is removed. A null proposal does not mean no fix exists; older
direct candidates are not tested. Lockfiles use supported declarations from
`pyproject.toml`, not a lockfile regeneration. Hash-checked requirements and
unmodeled uv options or Poetry sources cannot be simulated. Re-resolution does
not verify deployment compatibility or check the new graph for vulnerabilities.
Other dependencies, including direct dependencies, may also change during
re-resolution; review the resulting lockfile or installation.

### Isolated test runner API

`riskoutpost.isolated_runner.run_isolated_tests` runs a command in a disposable
rootless Podman container from a locally provisioned immutable image ID. The
image must already contain the candidate changes and tests and must be reviewed
to contain no application secrets. The runner does not copy or mount the
repository, pass host environment variables or credentials, pull images, or
provide network access. It runs as a non-root user with a read-only root,
dropped capabilities, and CPU, memory, process and time limits. It returns
`passed`, `failed`, or `timed_out` and explicitly reports cleanup failures.
Before starting, it rejects containers with unexpected mounts, environment,
network, user, root filesystem, or privilege settings.
Test output is discarded; applying proposals and collecting test logs are not
implemented yet.

Containers do not make an untrusted image or container runtime safe. The
launcher is responsible for a trusted local Podman installation and a
secret-free image. To exercise the optional live isolation tests with a reviewed
local image, set `RISKOUTPOST_TEST_PODMAN_IMAGE` to its full `sha256:` image ID
and run `pytest tests\test_isolated_runner.py`. The normal offline tests use
mocked Podman calls.

`latest_available_version` is the newest stable, non-yanked PyPI release,
regardless of platform or constraints; it is not necessarily a fix. It is
looked up for affected packages and their direct roots. Lookup failures are
logged without changing the gate. Review and test all proposed upgrades.
The report omits run metadata; unavailable source and lookup details are
written to standard error. The `evidence_complete` field indicates incomplete
evidence; the report omits its generic reason. The Python CI decision API
retains run metadata, flat findings and schema `1.0`.

Examples, from the RiskOutpost environment, pointing at another project on disk:

```powershell
# Evaluate the current files of a local project
riskoutpost check C:\dev\my-project
riskoutpost check ..\my-project
riskoutpost check C:\dev\my-project --python-version 3.12.7
$sha = git -C C:\dev\my-project rev-parse HEAD
riskoutpost check C:\dev\my-project --commit $sha

# JSON output, with a proposed upgrade
riskoutpost check C:\dev\my-project --json `
  --proposed "PyPI:requests:GHSA-xxxx-xxxx-xxxx:2.32.4"
```

```sh
riskoutpost check ../my-project --json
```

Run `riskoutpost --help` or `riskoutpost check --help` for the full option list.
If the `riskoutpost` command is not found, activate the virtual environment or run
`python -m riskoutpost.cli check ...` instead.

### Manual triage

Run `riskoutpost triage <repository> --python-version 3.12.0 > triage.json` to
export a CrewAI investigation and ranked findings as JSON. Run it once per
selected repository. The command accepts `--commit`, `--manifest`,
`--policy-file`, and `--allow-repository-content` like `check`; it requires
Gemini and sends dependency data to the same providers.

The report contains the independently evaluated CI decision and
`ranked_findings` with per-CVE EPSS and KEV evidence. Known KEV matches rank
first, unknown KEV next, and confirmed non-matches last; within each group,
higher available EPSS scores rank first, with finding IDs breaking ties.
Missing CVE aliases, absent scores, unavailable intelligence, and incomplete
required evidence set `intelligence_complete` to false; provider errors are
retained per CVE. Unknown intelligence is not proof of safety. Triage exit codes
follow the deterministic CI decision; partial optional intelligence does not
change that decision. Candidate versions are validated but not applied.

Triage schema `2.1` includes dependency paths for each finding and a
`remediation` assessment for each finding. Version `2.0` reports can still be
read, but may lack paths for findings without proposals.
Proposals identify the direct dependency, its declaring file, dependency path,
validated target and registry/advisory evidence. For indirect findings, the
latest direct release is re-resolved and must remove the affected package or
resolve it to a registry- and advisory-validated version. This simulation can
change other dependencies and is not an installation or regression test.
Proposals are per finding, not proof that all vulnerabilities are fixed.
When the declaring file is missing or ambiguous, checks fail, or evidence is
insufficient, `human_help` explains why a person must review. No files are
modified; lockfiles may need regeneration. Keep the worktree unchanged while
scanning without `--commit`.

### Triage console

Start the console in the installed environment, bound to localhost:

```powershell
python -m streamlit run src\riskoutpost\triage_console.py --server.address 127.0.0.1
```

Choose a folder in the native picker to start scanning, or enter its local
path and select Start scan. The terminal is collapsed by default and streams
the latest output while the scan runs. Scrolling up or interacting with the
terminal pauses automatic scrolling; scrolling back to the bottom or clicking
outside it resumes following. Logs are limited to the most recent 256 KiB.
Use Stop on the terminal card to cancel the active scan and retain its logs.

Scanning uses the configured Gemini model and intelligence providers and
sends dependency metadata to them. Repository source-file access is not
enabled. The console displays a color-coded gate, folded scrollable reasons,
and ranked findings grouped by traced direct dependency. Findings without a
known direct path remain in a separate manual-review group.
Each direct group shows its highest proposed upgrade and how many findings
have a proposal for that exact version; this does not prove complete coverage.
When no validated proposal exists, expanding a PyPI group looks up its latest
stable release and displays it as unverified, without an apply option. This
lookup sends the package name to PyPI; successful results are cached for an
hour. Lookup failures are shown in the group. The UI also displays evidence
source status and recorded cache freshness.
On Windows, Gemini uses the system trust store unless `SSL_CERT_FILE` specifies
an explicit CA bundle; certificate and hostname verification remain enabled.
Reports do not currently contain application reachability, installation diffs,
or application test logs; the UI labels those as unavailable.

For a proposal, preview the exact local manifest diff and explicitly approve it.
CrewAI invokes a one-shot local tool that applies only that preview; the model
receives generic instructions and status, not file contents, paths or proposal
details. Applying requires the configured Gemini model and API key. The tool
supports simple requirements files and PEP 621 or simple Poetry declarations
in `pyproject.toml`; ambiguous declarations, symlinks, and project manifests
with lockfiles are rejected. It rejects a manifest changed since preview and
does not update lockfiles or run installation or regression tests.

The console does not revalidate proposals or establish that a local manifest
is unchanged since the scan. Review the diff before approval. The UI has no
authentication and can modify local files as its
process user; run it only on a trusted machine, bound to `127.0.0.1`, and do
not expose it through a proxy or shared environment.
The decorative wordmark uses Orbitron under the SIL Open Font License;
the font and license are bundled with the application.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Evaluation completed with `PASS` or `WARN`. |
| `1` | Unexpected runtime error. |
| `2` | Invalid input, such as a missing repository path, unsupported ecosystem, malformed `--proposed` value, or a manifest outside the repository. |
| `3` | Evaluation decided `BLOCK`. |

### Current limitations

- **A documented fix is not verified installation compatibility.** Review the
  advisory and test the upgrade. Unsupported or ambiguous version ranges warn.
- **Incomplete evidence warns by default.** Set `strict_unknown_evidence: true`
  to block instead.
- **Local files are not an immutable snapshot.** Without `--commit`, keep the project
  unchanged during evaluation. The report's `commit_sha` is `null`.
- **`--proposed` does not accept or apply a fix.** The proposed version is validated
  but cannot change the gate decision or apply an upgrade.
- **Do not use the result as a security gate yet.** Treat `WARN` as "needs review",
  not as a pass.

### Python project and requirements files

When `pyproject.toml` is selected, the CLI resolves supported PEP 621 and simple
Poetry declarations against PyPI, including version ranges, requested extras,
environment markers, and transitive dependencies. Runtime, optional and
dependency-group declarations are resolved together; incompatible groups fail
explicitly. Scope is propagated from each direct dependency to its transitives.
No project file is changed and no lockfile is generated.

Auto-detection prefers `uv.lock`, then `poetry.lock`, then `requirements.txt`,
then `pyproject.toml`. Lockfile inventory remains limited to supported,
unambiguous graphs and rejects conditional edges and extras or markers in
project declarations. Select `--manifest pyproject.toml` to resolve declarations
instead of the lockfile; that result may differ from the locked installation.
Dynamic declarations, direct URLs, custom sources and unsupported uv or Poetry
configuration remain explicit errors.

The CLI resolves `requirements.txt` from PyPI, including transitive dependencies,
version ranges, extras, environment markers, `-r` includes and `-c` constraints.
An explicit `--manifest` can select another `.txt` or `.in` requirements file.
Includes must stay inside the project; commit mode reads them from that commit.
SHA-256 `--hash` options and `--require-hashes` are compared against the
selected distribution hashes advertised by PyPI; no artifact is downloaded or
verified. The public PyPI `--index-url` and `--pre` are supported. `--no-index`
and local wheelhouses are unsupported. Direct URLs, editable or VCS dependencies
and custom indexes are rejected explicitly rather than silently ignored.

Resolution defaults to the scanner's Python version. `--python-version` selects
another CPython version without installing it; specify the patch version because
omitting it assumes `.0`. Resolution still uses the scanner's operating system,
architecture and compatible platform tags. Run on the target platform (for
example in a Linux container for a Linux deployment). It does not inspect or
install the deployment environment. Unpinned versions, unpinned
transitive dependencies, and environment markers can resolve differently in a
deployment. These assumptions are logged as inventory warnings but do not
change the gate status or evidence completeness. A pass applies to the
resolved scan environment, not necessarily the installed deployment.

### Metadata and network limits

PyPI Simple JSON supplies distribution URLs, hashes and metadata digests. The
resolver downloads and SHA-256 verifies metadata sidecars, not distributions.
Missing, unverifiable or oversized metadata produces an error; it never assumes
the package has no dependencies. Source distributions are supported only when
suitable static sidecar metadata is available. Package names are sent
to PyPI and package names, ecosystems and versions to OSV. Project source is
not uploaded. The OSV cache is process-local and does not persist across runs.

### Accepting an individual risk

An optional `.riskignore` in the project root records explicitly accepted risks.
Accept a direct PyPI dependency by package and exact resolved version:

```yaml
risks:
  - package: "example:1.0"
    reason: "Temporary acceptance reviewed by the security team"
    expires: 2027-01-31
```

This accepts all findings in that direct dependency and the indirect dependencies
it brings in. A shared affected dependency is accepted only when every direct
dependency bringing it in is accepted. Package names are normalized; acceptances
stop applying when the resolved version changes. Without dependency graph
information, indirect findings are not accepted by package.

For a narrower acceptance, specify one finding instead:

```yaml
risks:
  - finding_id: "PyPI:example:1.0:GHSA-xxxx-xxxx-xxxx"
    reason: "Temporary mitigation reviewed by the security team"
    expires: 2027-01-31
```

Copy the exact `finding_id` from the JSON report. Specify exactly one of `package`
or `finding_id`. Each entry requires a nonempty
reason and an ISO date. The date remains valid through that UTC calendar day;
expired, malformed, missing, or duplicate entries fail the check. The matching
finding stays in the report, along with `accepted_risks`, its reason and expiry.
An accepted finding warns instead of blocking, but remains in the report.
Other findings and incomplete-evidence failures still affect the gate.
Unmatched entries have no effect.

In commit mode `.riskignore` is read from the selected commit; otherwise it is read
from the project directory. Protect `.riskignore` using branch rules and required
security-owner review (for example CODEOWNERS). Do not rely on an exception added
by an untrusted pull request without that independent review.

## 3. Run the tests

Run the full suite from the repository root:

```powershell
python -m pytest
```

Run one file or a subset of tests:

```powershell
python -m pytest tests\test_cli.py
python -m pytest tests\test_policy.py
python -m pytest -x -q
```

The pytest configuration (`testpaths`, options) is in
[pyproject.toml](../pyproject.toml). Tests use fixtures and fake providers; they
do not call live OSV, NVD, EPSS, KEV, CVE, or PyPI endpoints.

Test files by area:

| Area | Files |
|---|---|
| CLI | `test_cli.py`, `test_ci_integration.py` |
| CI gate evaluation | `test_ci.py` |
| GitHub composite action | `test_github_actions.py` |
| Dependency inventory | `test_inventory.py` |
| Requirements resolution | `test_requirements_resolution.py` |
| Intelligence providers | `test_osv.py`, `test_nvd.py`, `test_epss.py`, `test_kev.py`, `test_pypi_registry.py`, `test_intelligence_cache.py`, `test_intelligence_mcp.py` |
| Version validation and policy | `test_python_version_validation.py`, `test_policy.py`, `test_domain_models.py` |
| CrewAI and repository MCP | `test_crewai_workflow.py`, `test_crewai_tools.py`, `test_repository_mcp.py` |
| Settings and typing | `test_settings.py`, `test_adapter_typing.py`, `test_package.py` |

## 4. Static checks

Run the type checker and linter from the repository root. CI runs the same checks.

```sh
python -m mypy
python -m ruff check .
```

Mypy checks the ecosystem-neutral adapter protocols and their typed assignments.
