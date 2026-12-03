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

### Local configuration (optional)

Settings are read from `RISKOUTPOST_`-prefixed environment variables and from a
`.env` file in the current working directory. To create a local file from the
template:

```powershell
Copy-Item example.env .env
```

Process environment variables take precedence over `.env`. The `.env` file is
git-ignored; never commit tokens. The full list of settings is in the
[main README](../README.md#configuration).

## 2. Run the CLI against a local project

By default the CLI evaluates the current files in a project directory; Git is not
required. Relative paths are resolved from the current working directory. To evaluate
a Git commit instead, provide `--commit` and the Git checkout root.

```text
riskoutpost check <repository> [--commit SHA] [--ecosystem PyPI] [--manifest PATH]
                  [--proposed ENTRIES] [--policy-file PATH]
                  [--python-version VERSION] [--json]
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

`check` runs the same CI evaluation as the composite action. It resolves
requirements using PyPI metadata and queries OSV for each dependency. It does
not download wheels or scan application source. Provider and inventory failures
are explicit; incomplete evidence cannot produce a clean pass.
Progress is written to standard error; the report, including `--json` output, is
written separately to standard output.

JSON reports use schema version `3.0`. `decision.dependencies` contains one group
per ecosystem, dependency name and version; each group has a `dependency` and
its `findings` array. Findings retain their IDs and advisory details, while
dependency details appear once per group. An empty array means no findings.
Each dependency's `proposed_fix_version` is the latest documented boundary
supported by every advisory with an interpretable fix, or `null` when no common
boundary can be established. `proposed_fix_covers_all_findings` is false when
any advisory lacks an interpretable fix or no version is proposed. A partial
proposal does not resolve every finding. It is not checked for registry
availability, dependency constraints, compatibility, or installation; review
and test before upgrading.
`latest_available_version` is the newest stable PyPI release with a non-yanked
distribution, regardless of platform or project constraints. Pre-releases and
development releases are excluded. It is not necessarily a fix. A failed
lookup or absence of stable releases yields `null` and a stderr message without
changing the gate decision. The CLI queries PyPI once per affected package.
For each affected dependency, `dependency_paths` gives one shortest path from
each direct project dependency. For indirect findings, the scanner tests the
latest available direct upgrade by re-resolving project declarations without
changing project files. For lockfiles, it resolves supported declarations from
`pyproject.toml`; this is not a lockfile regeneration.
`direct_dependency_name` identifies the project dependency to upgrade.
`direct_dependency_proposed_fix_version` is set only when that resolution
removes the indirect dependency or addresses all its interpretable fixes.
`resolved_dependency_version` gives the resulting indirect version, or `null`
if the dependency is removed or no upgrade was verified. For a direct finding,
the path's proposal is the documented fix, not a simulated upgrade, and the
resolved version is `null`. `covers_all_findings` is false when a retained
dependency has any finding with no interpretable fix. A null proposal means the
latest candidate could not be verified; older candidates are not tested.
Hash-checked requirements cannot be simulated. Re-resolution does not verify
deployment compatibility or check the upgraded graph for new vulnerabilities.
Lockfile simulations reject uv resolution options and Poetry package sources
that cannot be modeled.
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

### Requirements files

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

An optional `.riskignore` in the project root records explicitly accepted findings:

```yaml
risks:
  - finding_id: "PyPI:example:1.0:GHSA-xxxx-xxxx-xxxx"
    reason: "Temporary mitigation reviewed by the security team"
    expires: 2027-01-31
```

Copy the exact `finding_id` from the JSON report. Each entry requires a nonempty
reason and an ISO date. The date remains valid through that UTC calendar day;
expired, malformed, missing, or duplicate entries fail the check. The matching
finding stays in the report, along with `accepted_risks`, its reason and expiry.
The acceptance does not downgrade or suppress a vulnerability decision or
incomplete-evidence failures. Unmatched entries have no effect.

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
