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
                  [--proposed ENTRIES] [--policy-file PATH] [--json]
```

| Argument | Required | Description |
|---|---|---|
| `repository` | yes | Absolute or relative path to the project directory. |
| `--commit` | no | Full Git SHA; inventory and scan files from this commit instead of the current directory. |
| `--ecosystem` | no | Ecosystem to check. Defaults to `PyPI`; it is the only supported value. |
| `--manifest` | no | Manifest to analyze. Defaults to auto-detection. |
| `--proposed` | no | Comma-separated `ecosystem:name:advisory_id:target_version` entries. |
| `--policy-file` | no | JSON or YAML mapping of policy settings; overrides environment defaults. |
| `--json` | no | Emit JSON instead of human-readable text. |

`check` runs the same CI evaluation as the composite action. It reads the manifest
from the project directory, queries OSV, NVD, EPSS, and KEV through the local cache
(network access is needed on a cache miss), and applies the gate policy.

Examples, from the RiskOutpost environment, pointing at another project on disk:

```powershell
# Evaluate the current files of a local project
riskoutpost check C:\dev\my-project
riskoutpost check ..\my-project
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

- **Reachability is inconclusive.** `check` scans local Python references, but does not
  connect the call-graph analyzer or prove vulnerable-function reachability. Unknown
  evidence normally warns; with `strict_unknown_evidence: true` it blocks. Invalid
  relied-on candidate versions can also block.
- **Local files are not an immutable snapshot.** Without `--commit`, keep the project
  unchanged during evaluation. The report's `commit_sha` is `null`.
- **`--proposed` does not accept or apply a fix.** The proposed version is validated
  and treated as relied upon; acceptance requires a separate human decision.
- **Do not use the result as a security gate yet.** Treat `WARN` as "needs review",
  not as a pass.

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
The acceptance downgrades that finding's vulnerability decision to WARN; it does
not suppress other findings, invalid candidate fixes, provider errors, or strict
global incomplete-evidence failures. Unmatched entries have no effect.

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
python -m pytest tests\test_policy.py -k reachable
python -m pytest -x -q
```

The pytest configuration (`testpaths`, options) is in
[pyproject.toml](../pyproject.toml). Tests use fixtures and fake providers; they
do not call live OSV, NVD, EPSS, KEV, or PyPI endpoints.

Test files by area:

| Area | Files |
|---|---|
| CLI | `test_cli.py`, `test_ci_integration.py` |
| CI gate evaluation | `test_ci.py` |
| GitHub composite action | `test_github_actions.py` |
| Dependency inventory | `test_inventory.py` |
| Reachability | `test_python_call_graph.py`, `test_python_reachability.py` |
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
