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

The CLI evaluates one repository at one commit:

```text
riskoutpost check <repository> --commit <sha> [--ecosystem PyPI] [--manifest PATH]
                  [--proposed ENTRIES] [--policy-file PATH] [--json]
```

| Argument | Required | Description |
|---|---|---|
| `repository` | yes | Path to the project directory. |
| `--commit` | yes | Full commit SHA to evaluate. |
| `--ecosystem` | no | Ecosystem to check. Defaults to `PyPI`; it is the only supported value. |
| `--manifest` | no | Manifest to analyze. Defaults to auto-detection. |
| `--proposed` | no | Comma-separated `ecosystem:name:advisory_id:target_version` entries. |
| `--policy-file` | no | YAML or JSON policy file. |
| `--json` | no | Emit JSON instead of human-readable text. |

Examples, from the RiskOutpost environment, pointing at another project on disk:

```powershell
# Evaluate the current HEAD of a local project
$sha = git -C C:\dev\my-project rev-parse HEAD
riskoutpost check C:\dev\my-project --commit $sha

# JSON output, with a proposed upgrade
riskoutpost check C:\dev\my-project --commit $sha --json `
  --proposed "PyPI:requests:GHSA-xxxx-xxxx-xxxx:2.32.4"
```

```sh
sha=$(git -C ~/src/my-project rev-parse HEAD)
riskoutpost check ~/src/my-project --commit "$sha" --json
```

Run `riskoutpost --help` or `riskoutpost check --help` for the full option list.
If the `riskoutpost` command is not found, activate the virtual environment or run
`python -m riskoutpost.cli check ...` instead.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Evaluation completed (`PASS` or `WARN`). |
| `1` | Unexpected runtime error. |
| `2` | Invalid input, such as a missing repository path, unsupported ecosystem, or malformed `--proposed` value. |

> **Current limitation:** `check` validates its arguments but does not yet run
> dependency analysis. After validation it always reports `PASS`. Do not use its
> result as a security gate until the evaluation is implemented.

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
