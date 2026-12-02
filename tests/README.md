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
                  [--proposed ENTRIES] [--policy-file PATH] [--wheelhouse PATH]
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
| `--wheelhouse` | no | Local directory of lockfile-matched wheels, relative to the current directory; disables PyPI wheel downloads. |
| `--python-version` | no | Target CPython version, `MAJOR.MINOR[.PATCH]`; defaults to the scanner interpreter. |
| `--json` | no | Emit JSON instead of human-readable text. |

`check` runs the same CI evaluation as the composite action. It reads the manifest
from the project directory, queries OSV, NVD, EPSS, and KEV through the local cache
(network access is needed on a cache miss), and applies the gate policy. It also
requests public CVE records for structured function locations, and may download
locked wheels from PyPI for static analysis.
Progress is written to standard error; the report, including `--json` output, is
written separately to standard output.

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

- **Reachability may be inconclusive.** PyCG reports possible static paths, not proof
  that code actually executes. Missing mappings or verified sources, dynamic code,
  unsupported analysis and unsuccessful graph construction produce unknown
  reachability and a warning. Other incomplete evidence blocks when
  `strict_unknown_evidence: true`; invalid relied-on candidates can also block.
- **Local files are not an immutable snapshot.** Without `--commit`, keep the project
  unchanged during evaluation. The report's `commit_sha` is `null`.
- **`--proposed` does not accept or apply a fix.** The proposed version is validated
  and treated as relied upon; acceptance requires a separate human decision.
- **Do not use the result as a security gate yet.** Treat `WARN` as "needs review",
  not as a pass.

### Requirements files

The CLI resolves `requirements.txt` from PyPI, including transitive dependencies,
version ranges, extras, environment markers, `-r` includes and `-c` constraints.
An explicit `--manifest` can select another `.txt` or `.in` requirements file.
Includes must stay inside the project; commit mode reads them from that commit.
SHA-256 `--hash` options and `--require-hashes` are enforced. The public PyPI
`--index-url`, `--pre`, and `--no-index` are supported; `--no-index` requires
`--wheelhouse`. Direct URLs, editable or VCS dependencies and custom indexes
are rejected explicitly rather than silently ignored.

Resolution defaults to the scanner's Python version. `--python-version` selects
another CPython version without installing it; specify the patch version because
omitting it assumes `.0`. Resolution still uses the scanner's operating system,
architecture and compatible platform tags. Run on the target platform (for
example in a Linux container for a Linux deployment). It does not inspect or
install the deployment environment. The installed scanner's parser still limits
which Python syntax PyCG can analyze; unsupported code remains unknown.
Unpinned versions, unpinned
transitive dependencies, and environment markers can resolve differently in a
deployment. The report marks inventory incomplete and warns when these
assumptions apply; strict policy may block on incomplete inventory.

### Vulnerable function locations

The CLI looks for Python function names in published structured CVE records. It
only accepts a fully qualified routine explicitly tied to the same PyPI package
and exact affected version. Many CVEs do not provide this level of detail.
When needed, add an optional `.riskoutpost.yml` to the project root:

```yaml
vulnerable_functions:
  - advisory: CVE-2025-1234
    package: example
    version: "1.0"
    function: example.module.vulnerable_function
    provenance: "Reviewed the upstream advisory and affected source"
```

Use the OSV advisory ID or one of its aliases, the exact dependency version,
the fully qualified Python function, and a review reference. Entries are validated;
invalid files fail the check. Automatic and reviewed locations can both contribute
positive evidence. A mapping does not attest that every vulnerable function is
known, so an absent path remains unknown. In commit mode this file is read from
the selected commit, not the working tree. Protect it with security-owner review;
untrusted changes can affect gate decisions.

The CLI scans conventionally production-scoped Python files and considers their
functions as possible starting points, including functions that are never called.
A discovered path can therefore block even if the application never executes it.
Conventional test paths and filenames, development paths (`scripts`, `tools`,
`examples`, `docs`, `benchmarks`, and `dev`/`development`), Git metadata,
virtual environments, caches, `build`, and `dist` are excluded. These are naming
heuristics: excluded paths can contain production code, so review the scope before
relying on a result. Dependency inventory still includes declared test or dev
dependencies when the manifest does not distinguish them from production.
Analysis is bounded and does not execute project code.

For each advisory, `library_usage` separately reports possible direct and
transitive call paths to verified Python source in the affected package, even
when no vulnerable-function mapping is available. These paths are evidence of possible
library usage, **not** that the vulnerable routine was reached; the vulnerability stays
unknown without a mapping. `observed` paths are possible static paths, not proof of
execution. An `unknown` usage result, missing paths, unresolved calls, unavailable
dependency sources and analysis limits never establish that the package is unused.
Usage analysis bounds PyCG's value sets and reports unparseable snapshot files;
unimported templates do not prevent partial usage evidence from other files.
Direct import references remain in `call_sites` for unknown vulnerability results.
Conventional `src` layouts are additionally assumed to put `src` on the import path;
colliding project paths cause an explicit unknown rather than being overwritten.
Source in native extensions and packages exceeding snapshot limits remains unknown.

For dependency source, `uv.lock` or `poetry.lock` must contain a SHA-256 hash
for one compatible wheel per analyzed package. Requirements-file scans instead
verify downloaded wheels against PyPI's SHA-256 metadata, and enforce any hashes
specified in the requirements. A supplied wheelhouse uses the selected local
wheel and enforces any declared hashes. Native extensions, source-only packages,
unsafe archives and unsupported source yield errors or unknown reachability.
Reading wheel metadata has separate limits from extracting source, so a large
wheel can resolve successfully while its source remains unavailable for analysis.
Wheel downloads and wheelhouse files are limited to 64 MiB each.
The selected wheel is compatible with the target Python and scanner platform; neither
PyPI metadata nor a lockfile hash proves which artifact a deployment installed.
Non-PyPI package sources are not yet supported.

Downloaded wheels are cached across runs under
`%LOCALAPPDATA%\RiskOutpost\wheels` on Windows, or
`${XDG_CACHE_HOME:-~/.cache}/riskoutpost/wheels` elsewhere. Each cached wheel is
verified against the selected lockfile SHA-256 before reuse. A corrupted cache
entry produces a warning naming the file; remove that file to download it again.
There is no automatic eviction, so the cache can be cleared when needed.
Extracted Python source lives in temporary directories removed after the run.
Supply `--wheelhouse PATH` to use your own locked wheels instead of the cache
and PyPI downloads. This option does not disable intelligence-provider requests.
Project source is not uploaded; package names and versions are sent to PyPI
on a cache miss, and public CVE identifiers are sent to the CVE API.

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
do not call live OSV, NVD, EPSS, KEV, CVE, or PyPI endpoints.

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
