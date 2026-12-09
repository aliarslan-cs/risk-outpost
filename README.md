# RiskOutpost

**Assess dependency risk before it reaches production.**

RiskOutpost uses CrewAI to investigate dependency vulnerabilities and propose
remediation, with independently tracked evidence and deterministic CI policy.

The project is under active development. See [the proposal](docs/project-proposal.md)
and [the architecture](docs/architecture.md) for intended behavior and scope.

## Development

Setup, running the CLI, and testing are documented in
[tests/README.md](tests/README.md).

## Triage console

After installing the project, start the local review UI:

```powershell
python -m streamlit run src\riskoutpost\triage_console.py --server.address 127.0.0.1
```

Select a local folder to scan and review the findings and proposals.
See the [console guide](tests/README.md#triage-console) for approval, safety
limits, and supported files. This demo has no authentication; do not expose it
to other users or networks.

## Configuration

Settings are validated from `RISKOUTPOST_`-prefixed environment variables and a
`.env` file in the working directory. See [tests/README.md](tests/README.md#1-set-up-the-environment)
for creating a local `.env` file.

Process environment variables take precedence over values in `.env`, so CI and
secret managers can inject credentials without writing them to disk. The `.env`
file is git-ignored; never commit tokens or put them in prompts or logs.
For the default AI-powered CLI, put your Gemini key in
`RISKOUTPOST_GEMINI_API_KEY` and select a model with `RISKOUTPOST_GEMINI_MODEL`.
CrewAI uses the native Gemini provider to preserve signed tool-call history.
Setting them alone does not start Gemini or transmit data. Use `--no-ai` for
the deterministic scanner without a model.

The name's availability check was preliminary and is not trademark clearance.

| Setting | Default | Description |
|---|---:|---|
| `RISKOUTPOST_EPSS_THRESHOLD` | `0.1` | Legacy setting; does not affect the dependency gate. |
| `RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE` | `false` | Block when required evidence is incomplete; otherwise warn. |
| `RISKOUTPOST_MAJOR_VERSION_POLICY` | `warn` | Legacy setting; does not affect the dependency gate. |
| `RISKOUTPOST_TEST_FAILURE_POLICY` | `block` | Legacy setting; does not affect the dependency gate. |
| `RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS` | `10` | Per-request timeout, from greater than 0 through 120 seconds. |
| `RISKOUTPOST_CACHE_TTL_SECONDS` | `3600` | Evidence cache lifetime, from 0 through 86400 seconds. |
| `RISKOUTPOST_TEST_TIMEOUT_SECONDS` | `600` | Candidate test limit, from 1 through 3600 seconds. |
| `RISKOUTPOST_NVD_API_KEY` | unset | Optional NVD API credential. |
| `RISKOUTPOST_GITHUB_TOKEN` | unset | Optional GitHub integration credential. |
| `RISKOUTPOST_GEMINI_API_KEY` | unset | Gemini credential, required for AI-powered checks. |
| `RISKOUTPOST_GEMINI_MODEL` | `gemini-3.5-flash-lite` | Gemini model name for CrewAI. |

## Dependency inventory

`riskoutpost.analysis.inventory.inventory_dependencies(path, ecosystem="PyPI")`
selects the PyPI inventory adapter. The ecosystem argument defaults to `PyPI`
for compatibility; unsupported ecosystem names raise
`UnsupportedEcosystemError`. Each call selects one ecosystem. The PyPI adapter accepts a
`pyproject.toml`, `requirements.txt`, `uv.lock`, or `poetry.lock` path. Lockfiles
use the adjacent `pyproject.toml` to identify direct dependencies and traverse
their dependency graph. Standalone manifests must use exact `==` pins; they
cannot identify transitive dependencies. Requirements-file entries are treated
as direct with unknown scope because that format does not encode either fact.
The CLI additionally resolves requirements and their transitive dependencies
using PyPI distribution metadata sidecars; see the [CLI guide](tests/README.md#requirements-files).
The Python-specific implementation is in `riskoutpost.analysis.python_inventory`.

The inventory is conservative: environment markers, requested extras, non-PyPI
sources, included requirements, multiple locked versions, and unsupported
lockfile declarations raise `InventoryError` instead of silently omitting
dependencies. Lockfile results represent declared groups, not a particular
installed environment; a package used by multiple scopes is assigned its most
production-relevant scope.

## Dependency gate

By default, CrewAI investigates the inventory with OSV and other intelligence
tools and proposes fixes. Its recommendation is shown in the report; suggested
versions are independently validated. Missing agent tool calls remain incomplete.
The deterministic gate is authoritative. A finding with an applicable
newer documented fix blocks; a finding without a known fix warns. No findings
pass only when required inventory and advisory evidence is complete. Strict
unknown-evidence policy blocks on incomplete evidence; otherwise it warns.
An active risk acceptance makes its matching finding warn rather than block;
other findings and incomplete evidence remain enforceable. Proposed versions
and agent recommendations cannot change the gate decision.

Requirements resolution reads verified PyPI metadata sidecars, not wheels or
application source. Missing or unverifiable metadata, or dynamic dependency
metadata in a source distribution, is an error.
Resolution uses the selected Python version and scanner platform, so its result
may differ from a deployed environment. A documented fix does not prove that
it is compatible or installed. See the [CLI guide](tests/README.md).

## OSV advisory intelligence

`riskoutpost.intelligence.osv.query_advisories(dependency)` queries OSV.dev for
one normalized dependency, sending its name, ecosystem, and version to OSV.dev
using the configured provider timeout. Results retain
advisory identifiers, aliases, matching package versions and ordered range events,
references, and retrieval provenance. Fixed boundaries are evidence, not proof that
a candidate version is safe; Git commit boundaries are not package versions.
Empty results mean no advisories were returned; unavailable, incomplete, or
malformed responses raise `OSVError` instead.
Transient OSV request failures are retried up to twice per page with short
backoff. A `Retry-After` delay over 10 seconds is not retried; permanent HTTP
errors, TLS errors, and malformed responses are not retried. Each attempt uses
the configured provider timeout, and exhausted retries still produce incomplete
evidence rather than a clean result.

## NVD CVSS intelligence

`riskoutpost.intelligence.nvd.get_cvss(cve_id)` retrieves CVSS metrics with their
sources and retrieval provenance. A result distinguishes an absent CVE from a
match without CVSS data. Provider errors raise `NVDError`; rate limits raise
`NVDRateLimitError` and are not retried automatically. The configured optional
NVD API key is sent only in the request header.

## FIRST EPSS intelligence

`riskoutpost.intelligence.epss.get_score(cve_id)` returns a score, percentile,
score date, and retrieval provenance, or an explicit missing-score result.
Malformed or unavailable responses raise `EPSSError`.

## CISA KEV intelligence

`riskoutpost.intelligence.kev.get_kev(cve_id)` retrieves and validates the full
CISA catalog, returning a match or non-match with catalog version, release time
and retrieval provenance. Catalogs released more than 30 days ago are rejected
by default; callers can override `max_catalog_age` with a `timedelta`. Release
age is a conservative freshness check, not proof the feed is up to date.
Invalid, stale or unavailable catalogs raise `KEVError`.

## PyPI registry lookup

`riskoutpost.intelligence.pypi.PyPIRegistry` implements the `PackageRegistry`
contract and can be called without MCP or CrewAI. `get_project(name)` returns
the normalized project name, existence, releases and retrieval provenance.
Each release is marked available only when PyPI lists at least one non-yanked
distribution file; this does not establish compatibility with a given platform.
`check_version(dependency, version)` checks whether a release exists using
PEP 440 comparison, including yanked or fileless releases; callers must check
availability separately before treating it as installable. Invalid inputs
raise `ValueError`; invalid, unavailable or oversized responses raise
`PyPIError`. Responses are limited to 16 MiB and use the provider timeout.

## Candidate version validation

`riskoutpost.analysis.python_version_validation.PyPICandidateVersionValidator`
implements `CandidateVersionValidator` with an injected registry. It checks
release existence (including yanked or fileless releases), PEP 440 upgrade
ordering, and structured PyPI ecosystem advisory ranges and explicit affected
versions. A valid advisory result requires a fixed interval; unsupported,
ambiguous or incomplete evidence is `unknown`. A `limit` does not prove safety
beyond that boundary. The caller must supply advisory evidence for the
dependency being checked. Release existence does not guarantee installability.

## Deterministic gate policy

`riskoutpost.domain.policy.evaluate_gate` applies the documented-fix policy
independently of agents. Unsupported or ambiguous advisory ranges are reported
as limitations rather than treated as confirmed fixes. See
[architecture](docs/architecture.md) for the evidence and trust boundaries.

## Intelligence cache

`riskoutpost.intelligence.cache.IntelligenceCache` offers cached versions of
the four provider lookups. Each instance keeps up to 1,024 successful results
per provider in memory; create and reuse an instance to share its entries.
The configured TTL defaults to 60 minutes; zero disables caching. Results
include retrieval time, cache age in seconds, and a cache-hit flag. Provider
errors propagate unchanged, are not cached, and never return expired evidence.
CISA catalog release freshness is also checked on cache hits. Cache contents do
not persist across processes. The intelligence MCP server reuses one cache per
process. CI reports lookup status and cache metadata independently of agent
explanations, requires a matching OSV record for each package, and
rechecks age at evaluation. Entries at or beyond their TTL are
incomplete; when caching is disabled, freshly fetched evidence has a one-hour
maximum age within the run.

## Intelligence MCP server

The MCP server exposes only OSV, NVD, FIRST EPSS and CISA KEV lookups over
local stdio:

```powershell
python -m riskoutpost.intelligence.mcp_server
```

Configure an MCP client to launch that command using the project environment.
For example, use the following server entry, replacing `python` with the
environment's interpreter path when necessary:

```json
{
  "command": "python",
  "args": ["-m", "riskoutpost.intelligence.mcp_server"]
}
```

It exposes `query_osv` (with a `dependency` object), `get_nvd_cvss`,
`get_epss_score`, and `get_kev_status` (each with a `cve_id`). Results retain
provider evidence and provenance; an empty or missing result is distinct from
an MCP tool error, which means evidence is unavailable. The server attaches cache
metadata to the MCP result metadata without changing structured provider outputs.
CI aggregates required lookup statuses and errors. `query_osv` accepts the dependency fields `name`,
`ecosystem`, `version`, `is_direct`, and optional `scope`.

The NVD key stays in server-side configuration and is not a tool argument.
Only launch the server for trusted clients: stdio provides process-local access,
not independent user authentication. The server exposes no HTTP transport,
repository access, arbitrary URLs, or shell tools. OSV requests disclose package
names, ecosystems and versions to OSV; CVE lookups disclose CVE IDs to their
respective providers.

## Repository MCP server

The scoped repository server exposes `read_local_file`, `list_local_directory`,
`read_remote_path`, and `get_remote_commit` over stdio. A trusted launcher must
authorize the caller, repository, checkout and full commit SHA before starting
one server per scope. Stdio is not user authentication. Do not let agents
choose launch arguments or access the upstream server or credential.

Install the official [GitHub MCP server](https://github.com/github/github-mcp-server)
v2.3.0 from its verified release, and supply its absolute executable path.
For the Windows x64 release archive, the SHA-256 is
`15b658171f82622975f9d72037c7ad1ce8a5124cd1d516925c19c908a5b646d8`;
the extracted executable's SHA-256 is
`69f1ad367f0404e6e193520b18821f49e7d6eb4a3dfad8288cc6b12ca826a3e4`.
The operator must verify the executable before launch; capability checks do not
establish binary authenticity. Supply a short-lived, repository-scoped GitHub
read token in server-side `RISKOUTPOST_GITHUB_TOKEN`, not in agent tool inputs.

```powershell
python -m riskoutpost.repository.mcp_server --root C:\path\to\checkout `
  --owner OWNER --repository REPOSITORY --commit FULL_LOWERCASE_COMMIT_SHA `
  --github-mcp-server C:\path\to\github-mcp-server.exe
```

The checkout must be the Git root at the authorized commit. Local operations
read committed Git objects, not uncommitted or untracked workspace files, and
do not follow symlinks or submodules. Remote operations pass the fixed
repository and SHA to a private upstream process with read-only mode and only
two tools enabled; its resources and other tools are not exposed. Remote file
contents are embedded MCP resources inside the returned `content` field; directory
results are JSON text. Missing paths, binary content, resource links, potentially
truncated GitHub listings (1,000 entries), failures and oversized results are
errors. Results are limited to 1 MiB after serialization, and each Git or
GitHub lookup has a 15-second timeout. The upstream process and MCP client may
buffer responses before this limit is checked; use process-level resource limits
for untrusted or large repositories. GitHub API calls disclose the repository,
commit and requested paths to GitHub. Repository data and tool output are
untrusted. Use a Git version supporting `GIT_NO_LAZY_FETCH` and isolate the
checkout and Git metadata in a read-only environment. CrewAI connection and
service-level authorization are future work.
