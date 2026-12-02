# RiskOutpost

**Assess dependency risk before it reaches production.**

RiskOutpost is a defensive dependency-triage project that combines vulnerability
intelligence, repository reachability analysis, and deterministic remediation
policy for CI and asynchronous triage.

The project is under active development. See [the proposal](docs/project-proposal.md)
and [the architecture](docs/architecture.md) for intended behavior and scope.

## Development

Setup, running the CLI, and testing are documented in
[tests/README.md](tests/README.md).

## Configuration

Settings are validated from `RISKOUTPOST_`-prefixed environment variables and a
`.env` file in the working directory. See [tests/README.md](tests/README.md#1-set-up-the-environment)
for creating a local `.env` file.

Process environment variables take precedence over values in `.env`, so CI and
secret managers can inject credentials without writing them to disk. The `.env`
file is git-ignored; never commit tokens or put them in prompts or logs.
For Gemini, put your key in `RISKOUTPOST_GEMINI_API_KEY` and select a model
with `RISKOUTPOST_GEMINI_MODEL`. Setting them alone does not start Gemini or
transmit data.

The name's availability check was preliminary and is not trademark clearance.

| Setting | Default | Description |
|---|---:|---|
| `RISKOUTPOST_EPSS_THRESHOLD` | `0.1` | Initial cohort threshold; tune per repository policy. |
| `RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE` | `false` | Block on incomplete non-reachability evidence when true; unknown reachability remains a warning. |
| `RISKOUTPOST_MAJOR_VERSION_POLICY` | `warn` | Action for major-version changes: `warn` or `block`. |
| `RISKOUTPOST_TEST_FAILURE_POLICY` | `block` | Action when regression tests fail: `warn` or `block`. |
| `RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS` | `10` | Per-request timeout, from greater than 0 through 120 seconds. |
| `RISKOUTPOST_CACHE_TTL_SECONDS` | `3600` | Evidence cache lifetime, from 0 through 86400 seconds. |
| `RISKOUTPOST_TEST_TIMEOUT_SECONDS` | `600` | Candidate test limit, from 1 through 3600 seconds. |
| `RISKOUTPOST_NVD_API_KEY` | unset | Optional NVD API credential. |
| `RISKOUTPOST_GITHUB_TOKEN` | unset | Optional GitHub integration credential. |
| `RISKOUTPOST_GEMINI_API_KEY` | unset | Optional Gemini credential; not used until agent orchestration is connected. |
| `RISKOUTPOST_GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model name for future agent orchestration. |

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
using PyPI wheel metadata; see the [CLI guide](tests/README.md#requirements-files).
The Python-specific implementation is in `riskoutpost.analysis.python_inventory`.

The inventory is conservative: environment markers, requested extras, non-PyPI
sources, included requirements, multiple locked versions, and unsupported
lockfile declarations raise `InventoryError` instead of silently omitting
dependencies. Lockfile results represent declared groups, not a particular
installed environment; a package used by multiple scopes is assigned its most
production-relevant scope.

## Python reachability analysis

The CLI prepares a temporary snapshot of conventionally production-scoped Python
source for PyCG analysis, excluding test, development and environment paths.
It uses vulnerable-function locations from structured CVE records when sufficiently
specific, or an optional reviewed project mapping. Dependency wheels must match
SHA-256 hashes in the selected lockfile or PyPI's release metadata. Missing or
unsupported evidence is reported as unknown. See the [CLI guide](tests/README.md#vulnerable-function-locations)
for configuration, source handling, and limitations.

`riskoutpost.analysis.python_call_graph.PythonCallGraphAnalyzer` implements the
`ReachabilityAnalyzer` contract using the pinned PyCG 1.0.0 Python engine.
Provide a `TrustedPythonSnapshot` when constructing it. A trusted launcher must
prepare an immutable, read-only source tree containing the application source
at the authorized commit and the exact resolved package versions. The launcher
must verify the source and version identities, list the resolved `packages` as
`(distribution_name, version)` pairs, declare Python `entry_points` and their
runtime/test/development scopes, and provide reviewed `VulnerableSymbol`
records for the advisory and package version, including mapping provenance.
The analyzer checks the repository and commit against the snapshot binding, but
does **not** authenticate the launcher, verify the supplied source identities,
or derive vulnerable functions from OSV. Never allow an agent to invent or
modify these inputs. Use an isolated, resource-limited analysis environment;
the analyzer bounds source size, subprocess time and output but does not impose
an operating-system memory limit.

The analyzer returns an ordered, static **possible** call path to a reviewed
vulnerable function, including its definition location. A path is not proof of
runtime execution. If multiple declared scopes have paths, it reports one path,
preferring runtime, then test, then development. For a negative result, the
launcher must additionally attest complete vulnerable-location coverage using
`complete_advisory_mappings` tuples of `(advisory_id, distribution_name, version)`.
`not_found_in_scope` is available only for an intentionally narrow, complete
closed-world subset: flat `.py` modules, snapshot-local imports, parameterless
functions, and direct calls without arguments, under a clean interpreter with
no custom import hooks. All relevant entry points must be declared. Dynamic
imports, unresolved calls, incomplete mappings, unsupported source, failed
analysis, and other cases that cannot establish a path or complete proof return
`unknown`; an empty PyCG graph alone never proves absence. This is not yet
connected to CrewAI or run orchestration.

A trusted launcher can call
`anyio.run(riskoutpost.analysis.mcp_server.serve, snapshot)` to expose only
`analyze_python_reachability` over local stdio. Clients supply a dependency
and advisory; they cannot override the snapshot, repository, commit, entry
points or reviewed mappings. Stdio does not authenticate clients, so the
launcher must authorize them. MCP arguments are limited to 64 KiB after
serialization; the transport may buffer inputs first. Source content and
tool results are untrusted data.

`riskoutpost.crewai_tools.ScopedMCPTools` adapts initialized intelligence,
repository and reachability MCP sessions to CrewAI tools. The trusted launcher
must create the sessions on the supplied AnyIO blocking portal, authorize and
verify the servers, and bind repository access and the analysis snapshot to
the same commit. The adapter verifies the advertised tool sets, limits calls,
input, output and time, and validates returned evidence. The transport may
buffer a response before the size check. Repository inspection tools are
**excluded by default**; a trusted launcher must explicitly set
`include_repository_content=True` to expose them. An external model may
receive exposed tool results, including repository code if those tools are
enabled; reachability results can still contain paths and symbol names. Check
provider retention and tracing configuration before using external services.
The workflow requires initialized, scoped sessions supplied by a trusted
launcher; no production launcher is included.

`riskoutpost.crewai_workflow.investigate` runs dependency, reachability and risk
investigators followed by a coordinating agent. The coordinator recommends
`PASS`, `WARN` or `BLOCK` with a rationale and optional candidate versions.
Its output is untrusted; separately recorded evidence shows calls that were
available, failed, omitted or inconclusive. The host must provide additional
required calls and apply validation and policy. `create_gemini_llm(get_settings())` configures Gemini
without calling it; an actual investigation sends prompts and exposed tool
results to Google. Repository inspection remains opt-in as described above.
Disable CrewAI telemetry before starting the process if not wanted (for
example, set `CREWAI_DISABLE_TELEMETRY=true` in the process environment);
workflow tracing and crew sharing are disabled. The Gemini endpoint and
real-repository coverage have not been tested.

`riskoutpost.ci.evaluate_ci` validates suggested versions and applies deterministic
policy to the tracked evidence from `CrewAICIEvidenceWorkflow`. The coordinator
can recommend a stricter decision but cannot relax the Python policy; the result
includes the recommendation, rationale and guardrail status. Suggested candidates
are not accepted or applied, and invalid or unverifiable candidates cannot clear
the gate. Conflicting caller and agent proposals are rejected. The launcher must bind
the inventory snapshot and MCP servers to the same authorized repository and
commit. Provider source records include each required lookup's status, original
retrieval time, cache-hit flag and age at evaluation; a provider is unavailable
if any required lookup is omitted, fails, is inconclusive, or is stale.
Inventory and reachability timestamps are local observation times. A proposed
remediation is accepted only when the caller
attests acceptance and its version validates; validation does not apply changes.
The `riskoutpost check` CLI evaluates a local directory, without requiring Git;
an optional commit selects committed files instead.
It blocks on an evidenced possible path to a vulnerable function and warns when
reachability is unknown. Strict handling of other incomplete evidence or an
invalid relied-on candidate can still produce `BLOCK`; see
[tests/README.md](tests/README.md#current-limitations).

The earlier `riskoutpost.analysis.python_reachability.PythonReachabilityAnalyzer`
only scans committed repository files for heuristic import/call references; it
retains those references but returns `unknown` for vulnerability reachability.

## OSV advisory intelligence

`riskoutpost.intelligence.osv.query_advisories(dependency)` queries OSV.dev for
one normalized dependency, sending its name, ecosystem, and version to OSV.dev
using the configured provider timeout. Results retain
advisory identifiers, aliases, matching package versions and ordered range events,
references, and retrieval provenance. Fixed boundaries are evidence, not proof that
a candidate version is safe; Git commit boundaries are not package versions.
Empty results mean no advisories were returned; unavailable, incomplete, or
malformed responses raise `OSVError` instead.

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

`riskoutpost.domain.policy.evaluate_gate` evaluates validated findings and
explicit remediation and regression facts without agent involvement. It blocks
every reachable vulnerability, with additional reasons for KEV findings or EPSS
scores strictly above the configured threshold, warns for verified non-reachability,
and applies configurable actions for incomplete non-reachability evidence,
major upgrades and failed tests. Unknown reachability remains a warning. The caller must independently
track required sources and provide `evidence_complete`, verified fix availability,
accepted remediation, major-version changes and regression status. An accepted
remediation requires a validated candidate; `not_required` regression and
false major-version flags are caller assertions, not checks performed by policy.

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
explanations, requires a matching record for each package and CVE lookup, and
rechecks age at evaluation. Entries at or beyond their TTL are
incomplete; when caching is disabled, freshly fetched evidence has a one-hour
maximum age within the run. KEV catalog release age is also rechecked at
evaluation, independently of cache age.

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
