# MCP and tool research for the cohort MVP

> Historical research: reachability analysis has been removed. See the
> [current architecture](./architecture.md).

Research date: 2026-11-27. These are selection recommendations, not approvals or
claims that servers have been installed, security-audited, or tested with CrewAI.
Descriptions below are based on registry metadata and provider or maintainer
documentation. Pin and review any selected version before execution.

## Search coverage and limitations

- Searched the [official MCP Registry](https://registry.modelcontextprotocol.io/)
  for OSV, NVD, EPSS, CISA, PyPI, GitHub, filesystem, and reachability. Its
  latest-version search returns name/description substring matches, not a
  complete capability or security assessment.
- Searched the [GitHub MCP Registry](https://github.com/mcp) for those terms.
  The GitHub server appeared in the GitHub search; searches for the intelligence
  sources and reachability returned no results. This does not prove no suitable
  server exists.
- Inspected the visible [Smithery catalog](https://smithery.ai/servers): its
  GitHub toolkit is a possible repository-access alternative, but no relevant
  intelligence or reachability candidate was evident in the visible listings.
  The registry's filtered queries returned HTTP 500 and a later catalog API
  request returned 403, so results could not be exhaustively verified. The site
  announces its MCP proxy and managed identity shutdown; recheck current
  availability and terms before relying on it. The toolkit's license,
  maintenance, repository/commit scoping and credential handling remain
  unverified; it is not recommended without further review.
- Read the linked server documentation and official provider and CrewAI docs.
  The GitHub repository search API also rate-limited some queries. This research
  does not establish licensing compliance, maintenance quality, or safety.

## Recommendations

External MCP choices below are **conditional candidates**, not approved
dependencies. The subsequent MVP decision is to expose the four independent
OSV, NVD, EPSS, and KEV Python tools through one thin RiskOutpost MCP server.
Python workflows can call those tools directly without CrewAI or MCP; the server
must preserve their validated evidence and errors without duplicating logic.
The repository implementation subsequently selected a scoped local Git reader
and private GitHub MCP v2.3.0 subprocess; see the
[setup and trust boundaries](../README.md#repository-mcp-server). Private and
forked GitHub access still require integration validation.

| Capability | Candidate and documented scope | MVP recommendation and gaps |
|---|---|---|
| Dependency inventory | Existing `riskoutpost.analysis.inventory` selects the PyPI adapter; supported manifests and lockfiles are described in the [README](../README.md#dependency-inventory). | Wrap the existing inventory as a CrewAI tool. Bind the input to the authorized checkout, preserve its explicit errors and scope limitations, and do not send repository files to an external server. |
| OSV | The existing `riskoutpost.intelligence.osv` returns typed evidence. The [Stacklok OSV server](https://github.com/StacklokLabs/osv-mcp) supports single, batch, commit and advisory queries; see the evaluation below. The [cyanheads OSV server](https://github.com/cyanheads/osv-advisory-mcp-server) documents package, batch, commit and advisory queries, including pagination/truncation indicators. | Expose the existing adapter through the RiskOutpost intelligence MCP server. Retain OSV IDs, aliases, range events and provenance. Queries disclose package names, ecosystems and versions to OSV; no source files are required. |
| NVD | [cyanheads NVD](https://github.com/cyanheads/nist-nvd-mcp-server) documents CVE lookup with CVSS, pagination, missing IDs and rate limits. The [NVD API](https://nvd.nist.gov/developers/vulnerabilities) is the authoritative source. | Prefer a typed NVD API tool with source and retrieval time; handle pagination, absent records, throttling and failures. The optional NVD key belongs in process/secret configuration, never the prompt. Evaluate the MCP candidate if its output and failure semantics meet the contract. |
| FIRST EPSS | [cyanheads EPSS](https://github.com/cyanheads/first-epss-mcp-server) documents scores, percentiles, dates, missing CVEs and bounded continuation. [FIRST's API](https://api.first.org/epss/) provides the source data. | Prefer a typed FIRST API tool. Preserve score date separately from retrieval time; report missing, truncated or unavailable results explicitly. No repository access or provider key is needed for the public lookup. |
| CISA KEV | [cyanheads CISA](https://github.com/cyanheads/cisa-cybersecurity-mcp-server) documents batched KEV checks, cached catalog metadata and explicit unavailable/unprocessed results. [CISA's catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) links the JSON feed and schema. | Prefer a typed, validated CISA JSON-feed tool with catalog version, retrieval time and freshness status. A non-match is meaningful only against a successfully retrieved, acceptably fresh complete catalog. Evaluate the MCP candidate's cache freshness and continuation before use. |
| PyPI versions | [Pipeworx PyPI](https://github.com/pipeworx-io/mcp-pypi) documents package/version and release-list tools; its local stdio bridge still calls its hosted gateway. [PyPI's JSON API](https://docs.pypi.org/api/json/) provides direct package and release metadata. | Prefer a direct typed PyPI lookup implementing `PackageRegistry`, independently callable by deterministic version validation. Distinguish missing versions from provider failures, and define treatment of yanked or unavailable files. Avoid the gateway unless its additional data sharing is approved. |
| Remote GitHub repository and commit | The [GitHub MCP server](https://github.com/github/github-mcp-server) documents repository/file/commit access, tool allowlists and [read-only mode](https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md#read-only-mode). It also offers write operations in other configurations. | Evaluate the official server in read-only mode with only required tools and a short-lived repository-scoped read credential. Enforce the authorized repository and exact commit independently in a wrapper; read-only mode and tool filtering alone do not enforce that boundary. Test private/fork access, omitted refs, traversal and write denial before use. |
| Local Git and workspace | The [MCP filesystem server](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) documents read-only mode, allowed directories and root confinement. The [archived Git server](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/git) includes both read and write operations. | Evaluate a pinned filesystem server with `--read-only` and `--confine-roots`, limited to a disposable authorized checkout at the requested commit. Enforce OS-level read-only access and test symlinks and traversal. Prefer narrowly scoped Git reads through a direct tool over the archived mixed read/write server; do not expose shell execution. |
| Python reachability | [PyCG](https://github.com/vitsalis/PyCG) documents static Python call-graph generation. Its Python-engine [1.0.0 release](https://pypi.org/project/pycg/1.0.0/) requires Python 3.12+; PyCG's development has since moved to an unreleased Rust engine. No researched candidate establishes complete dependency reachability under this project's contract. | Evaluate the Python release or another maintained analyzer with representative repositories, import resolution and dynamic cases before integration. An evidenced possible call path can support `reachable`; incomplete or unsupported analysis is `unknown`. Do not infer `not_found_in_scope` from an empty graph or agent reasoning. |

## Stacklok OSV evaluation

Reviewed [v0.2.1](https://github.com/StacklokLabs/osv-mcp/tree/v0.2.1)
(`965c65ae2bf434ce65229254f0acacabb6a624c7`) on 2026-11-27. Its documented
package/commit, batch and advisory-by-ID tools and streamable HTTP transport
make it a plausible future CrewAI MCP integration. It uses Apache-2.0 and queries
the public OSV API without an OSV credential. Its batch query returns advisory
IDs and modification times, so full records require additional lookups.

The tagged source has material gaps for RiskOutpost's evidence contract:

- The [OSV response types](https://github.com/StacklokLabs/osv-mcp/blob/965c65ae2bf434ce65229254f0acacabb6a624c7/pkg/osv/client.go#L101-L153)
  do not include advisory aliases or `last_affected` events, so decoding and
  re-encoding drops them. These fields cannot be recovered from that tool output.
- The [query tool schema and handler](https://github.com/StacklokLabs/osv-mcp/blob/965c65ae2bf434ce65229254f0acacabb6a624c7/pkg/mcp/server.go#L70-L103)
  do not accept a page token or follow additional pages. The response can carry
  `next_page_token`; a caller must treat it as incomplete, not a clean result.
- Its [client](https://github.com/StacklokLabs/osv-mcp/blob/965c65ae2bf434ce65229254f0acacabb6a624c7/pkg/osv/client.go#L156-L197)
  uses a fixed 30-second request context and does not propagate caller
  cancellation. It does return tool errors for failed OSV requests.
- The server [defaults to listening on all interfaces](https://github.com/StacklokLabs/osv-mcp/blob/965c65ae2bf434ce65229254f0acacabb6a624c7/cmd/server/main.go#L81-L87).
  Bind explicitly to loopback or isolate it, restrict access and egress, and
  never expose it publicly without an authenticated boundary.
- Its README states Go 1.21+, but its tagged
  [module configuration](https://github.com/StacklokLabs/osv-mcp/blob/965c65ae2bf434ce65229254f0acacabb6a624c7/go.mod)
  specifies Go 1.27 and toolchain 1.27.4. Verify the actual build environment.

The current Python adapter already follows OSV pages and retains aliases,
ordered events, explicit errors and retrieval provenance. Expose it through the
RiskOutpost intelligence MCP server rather than replacing it with Stacklok.
Reconsider Stacklok if a later version preserves all required fields and supports complete pagination; verify
its CrewAI transport, output validation, source URL/retrieval time, failures,
timeouts and security with pinned artifacts and contract tests first. This was
a source review, not a server execution, compatibility test or security audit.

## CVE Now evaluation

[CVE Now](https://mcp.so/servers/cve-now) is a hosted MCP service aggregating
OSV, NVD, EPSS, CISA KEV and other feeds. Its
[provider documentation](https://github.com/sazabi/cve.now) also describes a
JSON API, so a Python client could use it without CrewAI or MCP. It reports
source links and polling health. Its service source code is not public; the
repository's Apache-2.0 license covers its text, not the hosted server.

The documented stack check accepts package/version lists or lockfile contents.
Sending only dependency names and versions does not send source code, but those
details may still be sensitive; lockfiles can contain more information. Retention
and privacy terms, per-source freshness and completeness, failure behavior,
affected-range fidelity, and licensing of returned data need review before use.
Merged sources can simplify lookups, but upstream outages or stale snapshots
must not be treated as complete evidence. No private inputs were sent and the
service was not executed or security-audited. It remains an optional alternative
or supplementary source, not a replacement for the planned independent tools.

## Compatibility, maintenance and licensing

[CrewAI's MCP integration](https://docs.crewai.com/en/mcp/overview) documents
stdio and streamable HTTP and adapts MCP tools. Transport compatibility is
plausible for the documented stdio/HTTP servers above, but tool schemas,
structured outputs, process lifecycle, timeouts and error behavior must be tested
with the actual pinned CrewAI version; MCP resources and prompts are not assumed
to be exposed as tools.

At research time the official registry listed cyanheads OSV **0.6.0**, NVD
**0.4.1**, EPSS **0.3.0**, and CISA **0.5.0** as active, with latest-entry
updates on 2026-11-20, 2026-11-16, 2026-11-21, and 2026-11-14 respectively.
Their READMEs state Apache-2.0. GitHub's server was listed as **2.3.0**, updated
2026-11-24, and its repository states MIT. Pipeworx PyPI was listed as **0.2.2**,
updated 2026-11-17, and its README states MIT. These timestamps indicate
publication activity, not ongoing maintenance or independent review.
Stacklok's OSV README states Apache-2.0 and GitHub reported a 2026-11-24 push;
the archived Git server README states MIT. PyCG's project metadata states
Apache-2.0 and its README says development resumed in 2026 after archival. The
filesystem repository describes a licensing transition from MIT to Apache-2.0;
check the exact pinned version and dependencies.

Before adoption, review source, license obligations, release provenance,
dependencies, maintainer activity, network destinations, retention and logging.
Use pinned artifacts rather than unreviewed `latest` or runtime downloads.
Registry listings and publisher claims are not trust or security guarantees.

## Security and next steps

- Prefer local, isolated servers with only necessary tools exposed; no arbitrary
  shell, writes, or unrelated integrations. Enforce repository/commit scope and
  authorization outside agent-controlled inputs.
- Treat repository content and server output as untrusted data, not instructions.
  Validate schemas, bound inputs, outputs, calls and timeouts, and surface partial
  results, stale data and failures. Keep credentials out of prompts and logs.
- Explicitly assess data sent to third-party hosted servers; credentials and
  private repository contents must not be sent without authorization.
- The planned custom intelligence MCP server is limited to transport and the
  four provider tools. Inventory, registry and repository tools remain outside
  it; independently callable Python tools remain the source of provider logic.
- Follow-up tasks must verify server behavior, CrewAI compatibility, permissions
  and evidence completeness with mocked failures and representative repositories.
