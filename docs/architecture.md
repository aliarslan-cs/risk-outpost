# RiskOutpost Architecture

## 1. Purpose and scope

RiskOutpost is a defensive dependency-triage system with two entry points: asynchronous backlog triage and an inline CI/CD gate. It combines advisory and exploitation intelligence with repository reachability evidence, then applies deterministic remediation and policy checks.

This architecture elaborates the [project proposal](./project-proposal.md) and [agentic MVP decision](./agentic-mvp-decision.md). The initial release should prioritize a trustworthy CI gate and auditable findings before enabling automated remediation.

### Cohort MVP: CrewAI-led workflow

Specialized CrewAI agents gather evidence and investigate dependencies, intelligence, and reachability. A coordinator reconciles their analyses, recommends a gate outcome, and may suggest candidate versions. Existing Python inventory and intelligence components remain reusable tools. Python validates candidate versions and enforces a deterministic minimum gate outcome.

### Later: Python-led workflow

Move orchestration and evidence collection into Python, calling the same intelligence tools directly and reusing their structured contracts. CrewAI and the intelligence MCP transport can then be removed from that workflow. This is future work, not a second workflow required for the cohort MVP.

## 2. Design principles

- **Evidence before recommendations:** retain the source, retrieval time, and relevant version/range for every finding.
- **Deterministic enforcement:** version validation and minimum PASS/WARN/BLOCK guardrails are tested Python policy code; an agent can recommend a stricter outcome.
- **Least privilege:** CI analysis is read-only; PR creation and policy overrides require explicit human approval.
- **Safe execution:** candidate changes are tested in disposable, resource-limited environments without production secrets.
- **Bounded analysis:** reachability results state their scope and confidence; lack of a discovered call site is not proof of safety.
- **Graceful degradation:** incomplete or stale intelligence is visible and follows an explicit policy, never a success-shaped fallback.

## 3. Logical architecture

```text
 GitHub Actions / Triage Console
               |
        Application API (CI and async)
               |
         CrewAI workflow
          /            \
 Intelligence MCP     Repository and analysis tools
       |                       |
 Python OSV/NVD/      Git/GitHub MCP + static analysis
 EPSS/KEV tools                |
          \                   /
        Validated evidence
               |
   Deterministic version and policy checks
               |
        Finding / Decision
               |
   Audit, review, and human-approved PR action
```

### Application/API layer

Provides separate use cases for CI evaluation and asynchronous triage. It validates inputs, runs the CrewAI workflow, validates its evidence, invokes policy evaluation, and returns a versioned result schema. The same policy implementation is used by both modes; only their inputs and permitted follow-up actions differ. Required evidence sources are defined outside agent prompts so omitted calls are reported as incomplete.

### CrewAI tools and MCP integrations

Expose OSV.dev, NVD 2.0, FIRST EPSS, and CISA KEV through one RiskOutpost intelligence MCP server. This server is a thin transport adapter over independently callable, typed Python tools: it must not duplicate provider logic or contain policy decisions. Reuse the existing OSV adapter; implement the other provider tools independently of CrewAI and MCP. The server translates their validated evidence and explicit errors into MCP responses, with credentials held in server-side configuration.

The implemented server uses local stdio only and exposes four provider tools.
It calls the independent providers directly; cache and per-run completeness
integration remain separate from this transport.

`ScopedMCPTools` adapts trusted, initialized intelligence, repository and
reachability MCP sessions to bounded CrewAI tools. It checks the advertised
tool sets, validates outputs and shares a call budget. Repository inspection
is opt-in; the launcher owns authorization, server lifetimes and commit/snapshot
binding. This adapter does not by itself launch the workflow. Analysis outputs
can contain paths and symbols even with repository inspection disabled.

Expose dependency inventory, registry lookup, repository inspection, and static analysis separately as approved tools for agents; they are outside the intelligence server's scope. Reuse the existing inventory adapter. The scoped repository MCP server uses committed local Git objects and a private, read-only GitHub MCP subprocess for remote inspection. A trusted launcher authorizes and fixes the checkout, repository and commit; stdio does not authenticate callers. See the [repository MCP setup](../README.md#repository-mcp-server) for verification, limits and remaining integration boundaries.

See [MCP and tool research](./mcp-research.md) for conditional candidates, direct-tool fallbacks, and verification gaps.

Normalize tool results into validated evidence records with upstream identifiers, source URLs, retrieval timestamps, and errors. Cache by ecosystem, package, version, and advisory where appropriate; expose cache age and refresh failures. Keep underlying tools and contracts usable independently of CrewAI for the later transition.

The independent `IntelligenceCache` offers bounded in-memory caching for the four
provider tools, including retrieval time and cache age. The intelligence MCP
server retains one cache per process and attaches metadata to each result.
Errors do not serve expired data. CI derives required lookups from the inventory
and advisory CVEs, matches canonical provider request keys to recorded evidence,
rechecks cache age and KEV catalog freshness at evaluation, and aggregates
failures and omissions into incomplete provider status.

### Repository and reachability analysis

The CrewAI reachability agent invokes read-only repository tools and a suitable static-analysis tool to inspect the requested commit, dependency graph, imports, and call sites in production versus test/development paths. Prefer an existing analyzer that meets the contract; implement only missing functionality. Python is the initial supported ecosystem; the chosen analyzer and its coverage must be verified.

Results include commit, analyzer/version, paths or symbols, scope, and confidence. Only a trusted analyzer's complete supported scoped analysis can establish `not_found_in_scope`; agent inference or absence of discovered calls alone cannot. Unsupported languages, dynamic dispatch, reflection, generated code, incomplete graphs, and tool failures produce `unknown`.

The Python call-graph adapter uses pinned PyCG 1.0.0 and trusted, preverified
application/dependency source plus reviewed vulnerable-symbol mappings. It
reports ordered possible call paths to affected functions and explicitly scoped
test/development entry points. Negative evidence is restricted to a completely
analyzed closed straight-line subset and an attested complete target mapping;
other absent or incomplete paths remain `unknown`. A static path is not proof of
execution. The caller must enforce snapshot identity, immutability and resource
isolation. A scoped stdio MCP adapter exposes the call-graph analyzer to a
trusted launcher. The separate initial import scanner only returns `unknown`.
Both implement the ecosystem-neutral `ReachabilityAnalyzer` contract;
the CLI uses a temporary project-wide snapshot with wheels verified against a
lockfile or PyPI metadata, or supplied explicitly through a wheelhouse, and structured CVE
or reviewed project mappings. Requirements resolution uses the scanner's Python
environment (or the selected Python target) and reports assumptions about installed versions.
It treats every function in conventionally production-scoped project files as a possible
starting point, excludes test, development and environment paths, and never proves absence
from this mode. CrewAI
orchestration remains separate work. See the [README](../README.md#python-reachability-analysis)
for the trust boundary and limitations.

### Agent orchestration

Dependency, reachability, and intelligence investigators use scoped tools in sequential tasks; a coordinator receives their reports and recommends a gate outcome with rationale and optional candidate suggestions. Required tool calls are tracked independently of agent reports, and omitted, failed, or inconclusive evidence remains incomplete. The CI use case validates candidate suggestions and applies deterministic policy as a severity floor: the coordinator may raise, but cannot lower, that outcome. Both outcomes and the rationale remain visible. Agents cannot override version checks or guardrails, execute arbitrary commands, or create/merge pull requests. Tool credentials stay outside prompts; inputs and outputs are bounded and treated as untrusted data. A trusted production launcher and CLI remain separate work.

### Deterministic policy and version validation

Pure Python policy code evaluates normalized evidence and produces a machine-readable safety floor with reasons. Agent-suggested candidates are untrusted: a registry adapter verifies that each exists, and ecosystem-specific version comparison checks that it is newer than the installed version and satisfies the advisory's fixed range. Unavailable registry/advisory evidence is reported as an error or unknown, not interpreted as validation success.

### Review console and audit

Streamlit presents prioritized findings, evidence provenance, reachability scope, proposed changes, CI results, and test logs. Engineers can approve or reject a remediation PR and record a justified policy override. Persist decisions and approvals with actor, timestamp, repository/commit, policy version, and evidence references. OpenTelemetry captures operational telemetry; Langfuse may be used for agent traces only with sensitive repository content excluded or appropriately redacted.

## 4. Main flows

### CI/CD evaluation

1. A GitHub Actions job invokes RiskOutpost for the pull-request commit and supplies repository identity, commit SHA, dependency manifests/lockfiles, and optional developer-proposed fixes.
2. RiskOutpost validates the request and identifies direct and transitive dependencies from supported lockfiles.
3. CrewAI invokes intelligence, repository, and static-analysis tools to gather advisory, CVSS, EPSS, KEV, and scoped reachability evidence for the target commit. Missing, failed, or inconclusive calls are reported as incomplete or unknown.
4. The deterministic version gate validates any proposed target against the registry and advisory fixed range.
5. The coordinator recommends `PASS`, `WARN`, or `BLOCK`; the policy engine enforces its deterministic safety floor. The result includes both outcomes, reasons, and evidence completeness. The future CI integration will translate the result to a check conclusion and retain the detailed report.
6. CI mode does not create branches, push commits, or open PRs.

Suggested policy behavior:

| Evidence and condition | Suggested result |
|---|---|
| Vulnerability is reachable | `BLOCK`; KEV, high EPSS and available fixes add reasons |
| Finding is verified non-reachable within supported analysis scope | `WARN` |
| Vulnerability reachability is unknown | `WARN`, with the reason and incomplete-evidence status |
| Required non-reachability intelligence is unknown/unavailable | `WARN` by default; strict policy blocks |
| Candidate fix is nonexistent, not newer, or outside the advisory's fixed range | Reject candidate; `BLOCK` if the PR relies on that candidate to clear a blocking finding |
| Major-version change or regression tests fail | `WARN` or `BLOCK` according to repository policy |

Thresholds and strictness belong in version-controlled repository policy, not agent prompts. Every result reports which policy version and thresholds were applied.

### Asynchronous triage and remediation

1. A scheduled or manually initiated CrewAI workflow gathers evidence for selected repositories and ranks findings using the same tools and policy components as CI.
2. The system proposes only registry-verified versions satisfying the advisory range.
3. For each candidate, a disposable runner applies the change and runs the repository's configured tests. The runner receives no production secrets, uses resource/time limits, and has network access disabled after dependencies are provisioned where feasible.
4. The console displays evidence, diff, and test results. A human explicitly approves PR creation; approval is scoped to the repository, commit/base, and proposed diff.
5. A narrowly scoped GitHub integration creates the PR and records its URL and approval in the audit trail. RiskOutpost never auto-merges.

## 5. Decision and finding contracts

Use validated Pydantic models at service boundaries. A finding should include at least:

- Repository, commit SHA, ecosystem, package, installed version, and dependency scope.
- Advisory identifiers and affected/fixed ranges.
- CVSS, EPSS, KEV status, and source/retrieval metadata for each available signal.
- Reachability state (`reachable`, `not_found_in_scope`, or `unknown`), evidence references, analyzer scope, and confidence.
- Candidate version and registry/advisory validation status, if proposed.
- Final status, stable reason codes, policy version, and evidence completeness.

Keep raw upstream payloads only as needed for audit/debugging, with retention limits and access controls. Normalize public advisory evidence separately from repository-derived data.

## 6. Deployment boundaries and security

- **GitHub Actions:** ephemeral CI caller; provide only the read permissions and short-lived identity needed for the target repository. Do not expose write tokens to PR-controlled code.
- **RiskOutpost service:** stateless API and workers; authenticate callers, enforce repository authorization, validate payload sizes, and rate-limit external requests.
- **Analysis/test runner:** isolated disposable container or VM with CPU, memory, process, and wall-clock limits. Do not mount host credentials or Docker sockets. Treat repository files and package build scripts as untrusted.
- **External APIs and MCP:** run the intelligence server with only the four required provider tools and server-side credentials; restrict its transport and network access. Use approved servers and expose only necessary tools, with outbound allowlisting where practical, timeouts, bounded retries, response-size limits, and explicit source errors. Scope repository tools to the authorized repository and commit and keep them read-only during analysis. Treat repository content and tool responses as untrusted, not instructions.
- **Secrets and data:** use a managed secret store for API credentials; never place tokens in prompts, traces, CI artifacts, or logs. Minimize and redact source snippets and paths in telemetry.
- **Human actions:** separate read/analyze permissions from PR-write permissions. Require an authenticated approver, capture the exact approved diff, and prevent approval replay against a different base or proposal.

## 7. Reliability, observability, and audit

Record a correlation ID per run and structured events for evidence retrieval, analyzer completion, policy evaluation, test execution, and human decisions. Track API latency/error rate, cache age, analysis duration, gate outcomes, unknown reachability rate, and remediation test outcomes. Logs and traces must avoid credentials and unnecessary source content.

The deterministic guardrail decision should be reproducible from the recorded commit, normalized evidence snapshot, analyzer version, and policy version. Agent investigation and stricter recommendations may not be reproducible; retain the recommendation and rationale with the result. Agent execution failures are explicit errors, while omitted or failed required tool calls produce incomplete evidence under the configured policy. Never silently omit a required or failed source from a result presented as complete.

## 8. Suggested source layout

```text
src/riskoutpost/
  api/             # CI and triage request/response contracts
  application/     # CI evaluation and async triage use cases
  domain/          # Findings, evidence, decisions, policy interfaces
  intelligence/    # Independently callable provider and registry adapters
  analysis/        # Dependency inventory and reachability tool adapters
  policy/          # Deterministic version and build-gate rules
  agents/          # CrewAI orchestration and validated tool wrappers
  integrations/    # Intelligence MCP, GitHub/MCP, CI, audit, and telemetry adapters
  console/         # Streamlit review and approval UI
tests/
  unit/
  integration/
```

Keep domain and policy code independent of CrewAI, Streamlit, and external API clients. Adapters translate external contracts into domain types; orchestration composes those ports without embedding policy in prompts.

The ecosystem-neutral contracts in `riskoutpost.domain.ports` define dependency inventory, registry lookup, candidate-version validation, and reachability analysis. Inventory selects one adapter by ecosystem per invocation; only Python/PyPI is currently supported, and unknown ecosystems fail explicitly. The independent PyPI registry and candidate-version validator implement their respective contracts; adapter selection and orchestration remain future work. Future ecosystems should supply their own adapters and version rules rather than reuse Python normalization or comparison. Whether to support multiple ecosystems in one run is deferred; separate invocations can be considered when other adapters exist.

## 9. Delivery sequence

1. Define finding/decision schemas, policy configuration, and deterministic policy tests.
2. Reuse dependency inventory and OSV; implement independent NVD, EPSS, and KEV tools and expose the four intelligence tools through one thin MCP server.
3. Add CrewAI orchestration and repository and reachability tools with explicit scope and failure handling.
4. Add CI evaluation with stable `PASS / WARN / BLOCK` output and GitHub Actions integration.
5. Add asynchronous triage, isolated candidate testing, and the human approval console.
6. Enable approved PR creation with scoped credentials, audit coverage, and operational monitoring.

For the MVP, agent or tool failures must produce an explicit incomplete result and follow the configured unknown-evidence policy. A Python-led workflow that operates without CrewAI is a later goal.

This delivery sequence targets the cohort MVP. Production deployment and operational readiness are deferred; see [Production Hardening](./production-hardening.md).
