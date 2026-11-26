# ReachGate Architecture

## 1. Purpose and scope

ReachGate is a defensive dependency-triage system with two entry points: asynchronous backlog triage and an inline CI/CD gate. It combines advisory and exploitation intelligence with repository reachability evidence, then applies deterministic remediation and policy checks. AI agents gather and summarize evidence; they do not decide whether a build passes or authorize changes.

This architecture elaborates the [project proposal](./project-proposal.md). The initial release should prioritize a trustworthy CI gate and auditable findings before enabling automated remediation.

## 2. Design principles

- **Evidence before recommendations:** retain the source, retrieval time, and relevant version/range for every finding.
- **Deterministic enforcement:** version validation and PASS/WARN/BLOCK outcomes are ordinary, tested Python policy code.
- **Least privilege:** CI analysis is read-only; PR creation and policy overrides require explicit human approval.
- **Safe execution:** candidate changes are tested in disposable, resource-limited environments without production secrets.
- **Bounded analysis:** reachability results state their scope and confidence; lack of a discovered call site is not proof of safety.
- **Graceful degradation:** incomplete or stale intelligence is visible and follows an explicit policy, never a success-shaped fallback.

## 3. Logical architecture

```text
 GitHub Actions / Triage Console
               |
        Application API
     (CI and async use cases)
        /             \
 Evidence services   Deterministic policy
   |      |    |         |
 OSV    NVD  EPSS/KEV  Version + reachability
        |                 |
        +---- Finding / Decision ----+
                                     |
                       Audit store and telemetry
                                     |
                     Streamlit review and approval
                                     |
                    Human-approved GitHub PR action
```

### Application/API layer

Provides separate use cases for CI evaluation and asynchronous triage. It validates inputs, coordinates evidence collection and analysis, invokes policy evaluation, and returns a versioned result schema. The same policy implementation is used by both modes; only their inputs and permitted follow-up actions differ.

### Intelligence adapters

Typed adapters query OSV.dev for affected and fixed version information, NVD 2.0 for CVSS metadata, FIRST EPSS for exploitation probability, and CISA KEV for known exploitation status. Each adapter normalizes responses into internal evidence records while preserving upstream identifiers, source URLs, retrieval timestamps, and errors. Cache by ecosystem, package, version, and advisory where appropriate; expose cache age and refresh failures.

### Repository and reachability analysis

An analysis service obtains the commit and dependency graph using GitHub APIs or a Git/GitHub MCP server with read-only credentials. Language-specific analyzers (initially Python AST and supported Tree-sitter grammars) map vulnerable packages or symbols to statically observed call sites and execution contexts. Results include commit, analyzer/version, paths or symbols, scope, and confidence. Unsupported languages, dynamic dispatch, reflection, generated code, and incomplete dependency graphs produce an explicit `unknown` result rather than `unreachable`.

### Agent orchestration

CrewAI agents may coordinate evidence retrieval, explain findings, and propose candidate versions or investigation steps. Agent output is structured and schema-validated. Agents cannot set the final gate status, override version checks, access secrets, execute arbitrary commands, or create/merge pull requests. Tool inputs and outputs are bounded, logged, and treated as untrusted data.

### Deterministic policy and version validation

Pure Python policy code evaluates normalized evidence and produces a machine-readable decision with reasons. Before a candidate version is recommended or applied, a registry adapter verifies that it exists; ecosystem-specific version comparison verifies that it is newer than the installed version and satisfies the advisory's fixed range. Unavailable registry/advisory evidence is reported as an error or unknown, not interpreted as validation success.

### Review console and audit

Streamlit presents prioritized findings, evidence provenance, reachability scope, proposed changes, CI results, and test logs. Engineers can approve or reject a remediation PR and record a justified policy override. Persist decisions and approvals with actor, timestamp, repository/commit, policy version, and evidence references. OpenTelemetry captures operational telemetry; Langfuse may be used for agent traces only with sensitive repository content excluded or appropriately redacted.

## 4. Main flows

### CI/CD evaluation

1. A GitHub Actions job invokes ReachGate for the pull-request commit and supplies repository identity, commit SHA, dependency manifests/lockfiles, and optional developer-proposed fixes.
2. ReachGate validates the request and identifies direct and transitive dependencies from supported lockfiles.
3. Intelligence adapters collect advisory, CVSS, EPSS, and KEV evidence; repository analysis evaluates reachability for the target commit.
4. The deterministic version gate validates any proposed target against the registry and advisory fixed range.
5. The policy engine emits `PASS`, `WARN`, or `BLOCK`, with per-finding reasons and an evidence-completeness indicator. CI translates the result to the configured check conclusion and retains the detailed report as an artifact.
6. CI mode does not create branches, push commits, or open PRs.

Suggested policy behavior:

| Evidence and condition | Suggested result |
|---|---|
| Reachable vulnerability is in CISA KEV or exceeds configured EPSS threshold | `BLOCK` |
| Reachable vulnerability has an available, verified fix but no accepted remediation is present | `BLOCK` according to repository policy |
| Finding is verified non-reachable within supported analysis scope | `WARN` |
| Reachability or required intelligence is unknown/unavailable | `WARN` by default, with an opt-in strict policy that blocks |
| Candidate fix is nonexistent, not newer, or outside the advisory's fixed range | Reject candidate; `BLOCK` if the PR relies on that candidate to clear a blocking finding |
| Major-version change or regression tests fail | `WARN` or `BLOCK` according to repository policy |

Thresholds and strictness belong in version-controlled repository policy, not agent prompts. Every result reports which policy version and thresholds were applied.

### Asynchronous triage and remediation

1. A scheduled or manually initiated run inventories open findings for selected repositories and ranks them using the same evidence and policy components as CI.
2. The system proposes only registry-verified versions satisfying the advisory range.
3. For each candidate, a disposable runner applies the change and runs the repository's configured tests. The runner receives no production secrets, uses resource/time limits, and has network access disabled after dependencies are provisioned where feasible.
4. The console displays evidence, diff, and test results. A human explicitly approves PR creation; approval is scoped to the repository, commit/base, and proposed diff.
5. A narrowly scoped GitHub integration creates the PR and records its URL and approval in the audit trail. ReachGate never auto-merges.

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
- **ReachGate service:** stateless API and workers; authenticate callers, enforce repository authorization, validate payload sizes, and rate-limit external requests.
- **Analysis/test runner:** isolated disposable container or VM with CPU, memory, process, and wall-clock limits. Do not mount host credentials or Docker sockets. Treat repository files and package build scripts as untrusted.
- **External APIs and MCP:** outbound allowlist where practical; timeouts, bounded retries, response-size limits, and explicit source errors. MCP repository tools are read-only during analysis.
- **Secrets and data:** use a managed secret store for API credentials; never place tokens in prompts, traces, CI artifacts, or logs. Minimize and redact source snippets and paths in telemetry.
- **Human actions:** separate read/analyze permissions from PR-write permissions. Require an authenticated approver, capture the exact approved diff, and prevent approval replay against a different base or proposal.

## 7. Reliability, observability, and audit

Record a correlation ID per run and structured events for evidence retrieval, analyzer completion, policy evaluation, test execution, and human decisions. Track API latency/error rate, cache age, analysis duration, gate outcomes, unknown reachability rate, and remediation test outcomes. Logs and traces must avoid credentials and unnecessary source content.

Each decision should be reproducible from the recorded commit, normalized evidence snapshot, analyzer version, and policy version. When a provider is unavailable, return a visible incomplete-evidence result and apply the configured degraded-mode policy. Never silently omit a failed source from a result presented as complete.

## 8. Suggested source layout

```text
src/reachgate/
  api/             # CI and triage request/response contracts
  application/     # CI evaluation and async triage use cases
  domain/          # Findings, evidence, decisions, policy interfaces
  intelligence/    # OSV, NVD, EPSS, KEV, and registry adapters
  analysis/        # Dependency parsing and language-specific reachability
  policy/          # Deterministic version and build-gate rules
  agents/          # CrewAI orchestration and validated tool wrappers
  integrations/    # GitHub/MCP, CI, audit, and telemetry adapters
  console/         # Streamlit review and approval UI
tests/
  unit/
  integration/
```

Keep domain and policy code independent of CrewAI, Streamlit, and external API clients. Adapters translate external contracts into domain types; orchestration composes those ports without embedding policy in prompts.

The ecosystem-neutral contracts in `reachgate.domain.ports` define dependency inventory, registry lookup, candidate-version validation, and reachability analysis. Inventory selects one adapter by ecosystem per invocation; only Python/PyPI is currently supported, and unknown ecosystems fail explicitly. Future ecosystems should supply their own adapters and version rules rather than reuse Python normalization or comparison. The registry, version-validation, and reachability interfaces describe future integration points, not implemented services or selection mechanisms. Whether to support multiple ecosystems in one run is deferred; separate invocations can be considered when other adapters exist.

## 9. Delivery sequence

1. Define finding/decision schemas, policy configuration, and deterministic policy tests.
2. Implement lockfile inventory and OSV integration with provenance and failure handling.
3. Add CI evaluation with stable `PASS / WARN / BLOCK` output and GitHub Actions integration.
4. Add EPSS, KEV, and NVD evidence; add reachability analyzers for explicitly supported languages.
5. Add asynchronous triage, isolated candidate testing, and the human approval console.
6. Enable approved PR creation with scoped credentials, audit coverage, and operational monitoring.

Each stage should preserve a usable gate even when agent orchestration is disabled.

This delivery sequence targets the cohort MVP. Production deployment and operational readiness are deferred; see [Production Hardening](./production-hardening.md).
