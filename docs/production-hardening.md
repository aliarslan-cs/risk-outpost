# Production Hardening (Deferred)

> Historical planning: reachability analysis has been removed. See the
> [current architecture](./architecture.md) for the gate's scope.

## Status and scope

RiskOutpost is being built as an agentic AI cohort project. The current delivery target is a demonstrable, testable MVP, not a production service. Production deployment, scale, and operational readiness are intentionally deferred and should be planned separately before using RiskOutpost broadly or with sensitive repositories.

This document records follow-up areas; it does not add requirements to the cohort implementation backlog.

## Keep these safeguards in the MVP

Deferring production readiness does not mean deferring the controls required for safe prototype behavior:

- CI analysis uses read-only repository permissions and does not expose write credentials to pull-request code.
- Candidate changes run in a disposable, resource-limited environment without production secrets.
- Agent output cannot determine the final gate status or perform arbitrary commands or GitHub writes.
- A human explicitly approves remediation PR creation; RiskOutpost does not auto-merge.
- Incomplete intelligence and uncertain reachability are reported explicitly, not treated as a clean result.

## Deferred production-readiness work

Before a production rollout, scope and implement the following with the deployment environment and owners known:

1. **Deployment and availability:** Define supported deployment topology for the API, workers, Streamlit console, and storage. Add environment separation, TLS, health checks, capacity planning, scaling, and service-level objectives.
2. **Identity and authorization:** Establish organization identity integration, role-based access, repository-level authorization, managed GitHub App credentials, token rotation, and an approval audit suitable for the operating organization.
3. **Data durability and lifecycle:** Select managed persistent storage; define migrations, backup and restore tests, retention and deletion policies, access controls, and recovery objectives for findings, approvals, and audit records.
4. **Runner isolation:** Review the candidate-test runner against the production threat model. Consider ephemeral VM isolation, restricted egress or dependency proxies, hardened and regularly rebuilt images, quotas, and verified cleanup.
5. **Resilience and provider operations:** Set provider timeouts, retry and circuit-breaker policies, rate-limit handling, cache freshness requirements, alerting, and documented behavior during prolonged upstream outages.
6. **Security and privacy operations:** Define data classification and retention for source-derived evidence and traces; review telemetry vendors, redaction, encryption, key management, dependency scanning, SBOM generation, and incident response.
7. **Release and support:** Add controlled release and rollback procedures, vulnerability disclosure and patch processes, operator runbooks, on-call ownership, and disaster-recovery exercises.
8. **Production verification:** Run security and load reviews, failure-injection tests, authorization tests, backup-restore drills, and end-to-end checks against the actual deployment configuration before enabling production repositories.

## Production rollout gate

Do not treat the prototype as production-ready until an accountable owner has reviewed the items above, documented accepted residual risks, verified the required recovery and security controls, and approved the deployment for its intended repositories and users.
