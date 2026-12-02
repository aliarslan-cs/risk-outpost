# Project Proposal: RiskOutpost — Dual-Mode CVE Triage & Reachability Remediation System

> Historical proposal: the current dependency-only gate supersedes the
> reachability policy described here. See [architecture](./architecture.md).

**Assess dependency risk before it reaches production.**

## Problem & Differentiation
Automated dependency bots like Renovate and Dependabot generate asynchronous version-bump pull requests (PRs) based primarily on manifest presence and static severity scores. This causes high alert fatigue from unreachable or unexploited Common Vulnerabilities and Exposures (CVEs), while providing no inline verification when developers are actively merging code and already know a patch exists.

**RiskOutpost** is a **dual-mode CVE Triage, Reachability & Build-Gate Remediation System** built with **CrewAI** that operates both **asynchronously** (prioritizing backlog CVEs and preparing verified patch PRs) and **inline inside CI/CD builds** (checking pre-merge changes, validating developer-supplied or discovered fix versions, and enforcing exploit-aware merge policies).

## System Architecture & Agent Tooling
Agents fetch data dynamically via custom tools and Model Context Protocol (MCP) servers at runtime rather than relying on static prompt context:

* **Exploit & Advisory Intelligence Agent (CrewAI):** Calls live API tools for **OSV.dev** (package advisories and fixed version ranges), **NVD 2.0** (CVSS metadata), **FIRST EPSS**, and **CISA KEV** to rank vulnerabilities by real-world exploitation probability rather than CVSS alone.
* **Codebase & Call-Graph Reachability Agent (CrewAI):** Calls a read-only **Git/GitHub MCP server** and static-analysis tools to inspect dependency trees and investigate calls in production versus test/development paths. Inconclusive or unsupported analysis is unknown, not proof of safety.
* **Patch Verification & Build-Gate Agent (CrewAI):**
  * *Async Triage Mode:* Evaluates open vulnerabilities and coordinates isolated candidate testing and structured remediation proposals. A separate integration creates PRs after human approval.
  * *CI/CD Build Mode:* Runs on PR builds and gathers evidence for optional developer-provided fixes. Deterministic Python checks validate versions and emit the `PASS / WARN / BLOCK` result.

## Deterministic Guardrails & HITL Governance
* **Semver & Advisory Provenance Gate:** Deterministic Python logic verifies that any proposed or developer-supplied target version exists in the package registry, strictly exceeds the installed version, and satisfies the advisory's fixed range—preventing hallucinated upgrades.
* **CI Policy & Regression Gate:** Blocks merges on reachable vulnerabilities, flags major-version bumps or failing tests, and surfaces non-reachable findings as non-blocking warnings.
* **Streamlit HITL Console & Audit Trail:** Displays ranked findings, reachable call sites, test logs, and proposed diffs in a **Streamlit** interface where engineers explicitly approve PR creation or log policy overrides, backed by full execution telemetry.

## Stack
* **Orchestration & Guardrails:** Python, CrewAI, Pydantic (schema & semver validation)
* **Protocols & Security APIs:** Model Context Protocol (MCP) for Git/GitHub & repository inspection, OSV.dev API, NVD 2.0 API, FIRST EPSS API, CISA KEV feed
* **Static Analysis & CI/CD:** Tree-sitter / Python `ast` (call-site reachability), GitHub Actions (build-time gate), Docker (isolated test runner)
* **Frontend & Observability:** Streamlit (HITL triage & approval console), OpenTelemetry / Langfuse (tool-call latency, token usage, and guardrail audit logs)