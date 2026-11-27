# Agentic MVP Decision

## Decision

For the agentic AI cohort MVP, CrewAI will lead the workflow: agents will invoke
tools to gather vulnerability intelligence, inspect repositories, investigate
reachability, and explain findings. A single RiskOutpost intelligence MCP server
exposes independent Python tools for OSV, NVD, FIRST EPSS, and CISA KEV.
Prefer suitable existing tools and MCP integrations for other capabilities.

Keep tools and their structured inputs and outputs independent of CrewAI where
practical. The intelligence server is a thin transport layer, not the owner of
provider or policy logic. This allows a later Python-led workflow to call the
same tools directly without CrewAI or MCP. Reuse the existing OSV adapter.

CrewAI does not itself guarantee accurate reachability analysis. Tool coverage
and limitations must be visible, and inconclusive results should be reported as
unknown. Deterministic version validation and gate decisions are recommended
guardrails, even for the MVP.

The [architecture](./architecture.md) and [board](./board.yaml) describe the
planned MVP implementation.

## MVP tasks

- Implement independent intelligence tools and expose OSV, NVD, EPSS, and KEV
  through one thin MCP server. Choose and verify suitable read-only repository
  and reachability tools or integrations.
- Connect them to a simple CrewAI workflow with bounded access and structured,
  validated results.
- Preserve evidence provenance and surface tool failures and unknown
  reachability explicitly.
- Keep version checks and PASS/WARN/BLOCK rules deterministic; require human
  approval for repository changes.
- Test the workflow with mocked tools and representative failures.

## Later: Python-led workflow

- Move workflow sequencing and evidence collection into Python, reusing the
  same tools and result contracts.
- Remove CrewAI and the intelligence MCP transport from that workflow, or keep
  them only where they provide value.
- Verify that the Python-led workflow preserves policy outcomes, evidence
  handling, and security boundaries.
