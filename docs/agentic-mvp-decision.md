# Agentic MVP Decision

## Decision

For the agentic AI cohort MVP, CrewAI will lead the workflow: agents will invoke
tools to gather vulnerability intelligence, inspect repositories, investigate
reachability, and explain findings. Prefer suitable existing tools and MCP
integrations over building everything from scratch; add only the integration
code needed to use them safely.

Keep tools and their structured inputs and outputs independent of CrewAI where
practical. This will allow a later Python-led workflow to reuse them. Existing
Python components can also be exposed as tools rather than replaced.

CrewAI does not itself guarantee accurate reachability analysis. Tool coverage
and limitations must be visible, and inconclusive results should be reported as
unknown. Deterministic version validation and gate decisions are recommended
guardrails, even for the MVP.

The [architecture](./architecture.md) and [board](./board.yaml) describe the
planned MVP implementation.

## MVP tasks

- Choose suitable intelligence, read-only repository, and reachability tools or
  MCP integrations; verify their capabilities and limitations.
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
- Make CrewAI optional and assistive for investigation and explanations.
- Verify that the Python-led workflow preserves policy outcomes, evidence
  handling, and security boundaries.
