# RiskOutpost Architecture

RiskOutpost uses CrewAI to investigate direct and transitive Python dependencies
against vulnerability intelligence. It does not establish exploitability.
The CLI can run locally or as a reusable GitHub composite action.

## Gate

1. Read the selected manifest from the current directory or a specified commit.
2. Inventory dependencies from supported lockfiles, or resolve requirements
   recursively using public PyPI Simple API and distribution metadata sidecars.
3. CrewAI uses the inventory and intelligence tools to investigate and suggest
   fixes; the host independently tracks required OSV calls and their provenance.
4. Validate proposed versions and apply deterministic policy: a documented applicable newer fix is `BLOCK`,
   an advisory without a known applicable fix is `WARN`, and no advisories is
   `PASS` only when required evidence is complete. Incomplete evidence warns by
   default and blocks with `strict_unknown_evidence`.

The resolver never downloads or executes distributions. It verifies sidecar
SHA-256 digests advertised by PyPI; absent or unverifiable metadata, or dynamic
dependency metadata in a source distribution, stops resolution with an error.
It uses the scanner's platform and
selected Python target, not the actual deployment environment. Version ranges
can yield different versions when resolved later or on another platform.
Custom indexes and local wheelhouses are not supported.

An advisory fix boundary does not guarantee that an upgrade is compatible or
installed. Unsupported or ambiguous version ranges are reported as limitations
instead of being asserted to be fixes. Accepted findings remain visible and warn
rather than block; unrelated findings and incomplete evidence still affect the
gate. Optional agent recommendations and candidate
validations cannot change the gate decision.

## Boundaries

The default CLI sends inventory, intelligence results and agent reasoning to
Gemini. Requirements resolution sends package names to PyPI; OSV lookups send
package names, ecosystems and versions to OSV.dev. Repository-content tools
are opt-in; enabling them can send Python source and directory names to Gemini.
The local CLI uses bounded direct tools, while the separate scoped MCP adapters
remain available to authorized launchers. `--no-ai` bypasses the model entirely.

Intelligence caching is in memory and scoped to a process. Missing, stale, or
failed required lookups are reported as incomplete, never as a clean pass.
See the [CLI guide](../tests/README.md) and
[GitHub Actions setup](./github-actions-setup.md) for operational details.
