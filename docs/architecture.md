# RiskOutpost Architecture

RiskOutpost evaluates direct and transitive Python dependencies against OSV
advisories. It does not analyze application source or assess exploitability.
The CLI can run locally or as a reusable GitHub composite action.

## Gate

1. Read the selected manifest from the current directory or a specified commit.
2. Inventory dependencies from supported lockfiles, or resolve requirements
   recursively using public PyPI Simple API and distribution metadata sidecars.
3. Query OSV for each package and version; retain lookup provenance and errors.
4. Apply deterministic policy: a documented applicable newer fix is `BLOCK`,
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
instead of being asserted to be fixes. Risk acceptances remain visible in reports
but do not override the gate. Optional agent recommendations and candidate
validations cannot change the gate decision.

## Boundaries

The local CLI uses no LLM. Requirements resolution sends package names to PyPI;
OSV lookups send package names, ecosystems and versions to OSV.dev. Project
source is not uploaded. The optional CrewAI and MCP adapters remain separate
from the local gate; repository tools are opt-in, and their launcher must
authorize access and manage the trust boundary.

Intelligence caching is in memory and scoped to a process. Missing, stale, or
failed required lookups are reported as incomplete, never as a clean pass.
See the [CLI guide](../tests/README.md) and
[GitHub Actions setup](./github-actions-setup.md) for operational details.
