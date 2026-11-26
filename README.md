# ReachGate

ReachGate is a defensive dependency-triage project that combines vulnerability
intelligence, repository reachability analysis, and deterministic remediation
policy for CI and asynchronous triage.

The project is under active development. See [the proposal](docs/project-proposal.md)
and [the architecture](docs/architecture.md) for intended behavior and scope.

## Development setup

Requires Python 3.11 or newer.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

For macOS or Linux, activate the environment with:

```sh
source .venv/bin/activate
```

## Checks

Run the test suite and lint checks from the repository root:

```sh
python -m pytest
python -m ruff check .
```
