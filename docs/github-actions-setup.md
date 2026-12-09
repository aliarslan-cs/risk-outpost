# GitHub Actions Integration

RiskOutpost provides a reusable GitHub Actions composite action for evaluating dependency risk in your CI/CD pipelines.

## Quick Start

Add the RiskOutpost check to your GitHub Actions workflow:

```yaml
- name: RiskOutpost Dependency Check
  uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
  env:
    RISKOUTPOST_GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
  with:
    directory: path/to/python-project
    ecosystem: PyPI
```

Check out the repository before this step. Set `directory` to the Python
project's path relative to the workspace, or `.` to scan the repository root.
Use `no-ai: 'true'` instead of the Gemini secret for a deterministic check.

## Inputs

- **directory** (required): Project directory, absolute or relative to the workflow workspace. Use `.` explicitly for the workspace root.
- **repository** (optional): Deprecated alias for `directory`; takes precedence when specified and also satisfies the path requirement.
- **commit** (optional): Full commit SHA (40 or 64 lowercase hex characters). When supplied, `directory` must be the Git checkout root; committed files are analyzed instead of current files.
- **ecosystem** (optional): Package ecosystem to check. Default: `PyPI`
- **manifest** (optional): Manifest path relative to the project directory (auto-detect if omitted)
- **policy-file** (optional): JSON or YAML policy file, relative to the workflow workspace
- **python-version** (optional): Target CPython version for resolution, `MAJOR.MINOR[.PATCH]`; defaults to the scanner version. The runner's platform is still used.
- **proposed-versions** (optional): Proposed version upgrades in format `ecosystem:name:advisory_id:target_version` (comma-separated for multiple)
- **json-output** (optional): Print JSON instead of a human-readable summary. Default: `false`
- **no-ai** (optional): Use the deterministic scanner without a model. Default: `false`
- **allow-repository-content** (optional): Allow the crew to read Python source. Default: `false`

## Outputs

- **status**: Gate decision status (`PASS`, `WARN`, `BLOCK`, or `UNKNOWN` on error)

The action prints a summary in the workflow log and does not upload an artifact.
The summary groups vulnerabilities under their direct dependencies, labels each
as direct or indirect, and shows dependency paths, advisory IDs, proposed direct
upgrades and whether they cover all findings for the affected dependency.
An upgrade proposal is not proof of deployment compatibility.
Set `json-output: 'true'` to print the full JSON report instead. The report uses
schema `4.0` and groups findings by dependency and version.
See the [CLI guide](../tests/README.md#2-run-the-cli-against-a-local-project)
for the report structure and failure logs.

## Current limitations

- **Gate policy:** an advisory with a documented applicable fix blocks; an
  advisory without a known fix warns. Incomplete evidence warns by default, or
  blocks in strict mode. Fixes are not checked for deployment compatibility.
- **Requirements:** resolution uses verified PyPI metadata sidecars without
  downloading wheels. Missing metadata or dynamic source-distribution dependency
  metadata fails explicitly; custom indexes and local wheelhouses are unsupported.
- **Exit codes:** `0` for `PASS` or `WARN`, `3` for `BLOCK`, `2` for invalid input, and
  `1` for unexpected runtime errors. The action passes these codes through.
- **Commit SHA:** `actions/checkout` on `pull_request` events normally checks out a
  merge commit. If specifying `commit`, ensure that commit is available in the checkout.
  Without `commit`, the action scans current files in `directory`, including local changes.

## Example Workflow

```yaml
name: RiskOutpost Check

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  riskoutpost:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v6
      
      - name: Evaluate dependencies
        id: check
        uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
        env:
          RISKOUTPOST_GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
        with:
          directory: path/to/python-project
```

## Security Considerations

- The action installs from its own referenced source, not the calling repository.
- Use read-only permissions and no secrets for untrusted fork PRs; set
  `no-ai: 'true'` on such runs.
- Requirements resolution sends package names to PyPI; advisory lookups send
  package names, ecosystems and versions to OSV. AI runs send inventory,
  tool results and reasoning to Gemini. Source is sent only if
  `allow-repository-content` is enabled; enable it only for authorized data.
  Logs can contain project paths and finding details; control access to them.
- `.riskignore` entries make matching findings warn instead of block. Protect
  changes with independent review; see
  [risk acceptance](../tests/README.md#accepting-an-individual-risk).
  Put the file in the selected project directory (for example `backend/.riskignore`).
  A `package: "name:version"` entry accepts that direct PyPI dependency and its
  indirect findings; shared findings require all direct roots to be accepted.

## Configuration

### Environment Variables

You can configure RiskOutpost behavior through environment variables:

```yaml
env:
  RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS: "10.0"
  RISKOUTPOST_CACHE_TTL_SECONDS: "3600"
  RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE: "false"
```

### Secrets

For authenticated providers, use repository secrets:

```yaml
env:
  RISKOUTPOST_NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
  RISKOUTPOST_GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  RISKOUTPOST_GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

## Future Distribution Plans

RiskOutpost is currently distributed as a **GitHub composite action**. Future versions will support additional distribution channels:

### Docker Image (Planned)

```bash
docker run --rm \
  -v $(pwd):/workspace \
  -e RISKOUTPOST_NVD_API_KEY=$NVD_API_KEY \
  ghcr.io/aliarslan-cs/risk-outpost:latest \
  check /workspace --commit $COMMIT_SHA
```

**Benefits:**
- Language-agnostic (works in any CI/CD system)
- Reproducible environments
- Self-contained dependencies

### PyPI Package (Planned)

```bash
pip install riskoutpost
riskoutpost check . --commit abc123...
```

**Benefits:**
- Easy local development and testing
- Language-native tool for Python projects
- Fine-grained control in CI/CD pipelines
- Integration with other Python tools

### Installation Timeline

1. **Current**: GitHub Actions composite action
2. **Next**: Docker image on GitHub Container Registry (ghcr.io)
3. **Future**: PyPI package for direct pip installation

## Troubleshooting

### Action fails with "Python not found"

The action installs Python 3.12 automatically. Ensure your runner supports it.

### "RiskOutpost installation failed"

Verify the repository URL and ref are correct. Check GitHub token permissions if installing from a private repository.

### No decision in the log

Ensure the directory contains a supported manifest and any optional commit is available.

## Support

For issues and feature requests, visit: https://github.com/aliarslan-cs/risk-outpost/issues

