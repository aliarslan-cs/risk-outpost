# GitHub Actions Integration

RiskOutpost provides a reusable GitHub Actions composite action for evaluating dependency risk in your CI/CD pipelines.

## Quick Start

Add the RiskOutpost check to your GitHub Actions workflow:

```yaml
- name: RiskOutpost Dependency Check
  uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
  with:
    directory: .
    ecosystem: PyPI
    json-output: 'true'
```

## Inputs

- **directory** (optional): Project directory, absolute or relative to the workflow workspace. Default: `.`
- **repository** (optional): Deprecated alias for `directory`; takes precedence when specified.
- **commit** (optional): Full commit SHA (40 or 64 lowercase hex characters). When supplied, `directory` must be the Git checkout root; committed files are analyzed instead of current files.
- **ecosystem** (optional): Package ecosystem to check. Default: `PyPI`
- **manifest** (optional): Specific manifest file to analyze (auto-detect if omitted)
- **policy-file** (optional): JSON or YAML policy file, relative to the workflow workspace
- **wheelhouse** (optional): Local directory containing locked wheels, relative to the workflow workspace; avoids PyPI wheel downloads.
- **python-version** (optional): Target CPython version for resolution, `MAJOR.MINOR[.PATCH]`; defaults to the scanner version. The runner's platform is still used.
- **proposed-versions** (optional): Proposed version upgrades in format `ecosystem:name:advisory_id:target_version` (comma-separated for multiple)
- **json-output** (optional): Print JSON instead of a human-readable summary. Default: `false`

## Outputs

- **status**: Gate decision status (`PASS`, `WARN`, `BLOCK`, or `UNKNOWN` on error)
- **report**: Full JSON report; also uploaded as the `riskoutpost-report` artifact

## Current limitations

- **Reachability can be inconclusive.** PyCG checks project Python files against
  dependency wheels verified using lockfile hashes or PyPI metadata and reliable or reviewed function mappings.
  Missing source, mappings, or unsupported analysis warns. Strict policy can block
  for other incomplete evidence. Review WARN results. See the
  [CLI guide](../tests/README.md#vulnerable-function-locations) for setup and limits.
- **Exit codes:** `0` for `PASS` or `WARN`, `3` for `BLOCK`, `2` for invalid input, and
  `1` for unexpected runtime errors. The action passes these codes through.
- **Commit SHA:** `actions/checkout` on `pull_request` events normally checks out a
  merge commit. If specifying `commit`, ensure that commit is available in the checkout.
  Without `commit`, the action scans current files in `directory`, including local changes.

Downloaded wheels are cached per user and checked against the selected lockfile
hash each time. Hosted runners are ephemeral; persist the cache explicitly to
reuse it between jobs. For example, on Linux, add this step before RiskOutpost:

```yaml
- uses: actions/cache@v4
  with:
    path: ~/.cache/riskoutpost/wheels
    key: riskoutpost-wheels-${{ runner.os }}-${{ hashFiles('uv.lock', 'poetry.lock', 'requirements*.txt', 'requirements*.in') }}
    restore-keys: |
      riskoutpost-wheels-${{ runner.os }}-
```

For a project in a subdirectory, adjust the lockfile paths in `hashFiles`. See
the [CLI guide](../tests/README.md#vulnerable-function-locations) for other
platforms and cache behavior.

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
      - uses: actions/checkout@v4
      
      - name: Evaluate dependencies
        id: check
        uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
        with:
          directory: .
          json-output: 'true'
```

## Security Considerations

- The action installs from its own referenced source, not the calling repository.
- Use `pull_request`, read-only permissions and no secrets for untrusted fork PRs.
- Dependency names and versions are sent to intelligence providers and, on a
  wheel cache miss without a wheelhouse, PyPI. Public CVE identifiers are sent to the CVE API.
  Project source is not uploaded. Reports may contain
  project paths and finding details; control access to artifacts and logs.
- Protect `.riskoutpost.yml` with security-owner review: it supplies vulnerable
  function mappings used by the gate.
- `.riskignore` can downgrade a named vulnerability decision; require security-owner
  review and branch protection for changes. See [risk acceptance](../tests/README.md#accepting-an-individual-risk).

## Configuration

### Environment Variables

You can configure RiskOutpost behavior through environment variables:

```yaml
env:
  RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS: "10.0"
  RISKOUTPOST_CACHE_TTL_SECONDS: "3600"
  RISKOUTPOST_EPSS_THRESHOLD: "0.1"
  RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE: "false"
  RISKOUTPOST_MAJOR_VERSION_POLICY: "warn"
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

### Empty report output

Ensure the directory contains a supported manifest and any optional commit is available.

## Support

For issues and feature requests, visit: https://github.com/aliarslan-cs/risk-outpost/issues

