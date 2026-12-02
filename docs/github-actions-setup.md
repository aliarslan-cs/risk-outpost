# GitHub Actions Integration

RiskOutpost provides a reusable GitHub Actions composite action for evaluating dependency risk in your CI/CD pipelines.

## Quick Start

Add the RiskOutpost check to your GitHub Actions workflow:

```yaml
- name: RiskOutpost Dependency Check
  uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
  with:
    repository: .
    commit: ${{ github.sha }}
    ecosystem: PyPI
    json-output: 'true'
```

## Inputs

- **repository** (optional): Path to the repository directory. Default: `.` (current directory)
- **commit** (required): Commit SHA to evaluate (40 or 64 hex characters)
- **ecosystem** (optional): Package ecosystem to check. Default: `PyPI`
- **manifest** (optional): Specific manifest file to analyze (auto-detect if omitted)
- **proposed-versions** (optional): Proposed version upgrades in format `ecosystem:name:advisory_id:target_version` (comma-separated for multiple)
- **json-output** (optional): Output in JSON format. Default: `false`

## Outputs

- **status**: Gate decision status (`PASS`, `WARN`, or `BLOCK`)
- **report**: Full RiskOutpost evaluation report in the requested format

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
    steps:
      - uses: actions/checkout@v4
      
      - name: Evaluate dependencies
        id: check
        uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check@main
        with:
          repository: .
          commit: ${{ github.sha }}
          json-output: 'true'
      
      - name: Comment PR with results
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const status = '${{ steps.check.outputs.status }}';
            const report = '${{ steps.check.outputs.report }}';
            
            const statusEmoji = status === 'PASS' ? '✅' : status === 'BLOCK' ? '🛑' : '⚠️';
            const comment = `${statusEmoji} **RiskOutpost: ${status}**\n\n\`\`\`json\n${report}\n\`\`\``;
            
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: comment,
            });
      
      - name: Block on critical findings
        if: steps.check.outputs.status == 'BLOCK'
        run: exit 1
```

## Security Considerations

- The action installs RiskOutpost from the specified GitHub repository and reference
- Credentials and sensitive data are **not** stored in logs
- Forked PRs: The action uses public read-only operations only
- All provider calls are scoped to configured authentication tokens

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

Ensure the commit SHA is valid and the repository contains dependency manifest files.

## Support

For issues and feature requests, visit: https://github.com/aliarslan-cs/risk-outpost/issues

