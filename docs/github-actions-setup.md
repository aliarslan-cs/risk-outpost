# GitHub Actions Integration

RiskOutpost provides a GitHub Actions workflow for evaluating dependency risk on pull requests.

## Setup

### 1. Enable the Workflow

The workflow is located at `.github/workflows/riskoutpost-check.yml`. It runs automatically on:
- Pull requests (opened, synchronize, reopened events)
- Both regular PRs and forked repository PRs

### 2. Configure Permissions

The workflow requires minimal permissions:
- `contents: read` - to read the repository code
- `pull-requests: write` - to comment on pull requests

These are configured in the workflow file and do not require additional GitHub organization settings.

### 3. Environment Variables (Optional)

You can configure RiskOutpost behavior through environment variables in your repository settings or workflow:

```yaml
env:
  RISKOUTPOST_PROVIDER_TIMEOUT_SECONDS: "10.0"
  RISKOUTPOST_CACHE_TTL_SECONDS: "3600"
  RISKOUTPOST_EPSS_THRESHOLD: "0.1"
  RISKOUTPOST_STRICT_UNKNOWN_EVIDENCE: "false"
  RISKOUTPOST_MAJOR_VERSION_POLICY: "warn"
```

### 4. Sensitive Configuration (Secrets)

For provider credentials, use GitHub repository or organization secrets:

```yaml
env:
  RISKOUTPOST_NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
  RISKOUTPOST_GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  RISKOUTPOST_GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
```

**Important**: Secrets are not exposed to forked PR workflows by default, which is intentional for security.

## Behavior

### Exit Codes and PR Status

- **PASS (exit 0)**: All dependency checks passed. PR can proceed.
- **WARN (exit 0)**: Some findings require review but do not block. PR can proceed with awareness.
- **BLOCK (exit 1)**: Critical findings detected. PR is blocked until findings are addressed.

### Output

The workflow provides two outputs:

1. **PR Comment**: A comment on the pull request showing the evaluation status and decision summary
2. **Artifact**: A `riskoutpost-report.json` artifact containing the full structured decision

### Forked PR Support

For security, the workflow:
- Checks out the base repository code (read-only)
- Does not expose secrets to forked PR builds
- Comments on the PR with evaluation results
- Uses the merge base for diff analysis on forked PRs

## Customization

### Customize Job Name

Edit the workflow to change the job title or add additional context:

```yaml
jobs:
  riskoutpost-check:
    name: Evaluate dependencies with RiskOutpost (Custom Name)
```

### Add Additional Checks

You can extend the workflow to run additional checks:

```yaml
- name: Run custom security scan
  run: |
    # Your custom check here
```

### Conditional Execution

To run RiskOutpost only on certain conditions (e.g., only for specific files):

```yaml
on:
  pull_request:
    paths:
      - 'pyproject.toml'
      - 'poetry.lock'
      - 'requirements*.txt'
      - '*.lock'
```

## Troubleshooting

### Workflow not triggering on forked PRs

This is expected behavior for GitHub Actions. Workflows from forked PRs:
- Run with read-only access
- Do not have access to secrets by default
- Cannot write to the base repository

The `riskoutpost-check` workflow includes special handling to work safely with forked PRs.

### Credentials not available

If you need to use authenticated providers (NVD API key, GitHub token, etc.):
1. Add them as repository secrets
2. Reference them in the workflow environment using `${{ secrets.SECRET_NAME }}`
3. Ensure the credentials have appropriate permissions (read-only recommended)

### Evaluation failed to complete

Check the workflow logs for:
- Python installation errors
- RiskOutpost CLI errors
- Network/provider timeouts

The workflow logs are available in the "Actions" tab of your GitHub repository.

## Example Result

### PR Comment Output

```
✅ **RiskOutpost Evaluation: PASS**

Evaluated commit: a1b2c3d4...

{
  "schema_version": "1.0",
  "decision": {
    "status": "PASS",
    "reasons": []
  }
}
```

### Report Artifact

The `riskoutpost-report.json` artifact contains the complete evaluation:

```json
{
  "schema_version": "1.0",
  "decision": {
    "status": "PASS",
    "reasons": []
  },
  "recommendation": null,
  "guardrail_status": null
}
```

## Next Steps

After setting up the GitHub Actions workflow:

1. Create a test pull request to verify the workflow runs
2. Check the PR comments and artifacts for results
3. Configure environment variables and secrets as needed
4. Consider adding branch protection rules that require this check to pass
