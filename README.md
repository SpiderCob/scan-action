# SpiderCob Security Scan — Offline GitHub Action

> **Zero setup** — no account, no API token, fully offline. Runs regex scanning locally on the GitHub runner.
> For higher accuracy with ML-powered detection, try [SpiderCob/dlp-scan-action](https://github.com/marketplace/actions/dlp-secret-scan).

Scan your code for hardcoded secrets, PII, and vulnerabilities — no signup required. By default, scan results stay on the runner.

- **Offline scanning** — no account needed; publishing scan results is opt-in
- Detects 40+ secret patterns: AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, and more
- Detects PII: SSN, credit cards, email addresses, phone numbers
- Detects vulnerable code: SQL injection, command injection, XSS, path traversal, and more
- Inline GitHub annotations on the PR diff
- Configurable fail threshold and changed-files-only mode

## Quick start

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  spidercob:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SpiderCob/scan-action@v1
```

No token required. Works immediately.

The action pins `spidercob` to `0.3.0`, the last release with offline code and DLP scanners, and verifies the package hash on install. From the repository root, run `python -m unittest -v` to test locally; the suite installs the SDK in a fresh virtual environment.

Use a Linux or macOS runner. The scan path must be a relative directory inside the workspace and must not contain symlinks. A directory named in `scan_path` is scanned even if it is hidden or normally ignored (such as `.github` or `dist`); hidden entries, `node_modules`, `__pycache__`, `venv`, `dist`, and `build` found beneath it are skipped during full scans. The scanner skips symlinked files and directories, including in changed-files-only mode. If a file or directory that should be scanned cannot be read, the step fails with its path and writes no outputs. Finding annotations show a masked preview, not the full credential or PII.

## Inputs

| Input | Default | Description |
|---|---|---|
| `scan_type` | `both` | `code` (secrets + vulns), `dlp` (PII), or `both` |
| `fail_on` | `HIGH` | Minimum severity to fail: `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`. Use `NONE` to report findings without blocking. |
| `scan_path` | `.` | Directory to scan |
| `changed_files_only` | `false` | Only scan changed files; requires checkout with `fetch-depth: 0` |
| `exclude_patterns` | `` | Comma-separated pattern IDs to skip |
| `api_url` | `` | HTTPS base URL of your SpiderCob portal; required to publish |
| `api_key` | `` | SpiderCob organization Scan API key; pass an Actions secret to enable publishing |
| `project_slug` | `owner--repository` | Project to publish to; the portal creates it on the first run if needed |
| `upload_required` | `false` | Set to `true` to fail the check if publishing fails with a configured API key |

## Outputs

| Output | Description |
|---|---|
| `findings_count` | Total number of findings |
| `risk_level` | Highest severity found |
| `verdict` | `BLOCK`, `REVIEW`, or `ALLOW` |

## Examples

**Scan only changed files, fail on CRITICAL only:**
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: SpiderCob/scan-action@v1
  with:
    changed_files_only: 'true'
    fail_on: CRITICAL
```

If the required commits are unavailable, changed-file scanning fails rather than reporting a clean scan. For a new branch push with no base commit, leave `changed_files_only` disabled to scan the full checkout.

**DLP only (PII detection):**
```yaml
- uses: SpiderCob/scan-action@v1
  with:
    scan_type: dlp
```

**Publish to a SpiderCob portal:**

Create a Scan API key in the portal's organization settings and save it as the
`SPIDERCOB_API_KEY` GitHub Actions secret. Replace the action ref with a reviewed
full commit SHA that supports publishing, and set the HTTPS portal URL.

```yaml
- uses: actions/checkout@v4
- uses: SpiderCob/scan-action@<scan-action-commit-sha>
  with:
    api_url: https://your-portal.example
    api_key: ${{ secrets.SPIDERCOB_API_KEY }}
    upload_required: 'true'
```

The portal receives run metadata and redacted findings, not source file contents
or raw matched values. Set `project_slug` to publish to a different project.
Without an API key, the action skips publishing and still applies the local scan
verdict.

## Which action should I use?

| | `scan-action` (this) | `dlp-scan-action` |
|---|---|---|
| **Detection** | Regex only | ML-powered, high accuracy |
| **False positives** | Higher | Minimal (ML filters test data) |
| **Account needed** | No | Yes (free) |
| **Internet required** | No | Yes |
| **Recommendation** | Air-gapped / privacy-first / quick start | Most users |

## Learn more

- [SpiderCob on PyPI](https://pypi.org/project/spidercob/)
- [SpiderCob Enterprise](https://spidercob.com) — full DLP platform with dashboard, ICAP proxy, audit trail
