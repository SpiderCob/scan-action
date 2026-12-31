# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- **Verification:** Run `python -m unittest -v` from the repo root on Linux or macOS. `test_scan.py` installs the SDK in a fresh virtual environment and checks the dependency pin, scan results, annotation escaping, and filesystem boundaries. There is no separate build or lint command configured in this repo.
- **Composite action and SDK:** Keep `action.yml`, `scan.py`, and `README.md` aligned on `scan_path` (`.`), `fail_on` (`HIGH`), `scan_type` (`both`), `exclude_patterns` (empty), and `changed_files_only` (`false`). Check that `code`, `dlp`, and `both` select the intended offline scanners without requiring an account or token. Keep the `spidercob==0.3.0` pin in `requirements.txt` and installation with `--require-hashes` unless an SDK upgrade verifies both offline scanner APIs. `exclude_patterns` is currently parsed but not applied; don't assume exclusions work without coverage.
- **File selection:** Keep `scan_path` within the workspace and preserve symlink refusal for the scan root, parent directories, and files at read time. Full scans skip hidden or ignored entries beneath the scan root (never the explicitly selected root or its ancestors) and filter by `CODE_EXTS`; changed-only scans select regular files beneath the scan root from a NUL-delimited Git diff instead. Check that the PR base and history are fetched for changed-only verification: a diff failure currently returns no paths, which can otherwise look like a clean scan.
- **Verdicts and exits:** Verify no findings produce `ALLOW`/exit 0, findings below `fail_on` produce `REVIEW`/exit 0, and findings at or above it produce `BLOCK`/exit 1. When `fail_on` is `NONE`, findings always produce `REVIEW` without blocking. A rejected scan path, or an unreadable file or directory within scan coverage, should exit nonzero without writing scan outputs, rather than report `ALLOW`.
- **GitHub reporting:** Check `findings_count`, `risk_level`, `verdict`, and `compliance_alerts` in `GITHUB_OUTPUT`, plus the optional `GITHUB_STEP_SUMMARY`. For output changes, verify a consuming workflow can read the values: `scan.py` writes step outputs, but `action.yml` does not currently map them to composite action output values. Check file and line attribution, annotation escaping for filenames and messages, and that changes don't expose raw secrets or PII in logs or summaries.
