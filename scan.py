#!/usr/bin/env python3
"""
SpiderCob GitHub Action scanner.
Scans source files for secrets, PII, and vulnerabilities.
Outputs GitHub Actions annotations and sets step outputs.
"""
from __future__ import annotations

from contextlib import contextmanager
import errno
from http.client import HTTPException
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Iterator
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

# ── Config from env ───────────────────────────────────────────────────────────

SCAN_PATH    = os.environ.get("SPIDERCOB_SCAN_PATH", ".")
FAIL_ON      = os.environ.get("SPIDERCOB_FAIL_ON", "HIGH").upper()
SCAN_TYPE    = os.environ.get("SPIDERCOB_SCAN_TYPE", "both").lower()
EXCLUDE      = [p.strip() for p in os.environ.get("SPIDERCOB_EXCLUDE", "").split(",") if p.strip()]
CHANGED_ONLY_INPUT = os.environ.get("SPIDERCOB_CHANGED_ONLY", "false").lower()
CHANGED_ONLY = CHANGED_ONLY_INPUT == "true"
GITHUB_OUTPUT = os.environ.get("GITHUB_OUTPUT", "")
GITHUB_STEP_SUMMARY = os.environ.get("GITHUB_STEP_SUMMARY", "")

SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# File extensions to scan
CODE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h", ".rs", ".swift", ".kt", ".scala",
    ".sh", ".bash", ".zsh", ".yaml", ".yml", ".json", ".toml", ".env",
    ".tf", ".hcl", ".sql", ".dockerfile", ".conf", ".cfg", ".ini",
}

# ── Helpers ───────────────────────────────────────────────────────────────────

def validate_inputs() -> None:
    if SCAN_TYPE not in ("code", "dlp", "both"):
        raise SystemExit("::error::scan_type must be code, dlp, or both")
    if FAIL_ON not in SEVERITY_RANK:
        raise SystemExit("::error::fail_on must be CRITICAL, HIGH, MEDIUM, LOW, or NONE")
    if CHANGED_ONLY_INPUT not in ("true", "false"):
        raise SystemExit("::error::changed_files_only must be true or false")

def event_commit(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        raise ValueError("Expected a commit SHA")
    return value

def checkout_matches(commit: str) -> bool:
    checkout = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, check=True,
    ).stdout.strip()
    return checkout == commit.lower().encode("ascii")

def changed_file_range() -> str:
    event_name = os.environ.get("GITHUB_EVENT_NAME")
    base_ref = os.environ.get("GITHUB_BASE_REF")
    if base_ref and event_name != "pull_request_target":
        return f"refs/remotes/origin/{base_ref}...HEAD"

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    event = {}
    if event_path:
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            if not isinstance(event, dict):
                raise ValueError("Expected an event object")
        except (OSError, ValueError):
            raise SystemExit("::error::Cannot read the GitHub event payload for changed-file discovery") from None

    try:
        if event_name in ("pull_request", "pull_request_target") or (
            not event_name and "pull_request" in event
        ):
            pr = event["pull_request"]
            base, head = event_commit(pr["base"]["sha"]), event_commit(pr["head"]["sha"])
            if event_name == "pull_request_target" and not checkout_matches(head):
                raise SystemExit(
                    "::error::Changed-file scanning on pull_request_target requires the PR head "
                    "to be checked out; use pull_request or scan the full checkout instead"
                )
            return f"{base}...{head}"
        if event_name == "push" or (not event_name and ("before" in event or "after" in event)):
            before, after = event_commit(event["before"]), event_commit(event["after"])
            if not before.strip("0") or not after.strip("0"):
                raise SystemExit(
                    "::error::Push event has no base or head commit; use changed_files_only: 'false' "
                    "to scan the full checkout"
                )
            if not checkout_matches(after):
                raise SystemExit(
                    "::error::Changed-file scanning on push requires HEAD to match the pushed commit. "
                    "Check out the push event's after SHA or disable changed_files_only."
                )
            return f"{before}..{after}"
    except (KeyError, TypeError, ValueError):
        raise SystemExit("::error::GitHub event payload is missing valid base or head commit SHAs") from None

    return "HEAD~1..HEAD"

def get_changed_files() -> list[Path]:
    """Get workspace-relative files changed in the current PR/push via git diff."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", "--relative", "-z", changed_file_range(), "--"],
            capture_output=True, check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit(
            "::error::Cannot discover changed files with git. Check that the workspace is a Git "
            "checkout and actions/checkout uses fetch-depth: 0 with the required refs."
        ) from None
    return [Path(os.fsdecode(f)) for f in result.stdout.split(b"\0") if f]

def open_directory(name: str | Path, dir_fd: int | None = None) -> int:
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)

@contextmanager
def open_directory_path(dir_fd: int, parts: tuple[str, ...]) -> Iterator[int]:
    fd = os.dup(dir_fd)
    try:
        for part in parts:
            child_fd = open_directory(part, fd)
            os.close(fd)
            fd = child_fd
        yield fd
    finally:
        os.close(fd)

def ignored(part: str) -> bool:
    return part.startswith(".") or part in ("node_modules", "__pycache__", "venv", "dist", "build")

class UnreadableEntry(Exception):
    def __init__(self, path: Path):
        super().__init__(path)
        self.path = path

def incomplete_coverage(problem: str, path: Path) -> SystemExit:
    return SystemExit(
        f"::error::{problem}: {escape_annotation_data(str(path))}. Scan coverage is incomplete, so no "
        "verdict was produced. Check its permissions and rerun."
    )

def walk_files(dir_fd: int, directory: Path) -> Iterator[Path]:
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            if ignored(entry.name):
                continue
            path = directory / entry.name
            try:
                if entry.is_dir(follow_symlinks=False):
                    with open_directory_path(dir_fd, (entry.name,)) as child_fd:
                        yield from walk_files(child_fd, path)
                elif path.suffix.lower() in CODE_EXTS and entry.is_file(follow_symlinks=False):
                    yield path
            except OSError as exc:
                raise UnreadableEntry(path) from exc

def collect_files(root_fd: int, scan_dir: Path) -> list[Path]:
    if CHANGED_ONLY:
        files = []
        for path in get_changed_files():
            if path.is_absolute() or ".." in path.parts or not path.is_relative_to(scan_dir):
                continue
            path = path.relative_to(scan_dir)
            if not path.parts:
                continue
            try:
                with open_directory_path(root_fd, path.parts[:-1]) as dir_fd:
                    if stat.S_ISREG(os.stat(path.name, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                        files.append(path)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    raise incomplete_coverage("Cannot inspect changed paths", scan_dir / path) from None
        return files
    try:
        return list(walk_files(root_fd, Path()))
    except UnreadableEntry as exc:
        raise incomplete_coverage("Cannot read a discovered path", scan_dir / exc.path) from None

def read_scan_file(root_fd: int, path: Path) -> str:
    with open_directory_path(root_fd, path.parts[:-1]) as dir_fd:
        with open(
            path.name, encoding="utf-8", errors="ignore",
            opener=lambda name, flags: os.open(
                name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd
            ),
        ) as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise OSError("Not a regular scan file")
            return source.read()

def scan_files() -> Iterator[tuple[str, str]]:
    if os.name != "posix":
        raise SystemExit("::error::SpiderCob requires POSIX filesystem support to refuse symlinks")

    scan_dir = Path(SCAN_PATH)
    if not SCAN_PATH or scan_dir.is_absolute() or ".." in scan_dir.parts:
        raise SystemExit("::error::Scan path must be a relative directory inside the workspace")

    workspace_fd = open_directory(".")
    try:
        with open_directory_path(workspace_fd, scan_dir.parts) as root_fd:
            files = collect_files(root_fd, scan_dir)
            print("\n SpiderCob Security Scan")
            print(f"   Mode: {SCAN_TYPE} | Fail on: {FAIL_ON} | Changed only: {CHANGED_ONLY}\n")
            print(f"   Scanning {len(files)} files")
            for path in files:
                try:
                    text = read_scan_file(root_fd, path)
                except OSError as exc:
                    if CHANGED_ONLY and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                        continue
                    problem = "Cannot read a changed file" if CHANGED_ONLY else "Cannot read a discovered file"
                    raise incomplete_coverage(problem, scan_dir / path) from None
                yield str(scan_dir / path), text
    except PermissionError:
        raise incomplete_coverage("Cannot read the scan path", scan_dir) from None
    except OSError as exc:
        raise SystemExit("::error::Scan path must be an accessible directory without symlinks") from exc
    finally:
        os.close(workspace_fd)

def mask_value(value: str) -> str:
    if not value:
        return ""
    if value == "****":
        return "[redacted]"
    return "****" if len(value) <= 8 else f"{value[:2]}****{value[-2:]}"

def escape_annotation_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

def gh_annotation(level: str, filepath: str, line: int, message: str):
    """Print a GitHub Actions annotation."""
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "notice"}
    ann = sev_to_level.get(level, "notice")
    path_property = escape_annotation_data(filepath).replace(":", "%3A").replace(",", "%2C")
    print(f"::{ann} file={path_property},line={line}::{escape_annotation_data(message)}")

def set_output(name: str, value: str):
    if GITHUB_OUTPUT:
        with open(GITHUB_OUTPUT, "a") as f:
            f.write(f"{name}={value}\n")
    else:
        print(f"::set-output name={name}::{value}")

class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def publish_run(findings: list[dict], verdict: str) -> bool:
    api_key = os.environ.get("SPIDERCOB_API_KEY")
    if not api_key:
        return True

    api_url = os.environ.get("SPIDERCOB_API_URL", "").rstrip("/")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    github_run_id = os.environ.get("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    job = os.environ.get("GITHUB_JOB")
    run_id = "-".join(part for part in (github_run_id, attempt, job) if part) if github_run_id else uuid4().hex
    payload = {
        "project_slug": os.environ.get("SPIDERCOB_PROJECT_SLUG") or repository.replace("/", "--"),
        "run_id": run_id,
        "source": "github_action",
        "commit_sha": os.environ.get("GITHUB_SHA"),
        "ref": os.environ.get("GITHUB_REF_NAME") or os.environ.get("GITHUB_REF"),
        "status": "failed" if verdict == "BLOCK" else "passed",
        "findings": [
            {
                "rule_id": f.get("type", "unknown"),
                "severity": f.get("severity", "LOW"),
                "file_path": f["_file"],
                "line_number": f.get("line", 1),
                "message": f"SpiderCob detected {f.get('type', 'unknown')}",
                "redacted_snippet": "[REDACTED]" if f.get("value") else None,
            }
            for f in findings
        ],
    }

    def upload_error(message: str) -> bool:
        required = os.environ.get("SPIDERCOB_UPLOAD_REQUIRED", "").lower() == "true"
        level = "error" if required else "warning"
        print(f"::{level}::SpiderCob run not uploaded. {message}")
        return not required

    try:
        url = urlsplit(api_url)
        if (
            url.scheme != "https" or not url.hostname or url.port == 0
            or url.username is not None or url.query or url.fragment
        ):
            return upload_error("Set SPIDERCOB_API_URL to the portal's HTTPS base URL.")
        if not all(payload[field] for field in ("project_slug", "commit_sha", "ref")):
            return upload_error("Project slug, Git commit, and ref are required.")
        request = Request(
            f"{api_url}/api/v1/scan/runs",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "X-API-Key": api_key},
            method="POST",
        )
        with build_opener(_NoRedirects()).open(request, timeout=10):
            pass
    except (HTTPException, URLError, TimeoutError, ValueError):
        return upload_error("Check the portal URL, API key, and connectivity.")
    return True

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    validate_inputs()
    from spidercob import DLPScanner, CodeScanner

    code_scanner = CodeScanner() if SCAN_TYPE in ("code", "both") else None
    dlp_scanner  = DLPScanner()  if SCAN_TYPE in ("dlp",  "both") else None

    all_findings: list[dict] = []
    all_compliance: set[str] = set()
    files_with_findings = 0
    files_scanned = 0

    for rel, text in scan_files():
        files_scanned += 1
        file_findings = []

        if code_scanner:
            result = code_scanner.scan(text, filename=rel)
            for f in result["findings"]:
                f["_file"] = rel
                file_findings.append(f)
            all_compliance.update(result.get("compliance_alerts", []))

        if dlp_scanner:
            result = dlp_scanner.scan(text)
            for f in result["findings"]:
                # DLP findings don't have line numbers — approximate from start offset
                line = text[:f.get("start", 0)].count("\n") + 1
                f["line"] = line
                f["_file"] = rel
                file_findings.append(f)
            all_compliance.update(result.get("compliance_alerts", []))

        if file_findings:
            files_with_findings += 1
            for f in file_findings:
                sev = f.get("severity", "LOW")
                name = f.get("type", "unknown")
                line = f.get("line", 1)
                preview = mask_value(f.get("value", ""))
                message = f"[SpiderCob] {name} ({sev})"
                gh_annotation(sev, rel, line, f"{message}: {preview}" if preview else message)

        all_findings.extend(file_findings)

    # ── Summary ───────────────────────────────────────────────────────────────

    total = len(all_findings)
    highest = "NONE"
    for f in all_findings:
        sev = f.get("severity", "NONE")
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(highest, 0):
            highest = sev

    verdict = "ALLOW"
    if total > 0:
        verdict = "REVIEW"
        if FAIL_ON != "NONE" and SEVERITY_RANK[highest] >= SEVERITY_RANK[FAIL_ON]:
            verdict = "BLOCK"

    compliance_list = sorted(all_compliance)
    compliance_str  = ", ".join(compliance_list) if compliance_list else "None"

    print(f"\n Scan complete")
    print(f"   Files scanned  : {files_scanned}")
    print(f"   Files flagged  : {files_with_findings}")
    print(f"   Total findings : {total}")
    print(f"   Highest risk   : {highest}")
    print(f"   Verdict        : {verdict}")
    if compliance_list:
        print(f"   Compliance     : {compliance_str}")
    print()

    # Write GitHub Step Summary if available
    if GITHUB_STEP_SUMMARY:
        with open(GITHUB_STEP_SUMMARY, "a") as f:
            f.write("## SpiderCob Security Scan\n\n")
            f.write(f"| | |\n|---|---|\n")
            f.write(f"| **Files scanned** | {files_scanned} |\n")
            f.write(f"| **Findings** | {total} |\n")
            f.write(f"| **Highest risk** | {highest} |\n")
            f.write(f"| **Verdict** | {verdict} |\n")
            if compliance_list:
                f.write(f"| **Compliance alerts** | {compliance_str} |\n")
            f.write("\n")

    set_output("findings_count", str(total))
    set_output("risk_level", highest)
    set_output("verdict", verdict)
    set_output("compliance_alerts", compliance_str)

    uploaded = publish_run(all_findings, verdict)
    if verdict == "BLOCK":
        print(f"::error::SpiderCob blocked: {total} finding(s) at {highest} severity. Review annotations above.")
        sys.exit(1)

    if verdict == "REVIEW":
        reason = "report-only mode" if FAIL_ON == "NONE" else f"below fail threshold '{FAIL_ON}'"
        print(f"::warning::SpiderCob found {total} finding(s) for review ({reason}).")

    if not uploaded:
        sys.exit(1)

if __name__ == "__main__":
    main()
