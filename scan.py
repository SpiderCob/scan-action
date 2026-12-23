#!/usr/bin/env python3
"""
SpiderCob GitHub Action scanner.
Scans source files for secrets, PII, and vulnerabilities.
Outputs GitHub Actions annotations and sets step outputs.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Iterator

# ── Config from env ───────────────────────────────────────────────────────────

SCAN_PATH    = os.environ.get("SPIDERCOB_SCAN_PATH", ".")
FAIL_ON      = os.environ.get("SPIDERCOB_FAIL_ON", "HIGH").upper()
SCAN_TYPE    = os.environ.get("SPIDERCOB_SCAN_TYPE", "both").lower()
EXCLUDE      = [p.strip() for p in os.environ.get("SPIDERCOB_EXCLUDE", "").split(",") if p.strip()]
CHANGED_ONLY = os.environ.get("SPIDERCOB_CHANGED_ONLY", "false").lower() == "true"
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

def get_changed_files() -> list[Path]:
    """Get files changed in the current PR/push via git diff."""
    try:
        base = os.environ.get("GITHUB_BASE_REF", "HEAD~1")
        result = subprocess.run(
            ["git", "diff", "--name-only", "-z", f"origin/{base}...HEAD"],
            capture_output=True, check=True
        )
        return [Path(os.fsdecode(f)) for f in result.stdout.split(b"\0") if f]
    except Exception:
        return []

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
            except OSError:
                continue

def collect_files(root: Path, root_fd: int, scan_dir: Path) -> list[Path]:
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
            except OSError:
                continue
        return files
    if any(ignored(part) for part in root.parts):
        return []
    return list(walk_files(root_fd, Path()))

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

    workspace = Path.cwd()
    root = workspace / SCAN_PATH
    print("\n SpiderCob Security Scan")
    print(f"   Mode: {SCAN_TYPE} | Fail on: {FAIL_ON} | Changed only: {CHANGED_ONLY}\n")
    if not root.is_relative_to(workspace) or ".." in root.parts:
        raise SystemExit("::error::Scan path must be inside the workspace")

    scan_dir = root.relative_to(workspace)
    workspace_fd = open_directory(".")
    try:
        with open_directory_path(workspace_fd, scan_dir.parts) as root_fd:
            files = collect_files(root, root_fd, scan_dir)
            print(f"   Scanning {len(files)} files in {root}")
            for path in files:
                try:
                    text = read_scan_file(root_fd, path)
                except OSError:
                    continue
                yield str(scan_dir / path), text
    except OSError as exc:
        raise SystemExit("::error::Scan path must be an accessible directory without symlinks") from exc
    finally:
        os.close(workspace_fd)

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

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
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
                val  = f.get("value", "")
                gh_annotation(sev, rel, line, f"[SpiderCob] {name} ({sev}): {val}")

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
        verdict = "BLOCK" if SEVERITY_RANK.get(highest, 0) >= SEVERITY_RANK.get(FAIL_ON, 3) else "REVIEW"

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

    if verdict == "BLOCK":
        print(f"::error::SpiderCob blocked: {total} finding(s) at {highest} severity. Review annotations above.")
        sys.exit(1)

    if verdict == "REVIEW":
        print(f"::warning::SpiderCob found {total} finding(s) for review (below fail threshold '{FAIL_ON}').")

if __name__ == "__main__":
    main()
