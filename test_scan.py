from contextlib import redirect_stdout
import errno
from http.client import InvalidURL, RemoteDisconnected
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import HTTPSHandler
import venv

import scan


SCAN_SCRIPT = Path(__file__).with_name("scan.py").resolve()
REQUIREMENTS = SCAN_SCRIPT.with_name("requirements.txt")


def git(root, *args):
    return subprocess.run(
        ["git", "-c", "user.name=Scan Test", "-c", "user.email=scan-test@example.invalid", *args],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout.strip()


class ScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        environment = tempfile.TemporaryDirectory()
        cls.addClassCleanup(environment.cleanup)
        builder = venv.EnvBuilder(with_pip=True)
        builder.create(environment.name)
        cls.python = builder.ensure_directories(environment.name).env_exe
        subprocess.run(
            [cls.python, "-m", "pip", "install", "--require-hashes", "-r", str(REQUIREMENTS)],
            check=True,
        )

    def run_scan(self, source=None, *, prepare=None, expect_outputs=True, **settings):
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace)
            if source is not None:
                (root / "sample.py").write_text(source, encoding="utf-8")
            if prepare is not None:
                prepare(root)
            output_path = root / "output.txt"
            env = {
                key: value for key, value in os.environ.items()
                if not key.startswith("SPIDERCOB_") and key not in (
                    "GITHUB_BASE_REF", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_STEP_SUMMARY",
                )
            }
            env.update(settings, GITHUB_OUTPUT=str(output_path))
            result = subprocess.run(
                [self.python, str(SCAN_SCRIPT)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
            )
            if not expect_outputs:
                self.assertFalse(output_path.exists(), result.stdout + result.stderr)
                return result, {}
            self.assertTrue(output_path.exists(), result.stdout + result.stderr)
            outputs = dict(
                line.split("=", 1)
                for line in output_path.read_text(encoding="utf-8").splitlines()
            )
            return result, outputs

    def test_hash_pinned_install_in_fresh_virtualenv(self):
        result = subprocess.run(
            [self.python, "-c", 'from importlib.metadata import version; print(version("spidercob"))'],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout.strip(), "0.3.0")
        subprocess.run([self.python, "-m", "pip", "check"], check=True)

    def test_code_finding_blocks_the_scan(self):
        result, outputs = self.run_scan(
            '\nkey = "AKIAIOSFODNN7EXAMPLE"\n', SPIDERCOB_SCAN_TYPE="code"
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error file=sample.py,line=2::[SpiderCob] aws_access_key", result.stdout)
        self.assertEqual(outputs["findings_count"], "1")
        self.assertEqual(outputs["risk_level"], "CRITICAL")
        self.assertEqual(outputs["verdict"], "BLOCK")

    def test_dlp_finding_below_threshold_reports_review(self):
        result, outputs = self.run_scan(
            '\nemail = "someone@example.com"\n', SPIDERCOB_SCAN_TYPE="dlp"
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning file=sample.py,line=2::[SpiderCob] email", result.stdout)
        self.assertEqual(outputs["findings_count"], "1")
        self.assertEqual(outputs["risk_level"], "MEDIUM")
        self.assertEqual(outputs["verdict"], "REVIEW")

    def test_fail_on_none_reports_findings_without_blocking(self):
        for source, count, risk, verdict in (
            ('key = "AKIAIOSFODNN7EXAMPLE"\n', "1", "CRITICAL", "REVIEW"),
            ("# clean\n", "0", "NONE", "ALLOW"),
        ):
            with self.subTest(verdict=verdict):
                result, outputs = self.run_scan(source, SPIDERCOB_SCAN_TYPE="code", SPIDERCOB_FAIL_ON="NONE")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(outputs["findings_count"], count)
                self.assertEqual(outputs["risk_level"], risk)
                self.assertEqual(outputs["verdict"], verdict)

    def test_publishing_errors_preserve_outputs_and_respect_upload_required(self):
        for required, exit_code in (("true", 1), ("false", 0)):
            with self.subTest(required=required):
                result, outputs = self.run_scan(
                    "# clean\n", SPIDERCOB_API_KEY="test-key",
                    SPIDERCOB_API_URL="http://portal.example", SPIDERCOB_UPLOAD_REQUIRED=required,
                )
                self.assertEqual(result.returncode, exit_code, result.stderr)
                self.assertEqual(outputs["verdict"], "ALLOW")

    def test_findings_have_only_masked_previews(self):
        access_key = "AKIAIOSFODNN7EXAMPLE"
        email = "someone@example.com"
        result, _ = self.run_scan(f'key = "{access_key}"\nemail = "{email}"\n')

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(
            "::error file=sample.py,line=1::[SpiderCob] aws_access_key (CRITICAL): AK****LE",
            result.stdout,
        )
        self.assertIn(
            "::warning file=sample.py,line=2::[SpiderCob] email (MEDIUM): so****om",
            result.stdout,
        )
        for raw in (access_key, email):
            self.assertNotIn(raw, result.stdout + result.stderr)

    def test_mask_value_handles_empty_and_short_values(self):
        self.assertEqual(scan.mask_value(""), "")
        self.assertEqual(scan.mask_value("12345678"), "****")
        self.assertNotEqual(scan.mask_value("****"), "****")

    def test_annotation_encodes_filename_without_adding_output_lines(self):
        def prepare(root):
            (root / "source%,\r\nfilename:.py").write_text(
                'key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8",
            )

        result, outputs = self.run_scan(prepare=prepare, SPIDERCOB_SCAN_TYPE="code")

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(outputs["findings_count"], "1")
        annotation_lines = [line for line in result.stdout.splitlines() if "[SpiderCob]" in line]
        self.assertEqual(len(annotation_lines), 1)
        self.assertTrue(annotation_lines[0].startswith(
            "::error file=source%25%2C%0D%0Afilename%3A.py,line=1::[SpiderCob] aws_access_key"
        ))
        self.assertNotIn("\nfilename:", result.stdout)

    def test_annotation_encodes_message_as_data(self):
        stdout = StringIO()
        with redirect_stdout(stdout):
            scan.gh_annotation("LOW", "test.py", 1, "finding: 10%,\r\nsecond line")
        self.assertEqual(
            stdout.getvalue(), "::notice file=test.py,line=1::finding: 10%25,%0D%0Asecond line\n",
        )

    def test_empty_workspace_allows_default_scan(self):
        result, outputs = self.run_scan()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanning 0 files", result.stdout)
        self.assertEqual(outputs, {
            "findings_count": "0",
            "risk_level": "NONE",
            "verdict": "ALLOW",
            "compliance_alerts": "None",
        })

    def test_full_scan_skips_symlinked_files_and_directories(self):
        with tempfile.TemporaryDirectory() as outside:
            outside_dir = Path(outside)
            payload = 'key = "AKIAIOSFODNN7EXAMPLE"\n'
            (outside_dir / "source.py").write_text(payload, encoding="utf-8")

            def prepare(root):
                ignored_dir = root / ".ignored"
                ignored_dir.mkdir()
                (ignored_dir / "source.py").write_text(payload, encoding="utf-8")
                (root / "linked-local.py").symlink_to(ignored_dir / "source.py")
                (root / "linked-local-dir").symlink_to(ignored_dir, target_is_directory=True)
                (root / "linked-outside.py").symlink_to(outside_dir / "source.py")
                (root / "linked-outside-dir").symlink_to(outside_dir, target_is_directory=True)
                (root / "broken.py").symlink_to(root / "missing.py")

            result, outputs = self.run_scan("# regular file\n", prepare=prepare)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanning 1 files", result.stdout)
        self.assertEqual(outputs["findings_count"], "0")

    def test_explicit_scan_path_is_scanned_even_if_hidden_or_ignored(self):
        def write(path):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

        for scan_path in ("visible", ".config", "./.config/", ".config/nested", "visible/.hidden", "build"):
            with self.subTest(scan_path=scan_path):
                def prepare(root):
                    target = root / scan_path
                    write(target / "app.py")
                    write(target / ".skipped" / "app.py")
                    write(target / "node_modules" / "app.py")

                result, outputs = self.run_scan(
                    prepare=prepare, SPIDERCOB_SCAN_PATH=scan_path, SPIDERCOB_SCAN_TYPE="code",
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Scanning 1 files", result.stdout)
                self.assertIn(f"::error file={Path(scan_path) / 'app.py'},line=1::", result.stdout)
                self.assertEqual(outputs["verdict"], "BLOCK")

    def test_hidden_workspace_ancestor_does_not_skip_files(self):
        with tempfile.TemporaryDirectory(prefix=".hidden-") as workspace:
            (Path(workspace) / "app.py").write_text("# regular file\n", encoding="utf-8")
            root_fd = scan.open_directory(workspace)
            try:
                with patch.object(scan, "CHANGED_ONLY", False):
                    self.assertEqual(scan.collect_files(root_fd, Path()), [Path("app.py")])
            finally:
                os.close(root_fd)

    def test_hidden_scan_path_keeps_symlink_and_traversal_protections(self):
        with tempfile.TemporaryDirectory() as outside:
            outside_dir = Path(outside)
            (outside_dir / "source.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

            def prepare(root):
                config = root / ".config"
                config.mkdir()
                (config / "app.py").write_text("# regular file\n", encoding="utf-8")
                (config / "linked.py").symlink_to(outside_dir / "source.py")
                (config / "linked-dir").symlink_to(outside_dir, target_is_directory=True)
                (root / ".linked").symlink_to(outside_dir, target_is_directory=True)

            result, outputs = self.run_scan(prepare=prepare, SPIDERCOB_SCAN_PATH=".config")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Scanning 1 files", result.stdout)
            self.assertEqual(outputs["findings_count"], "0")

            for path in (".linked", ".config/linked-dir", ".config/../..", str(outside_dir)):
                with self.subTest(path=path):
                    result, _ = self.run_scan(
                        prepare=prepare, expect_outputs=False, SPIDERCOB_SCAN_PATH=path,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("::error::Scan path must be", result.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root can read files regardless of permissions")
    def test_unreadable_paths_fail_with_incomplete_coverage_and_no_outputs(self):
        for unreadable, scan_path in (
            ("read-case/app.py", "read-case"),
            ("read-case/nested/app.py", "."),
            ("read-case/nested", "read-case"),
            ("read-case", "read-case"),
            ("read-case", "read-case/nested"),
        ):
            with self.subTest(unreadable=unreadable, scan_path=scan_path):
                def prepare(root):
                    (root / "read-case" / "nested").mkdir(parents=True)
                    for name in ("app.py", "nested/app.py", "clean.py"):
                        (root / "read-case" / name).write_text('print("hello")\n', encoding="utf-8")
                    (root / unreadable).chmod(0)
                    self.addCleanup(lambda path=root / unreadable: path.exists() and path.chmod(0o700))

                result, _ = self.run_scan(
                    prepare=prepare, expect_outputs=False, SPIDERCOB_SCAN_PATH=scan_path,
                )
                named = scan_path if scan_path.startswith(unreadable) else unreadable
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f": {named}. Scan coverage is incomplete", result.stderr)
                self.assertNotIn("Verdict", result.stdout)

    @unittest.skipIf(os.geteuid() == 0, "root can read files regardless of permissions")
    def test_unreadable_changed_file_is_named(self):
        def prepare(root):
            git(root, "init")
            git(root, "commit", "--allow-empty", "-m", "Base")
            (root / "app.py").write_text('print("hello")\n', encoding="utf-8")
            git(root, "add", "app.py")
            git(root, "commit", "-m", "Change")
            (root / "app.py").chmod(0)

        result, _ = self.run_scan(prepare=prepare, expect_outputs=False, SPIDERCOB_CHANGED_ONLY="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::Cannot read a changed file: app.py. Scan coverage is incomplete", result.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root can read files regardless of permissions")
    def test_unreadable_entries_outside_coverage_are_ignored(self):
        def prepare(root):
            for name in (".hidden.py", "image.bin"):
                (root / name).write_text("content", encoding="utf-8")
                (root / name).chmod(0)

        result, outputs = self.run_scan("# regular file\n", prepare=prepare)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs["verdict"], "ALLOW")

    def test_readable_clean_file_and_empty_directory_pass(self):
        for source, count in (('print("hello")\n', 1), (None, 0)):
            with self.subTest(count=count):
                def prepare(root):
                    (root / "read-case").mkdir()
                    if source:
                        (root / "read-case" / "app.py").write_text(source, encoding="utf-8")

                result, outputs = self.run_scan(prepare=prepare, SPIDERCOB_SCAN_PATH="read-case")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"Scanning {count} files", result.stdout)
                self.assertEqual(outputs["verdict"], "ALLOW")

    def test_refuses_invalid_scan_root(self):
        def prepare(root):
            (root / "source").mkdir()
            (root / "source" / "nested").mkdir()
            (root / "linked").symlink_to(root / "source", target_is_directory=True)

        for path in ("linked", "linked/nested", "../", "missing", "", "/"):
            with self.subTest(path=path):
                result, _ = self.run_scan(
                    prepare=prepare, expect_outputs=False, SPIDERCOB_SCAN_PATH=path,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::Scan path must be", result.stderr)

    def test_rejects_existing_file_as_scan_path(self):
        result, _ = self.run_scan(
            "# regular file\n", expect_outputs=False, SPIDERCOB_SCAN_PATH="sample.py",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::Scan path must be", result.stderr)

    def test_rejects_absolute_path_even_inside_workspace(self):
        with (
            patch.object(scan, "SCAN_PATH", str(Path.cwd())),
            self.assertRaisesRegex(SystemExit, "::error::Scan path must be a relative directory"),
        ):
            list(scan.scan_files())

    def test_invalid_modes_fail_without_outputs(self):
        for setting, input_name in {
            "SPIDERCOB_SCAN_TYPE": "scan_type",
            "SPIDERCOB_FAIL_ON": "fail_on",
            "SPIDERCOB_CHANGED_ONLY": "changed_files_only",
        }.items():
            with self.subTest(setting=setting):
                result, _ = self.run_scan(expect_outputs=False, **{setting: "invalid-value"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"::error::{input_name} must be", result.stderr)
                self.assertNotIn("invalid-value", result.stdout + result.stderr)

    def test_git_errors_fail_closed(self):
        def one_commit(root):
            git(root, "init")
            git(root, "commit", "--allow-empty", "-m", "Base")

        for prepare, settings in (
            (None, {}),
            (one_commit, {}),
            (one_commit, {"GITHUB_BASE_REF": "missing"}),
            (one_commit, {"PATH": ""}),
        ):
            with self.subTest(prepare=prepare, settings=settings):
                result, _ = self.run_scan(
                    prepare=prepare, expect_outputs=False, SPIDERCOB_CHANGED_ONLY="true", **settings,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::Cannot discover changed files", result.stderr)
                self.assertIn("fetch-depth: 0", result.stderr)

    def test_invalid_event_data_fails_closed(self):
        for payload, diagnostic in (
            (None, "Cannot read"),
            ("{", "Cannot read"),
            ("[]", "Cannot read"),
            ('{"before": "malformed"}', "missing valid base or head"),
            (json.dumps({"before": "0" * 40, "after": "a" * 40}), "has no base or head"),
        ):
            with self.subTest(diagnostic=diagnostic, payload=payload):
                def prepare(root):
                    git(root, "init")
                    for message in ("Base", "Empty"):
                        git(root, "commit", "--allow-empty", "-m", message)
                    if payload is not None:
                        (root / "event.json").write_text(payload, encoding="utf-8")

                result, _ = self.run_scan(
                    prepare=prepare, expect_outputs=False, SPIDERCOB_CHANGED_ONLY="true",
                    GITHUB_EVENT_NAME="push", GITHUB_EVENT_PATH="event.json",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::", result.stderr)
                self.assertIn(diagnostic, result.stderr)

    def test_successful_empty_diff_allows_scan(self):
        def prepare(root):
            git(root, "init")
            for message in ("Base", "Empty"):
                git(root, "commit", "--allow-empty", "-m", message)

        result, outputs = self.run_scan(
            'key = "AKIAIOSFODNN7EXAMPLE"\n', prepare=prepare,
            SPIDERCOB_CHANGED_ONLY="TrUe", SPIDERCOB_SCAN_TYPE="CoDe", SPIDERCOB_FAIL_ON="hIgH",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanning 0 files", result.stdout)
        self.assertEqual(outputs["verdict"], "ALLOW")

    def test_changed_scan_uses_event_range_and_workspace_relative_paths(self):
        for event in ("fallback", "pr-ref", "pull_request", "pull_request_target", "push"):
            with self.subTest(event=event):
                def prepare(root):
                    git(root, "init")
                    git(root, "commit", "--allow-empty", "-m", "Base")
                    base = git(root, "rev-parse", "HEAD")
                    git(root, "update-ref", "refs/remotes/origin/base", base)
                    source = root / "source"
                    source.mkdir()
                    for filepath in (source / "sample.py", root / "outside.py"):
                        filepath.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
                    git(root, "add", "source", "outside.py")
                    git(root, "commit", "-m", "Changed files")
                    head = git(root, "rev-parse", "HEAD")
                    if event not in ("fallback", "pull_request_target"):
                        git(root, "commit", "--allow-empty", "-m", "More recent commit")
                    if event in ("pull_request", "pull_request_target"):
                        payload = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
                    else:
                        payload = {"before": base, "after": git(root, "rev-parse", "HEAD")}
                    (root / "event.json").write_text(json.dumps(payload), encoding="utf-8")

                settings = {}
                if event in ("pr-ref", "pull_request_target"):
                    settings["GITHUB_BASE_REF"] = "base"
                if event not in ("pr-ref", "fallback"):
                    settings.update(GITHUB_EVENT_NAME=event, GITHUB_EVENT_PATH="event.json")
                result, outputs = self.run_scan(
                    prepare=prepare, SPIDERCOB_CHANGED_ONLY="true", SPIDERCOB_SCAN_PATH="source",
                    SPIDERCOB_SCAN_TYPE="code", **settings,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("::error file=source/sample.py,line=1::", result.stdout)
                self.assertEqual(outputs["findings_count"], "1")
                self.assertEqual(outputs["verdict"], "BLOCK")

    def test_push_rejects_checkout_ahead_of_event(self):
        def prepare(root):
            git(root, "init")
            git(root, "commit", "--allow-empty", "-m", "Base")
            before = git(root, "rev-parse", "HEAD")
            sample = root / "sample.py"
            sample.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
            git(root, "add", "sample.py")
            git(root, "commit", "-m", "Push")
            after = git(root, "rev-parse", "HEAD")
            sample.write_text("# removed credential\n", encoding="utf-8")
            git(root, "commit", "-am", "Post-push change")
            (root / "event.json").write_text(json.dumps({"before": before, "after": after}), encoding="utf-8")

        result, _ = self.run_scan(
            prepare=prepare, expect_outputs=False, SPIDERCOB_CHANGED_ONLY="true",
            GITHUB_EVENT_NAME="push", GITHUB_EVENT_PATH="event.json",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::Changed-file scanning on push requires HEAD", result.stderr)

    def test_pr_target_rejects_base_checkout(self):
        def prepare(root):
            git(root, "init")
            git(root, "commit", "--allow-empty", "-m", "Base")
            base = git(root, "rev-parse", "HEAD")
            git(root, "commit", "--allow-empty", "-m", "Head")
            head = git(root, "rev-parse", "HEAD")
            git(root, "checkout", "--detach", base)
            payload = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
            (root / "event.json").write_text(json.dumps(payload), encoding="utf-8")

        result, _ = self.run_scan(
            prepare=prepare, expect_outputs=False, SPIDERCOB_CHANGED_ONLY="true",
            GITHUB_EVENT_NAME="pull_request_target", GITHUB_EVENT_PATH="event.json", GITHUB_BASE_REF="base",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::Changed-file scanning on pull_request_target", result.stderr)

    def test_changed_files_are_relative_to_workspace_and_cannot_escape_scan_root(self):
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace).resolve()
            target = root / "source"
            target.mkdir()
            (target / "regular.txt").write_text("regular content", encoding="utf-8")
            (root / "outside.py").write_text("outside content", encoding="utf-8")
            (target / "linked.py").symlink_to(root / "outside.py")
            (target / "linked-dir").symlink_to(root, target_is_directory=True)
            paths = [
                Path("source/regular.txt"), Path("source/linked.py"),
                Path("source/linked-dir/outside.py"), Path("outside.py"),
                Path("source/../outside.py"), root / "outside.py",
                Path("source/missing.py"),
            ]
            root_fd = scan.open_directory(target)
            try:
                with (
                    patch.object(scan, "CHANGED_ONLY", True),
                    patch.object(scan, "get_changed_files", return_value=paths),
                ):
                    self.assertEqual(scan.collect_files(root_fd, Path("source")), [Path("regular.txt")])
            finally:
                os.close(root_fd)

    def test_changed_files_fail_on_unexpected_filesystem_errors(self):
        with (
            patch.object(scan, "SCAN_PATH", "."),
            patch.object(scan, "CHANGED_ONLY", True),
            patch.object(scan, "get_changed_files", return_value=[Path("sample.py")]),
            patch.object(scan.os, "stat", side_effect=PermissionError(errno.EACCES, "Denied")),
            self.assertRaisesRegex(SystemExit, "::error::Cannot inspect changed paths"),
        ):
            list(scan.scan_files())

    def test_changed_file_read_errors_fail_closed(self):
        with (
            patch.object(scan, "SCAN_PATH", "."),
            patch.object(scan, "CHANGED_ONLY", True),
            patch.object(scan, "collect_files", return_value=[Path("sample.py")]),
            patch.object(scan, "read_scan_file", side_effect=PermissionError(errno.EACCES, "Denied")),
            redirect_stdout(StringIO()),
            self.assertRaisesRegex(SystemExit, "::error::Cannot read a changed file"),
        ):
            list(scan.scan_files())

    def test_changed_files_scan_skips_symlink_entries(self):
        def prepare(root):
            def git(*args):
                subprocess.run(
                    ["git", "-c", "user.name=Scan Test", "-c", "user.email=scan-test@example.invalid", *args],
                    cwd=root, check=True, capture_output=True,
                )

            git("init")
            git("commit", "--allow-empty", "-m", "Base")
            git("update-ref", "refs/remotes/origin/base", "HEAD")
            source = root / "source"
            source.mkdir()
            (source / "normal file.py").write_text("# regular file\n", encoding="utf-8")
            (source / "changed-dir").mkdir()
            (source / "changed-dir" / "nested.py").write_text("# regular file\n", encoding="utf-8")
            (source / "linked.py").symlink_to("../outside.py")
            git("add", "source")
            git("commit", "-m", "Changed paths")
            payload = 'key = "AKIAIOSFODNN7EXAMPLE"\n'
            (root / "outside.py").write_text(payload, encoding="utf-8")
            (root / "outside-dir").mkdir()
            (root / "outside-dir" / "nested.py").write_text(payload, encoding="utf-8")
            (source / "changed-dir").rename(root / "original-dir")
            (source / "changed-dir").symlink_to("../outside-dir", target_is_directory=True)

        result, outputs = self.run_scan(
            prepare=prepare, GITHUB_BASE_REF="base", SPIDERCOB_SCAN_PATH="source",
            SPIDERCOB_CHANGED_ONLY="true",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanning 1 files", result.stdout)
        self.assertEqual(outputs["findings_count"], "0")

    def test_read_refuses_file_or_parent_replaced_by_symlink(self):
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace)
            leaf = root / "leaf.py"
            parent = root / "parent"
            target = root / ".target"
            for directory in (parent, target):
                directory.mkdir()
                (directory / "nested.py").write_text("nested content", encoding="utf-8")
            leaf.write_text("original content", encoding="utf-8")

            root_fd = scan.open_directory(root)
            try:
                with patch.object(scan, "CHANGED_ONLY", False):
                    paths = scan.collect_files(root_fd, Path())
                self.assertCountEqual(paths, [Path("leaf.py"), Path("parent/nested.py")])
                leaf.unlink()
                leaf.symlink_to(target / "nested.py")
                parent.rename(root / ".original-parent")
                parent.symlink_to(target, target_is_directory=True)
                for path in paths:
                    with self.subTest(path=path), self.assertRaises(OSError):
                        scan.read_scan_file(root_fd, path)
            finally:
                os.close(root_fd)


class PublishRunTest(unittest.TestCase):
    def setUp(self):
        self.env = {
            "SPIDERCOB_API_URL": "https://portal.example/",
            "SPIDERCOB_API_KEY": "test-key",
            "GITHUB_REPOSITORY": "owner/repository",
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_JOB": "scan",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF_NAME": "main",
        }
        environment = patch.dict(os.environ, self.env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.stdout = StringIO()
        output = redirect_stdout(self.stdout)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_publishes_redacted_findings(self):
        raw_value = "sensitive-test-value"
        findings = [{"type": "secret", "severity": "HIGH", "_file": "src/sample.py", "line": 3, "value": raw_value}]
        with patch.object(scan, "build_opener") as opener:
            self.assertTrue(scan.publish_run(findings, "BLOCK"))

        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://portal.example/api/v1/scan/runs")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("X-api-key"), self.env["SPIDERCOB_API_KEY"])
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertNotIn(raw_value.encode(), request.data)
        self.assertEqual(json.loads(request.data), {
            "project_slug": "owner--repository",
            "run_id": "123-2-scan",
            "source": "github_action",
            "commit_sha": self.env["GITHUB_SHA"],
            "ref": "main",
            "status": "failed",
            "findings": [{
                "rule_id": "secret", "severity": "HIGH", "file_path": "src/sample.py",
                "line_number": 3, "message": "SpiderCob detected secret", "redacted_snippet": "[REDACTED]",
            }],
        })

    def test_publishes_empty_runs_with_project_override_and_distinct_job_ids(self):
        os.environ["SPIDERCOB_PROJECT_SLUG"] = "existing-project"
        with patch.object(scan, "build_opener") as opener:
            self.assertTrue(scan.publish_run([], "ALLOW"))
            os.environ["GITHUB_JOB"] = "other-scan"
            self.assertTrue(scan.publish_run([], "ALLOW"))

        payloads = [json.loads(call.args[0].data) for call in opener.return_value.open.call_args_list]
        self.assertEqual([p["run_id"] for p in payloads], ["123-2-scan", "123-2-other-scan"])
        for payload in payloads:
            self.assertEqual(payload["project_slug"], "existing-project")
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["findings"], [])

    def test_rejects_invalid_portal_urls_before_request(self):
        os.environ["SPIDERCOB_UPLOAD_REQUIRED"] = "true"
        for url in (
            "http://portal.example", "https://[invalid", "https://@portal.example",
            "https://portal.example:bad", "https://portal.example?query=1",
            "https://portal.example#fragment", "",
        ):
            with self.subTest(url=url), patch.dict(os.environ, SPIDERCOB_API_URL=url):
                with patch.object(scan, "build_opener") as opener:
                    self.assertFalse(scan.publish_run([], "ALLOW"))
                    opener.assert_not_called()

    def test_missing_git_metadata_prevents_request(self):
        os.environ["SPIDERCOB_UPLOAD_REQUIRED"] = "true"
        for field in ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF_NAME"):
            with self.subTest(field=field), patch.dict(os.environ, {field: ""}):
                with patch.object(scan, "build_opener") as opener:
                    self.assertFalse(scan.publish_run([], "ALLOW"))
                    opener.assert_not_called()
        self.assertIn("Project slug, Git commit, and ref are required.", self.stdout.getvalue())

    def test_upload_required_controls_network_error_without_leaking_details(self):
        for required, level, error in ((True, "error", URLError), (False, "warning", InvalidURL)):
            with self.subTest(required=required), patch.object(scan, "build_opener") as opener:
                os.environ["SPIDERCOB_UPLOAD_REQUIRED"] = str(required).lower()
                opener.return_value.open.side_effect = error(self.env["SPIDERCOB_API_KEY"])
                self.assertEqual(scan.publish_run([], "ALLOW"), not required)
                self.assertIn(f"::{level}::SpiderCob run not uploaded.", self.stdout.getvalue())
                self.assertNotIn(self.env["SPIDERCOB_API_KEY"], self.stdout.getvalue())

    def test_remote_disconnect_respects_upload_required(self):
        for required, expected, level in (("false", True, "warning"), ("true", False, "error")):
            with self.subTest(required=required), patch.dict(os.environ, SPIDERCOB_UPLOAD_REQUIRED=required):
                with patch.object(scan, "build_opener") as opener, redirect_stdout(StringIO()) as output:
                    opener.return_value.open.side_effect = RemoteDisconnected("Remote end closed connection")
                    self.assertIs(scan.publish_run([], "ALLOW"), expected)
                    self.assertIn(f"::{level}::SpiderCob run not uploaded.", output.getvalue())

    def test_without_api_key_publishing_is_a_noop(self):
        del os.environ["SPIDERCOB_API_KEY"]
        os.environ["SPIDERCOB_UPLOAD_REQUIRED"] = "true"
        with patch.object(scan, "build_opener") as opener:
            self.assertTrue(scan.publish_run([], "ALLOW"))
            opener.assert_not_called()
        self.assertEqual(self.stdout.getvalue(), "")

    def test_does_not_follow_redirects(self):
        def redirect_response(handler, request):
            return handler.parent.error(
                "http", request, BytesIO(), 302, "Found", {"location": "https://other.example"},
            )

        os.environ["SPIDERCOB_UPLOAD_REQUIRED"] = "true"
        with patch.object(HTTPSHandler, "https_open", autospec=True, side_effect=redirect_response) as transport:
            self.assertFalse(scan.publish_run([], "ALLOW"))
            transport.assert_called_once()
        self.assertIn("::error::SpiderCob run not uploaded.", self.stdout.getvalue())
