from contextlib import redirect_stdout
import errno
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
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
                    self.assertEqual(scan.collect_files(target, root_fd, Path("source")), [Path("regular.txt")])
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
                    paths = scan.collect_files(root, root_fd, Path())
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
