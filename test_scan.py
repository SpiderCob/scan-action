from contextlib import redirect_stdout
from io import StringIO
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
                if not key.startswith("SPIDERCOB_") and key != "GITHUB_STEP_SUMMARY"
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

        for path in ("linked", "linked/nested", "../"):
            with self.subTest(path=path):
                result, _ = self.run_scan(
                    prepare=prepare, expect_outputs=False, SPIDERCOB_SCAN_PATH=path,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::Scan path must be", result.stderr)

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
