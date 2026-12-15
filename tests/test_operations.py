"""CLI regressions for file safety, resource budgets and diagnostics."""

import json
import os
import resource
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

CLI = [sys.executable, "-m", "drupal_scanner"]


def restrict_output():
    resource.setrlimit(resource.RLIMIT_FSIZE, (192, 192))


class OperationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "source.json"
        self.out = self.root / "result.json"
        self.source.write_bytes(Path("tests/fixtures/trivy.json").read_bytes())
        self.args = CLI + ["--report", "site", str(self.source), "--output", str(self.out)]

    def cli(self, *extra, **options):
        return subprocess.run([*self.args, *extra], timeout=3, capture_output=True,
                              text=True, **options)

    def test_write_failure(self):
        result = self.cli(preexec_fn=restrict_output)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(self.cli().returncode, 0)

    def test_fifo(self):
        self.source = self.root / "fifo"
        os.mkfifo(self.source)
        self.args[5] = str(self.source)
        try:
            result = self.cli()
        except subprocess.TimeoutExpired:
            self.fail("Blocked opening a FIFO")
        self.assertEqual(result.returncode, 2)
        self.assertIn("regular", result.stderr)

    def test_input_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        self.args[5] = str(link)
        self.assertEqual(self.cli().returncode, 2)
        self.assertFalse(self.out.exists())

    def test_output_links(self):
        for target in (self.source, self.root / "absent"):
            self.out.symlink_to(target)
            self.assertEqual(self.cli().returncode, 2)
            self.assertTrue(self.out.is_symlink())
            self.out.unlink()
        self.assertFalse((self.root / "absent").exists())

    def test_concurrent_publication(self):
        procs = [subprocess.Popen(self.args, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) for _ in range(4)]
        for process in procs:
            process.communicate(timeout=5)
        self.assertEqual(sorted(p.returncode for p in procs), [0, 2, 2, 2])
        self.assertEqual(json.loads(self.out.read_bytes())["total"], 2)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.out})

    def test_private_export(self):
        self.assertEqual(self.cli(umask=0o022).returncode, 0)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)

    def test_diagnostics(self):
        self.source.write_text(json.dumps({"advisories": {"demo\nBAD\x1b[0m": False}}))
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("\nBAD", result.stderr)
        self.assertNotIn("\x1b", result.stderr)

    def test_limits(self):
        for option, value in (("input-bytes", "64"), ("observations", "1"),
                              ("field-length", "12"), ("output-bytes", "200")):
            with self.subTest(option=option):
                result = self.cli("--max-" + option, value)
                self.assertEqual(result.returncode, 2)
                self.assertIn("limit exceeded", result.stderr)
                self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_cumulative_limits(self):
        for option, value in (("observations", 3), ("input-bytes", self.source.stat().st_size)):
            with self.subTest(option=option):
                result = self.cli("--report", "another", str(self.source),
                                  "--max-" + option, str(value))
                self.assertEqual(result.returncode, 2)
                self.assertIn("limit exceeded", result.stderr)
                self.assertFalse(self.out.exists())

    def test_timeout_policy(self):
        workflow = Path(".github/workflows/tests.yml").read_text()
        self.assertRegex(workflow, r"timeout-minutes: [1-9]\d*")

    def test_directory_descriptor_closed(self):
        from unittest.mock import patch
        from drupal_scanner.readers import read_report

        descriptor = os.open(self.root, os.O_RDONLY)
        with patch("os.open", return_value=descriptor):
            with self.assertRaises((ValueError, OSError)):
                read_report("site", self.root)
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_repeated_output_rejected(self):
        second = self.root / "second"
        self.assertEqual(self.cli("--output", str(second)).returncode, 2)
        self.assertFalse(second.exists())
        self.assertFalse(self.out.exists())

    def test_exact_limit_boundaries(self):
        size = self.source.stat().st_size
        self.assertEqual(self.cli("--max-input-bytes", str(size),
                                  "--max-observations", "2").returncode, 0)
        expected = self.out.read_bytes()
        self.out.unlink()
        self.assertEqual(self.cli("--max-output-bytes", str(len(expected))).returncode, 0)
        self.assertEqual(self.out.read_bytes(), expected)

    def test_cli_order(self):
        extra = ["--report", "site", "tests/fixtures/composer.json"]
        self.assertEqual(self.cli(*extra).returncode, 0)
        expected = self.out.read_bytes()
        self.out.unlink()
        self.args = CLI + extra + self.args[len(CLI):]
        self.assertEqual(self.cli().returncode, 0)
        self.assertEqual(self.out.read_bytes(), expected)

    def test_long_target_and_invalid_limits(self):
        data = json.loads(self.source.read_bytes())
        data["Results"][0]["Target"] = "x" * 4097
        self.source.write_text(json.dumps(data))
        self.assertIn("field length limit exceeded", self.cli().stderr)
        self.assertEqual(self.cli("--max-field-length", "0").returncode, 2)
        self.assertFalse(self.out.exists())
        self.assertEqual(self.cli("--max-field-length", "4097").returncode, 0)

    def test_input_growth_after_stat(self):
        from unittest.mock import patch
        from drupal_scanner.models import Limits
        from drupal_scanner.readers import Budget, read_report

        # A concurrent append can race the initial st_size check.
        limit = self.source.stat().st_size
        with patch("os.read", return_value=b"x" * (limit + 1)):
            with self.assertRaisesRegex(ValueError, "input byte limit"):
                read_report("site", self.source, Budget(Limits(input_bytes=limit)))
