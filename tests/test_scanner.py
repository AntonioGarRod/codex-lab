"""Offline regression and command line tests."""

import json
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from drupal_scanner.analysis import analyze
from drupal_scanner.readers import read_report

FIXTURES = Path(__file__).parent / "fixtures"
COMPOSER = FIXTURES / "composer.json"
TRIVY = FIXTURES / "trivy.json"


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.composer = read_report("demo", COMPOSER)
        self.trivy = read_report("demo", TRIVY)
        self.row = self.trivy[0]

    def test_merge_and_provenance(self):
        # The unmodified Composer fixture does not establish an installed version.
        self.assertIsNone(self.composer[0].installed_version)
        self.assertEqual(analyze(self.composer + self.trivy)["total"], 4)
        known = replace(self.composer[0], installed_version="2.0.0")
        report = analyze([known, self.composer[1], *self.trivy])
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["summary"], dict(critical=0, high=1, medium=0,
                                                 low=1, unknown=1))
        finding = next(f for f in report["findings"] if len(f["observations"]) == 2)
        self.assertEqual(finding["installed_version"], "2.0.0")
        a, b = finding["observations"]
        self.assertEqual((a["tool"], b["tool"]), ("composer", "trivy"))
        self.assertEqual(a["sources"][0]["remoteId"], "DEMO-1")
        self.assertEqual(a["affected_versions"], "<2.0.1")
        self.assertEqual(b["fixed_versions"], "2.0.1")
        self.assertEqual(b["target"], "composer.lock")

    def test_missing_fields(self):
        report = analyze(self.composer)
        self.assertEqual(report["summary"]["medium"], 1)
        self.assertEqual(report["findings"][1]["severity"], "unknown")
        self.assertIsNone(self.composer[1].fixed_versions)

    def test_project_package_version_boundaries(self):
        for change in (dict(project="site2"), dict(package="other"),
                       dict(installed_version="1")):
            with self.subTest(change=change):
                self.assertEqual(analyze([self.row, replace(self.row, **change)])["total"], 2)

    def test_ambiguous_version(self):
        rows = [self.row, self.composer[0], replace(self.row, installed_version="1")]
        self.assertEqual(analyze(rows)["total"], 3)
        self.assertEqual(analyze(rows[::-1])["total"], 3)

    def test_bridge_and_repeat(self):
        alias = replace(self.row, identifiers=["demo-1"])
        # A local remote ID cannot serve as a global alias across scanners.
        self.assertEqual(analyze([alias, self.row, self.composer[0], self.row])["total"], 3)
        ghsa = "GHSA-2345-6789-cfgh"
        alias = replace(self.row, identifiers=[ghsa])
        bridge = replace(self.composer[0], installed_version=self.row.installed_version,
                         identifiers=[ghsa, *self.row.identifiers])
        result = analyze([alias, self.row, bridge, self.row])
        self.assertEqual(result["total"], 1)
        self.assertEqual(len(result["findings"][0]["observations"]), 4)

    def test_insufficient_identity(self):
        for row in (replace(self.row, identifiers=[]), replace(self.row, package=None)):
            self.assertEqual(analyze([row, row])["total"], 2)


class InputTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "report.json"

    def test_empty_reports(self):
        for data in ({"advisories": []}, {"advisories": {}}, {"Results": []},
                     {"Results": [{"Target": "composer.lock", "Type": "composer",
                                   "Class": "lang-pkgs", "Vulnerabilities": None}]}):
            self.path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(read_report("demo", self.path), [])
        self.assertEqual(analyze([])["total"], 0)
        self.path.write_text('{"Results":[{},{"Vulnerabilities":null}]}', encoding="utf-8")
        with self.assertRaises(ValueError):
            read_report("demo", self.path)

    def test_invalid_reports(self):
        for raw in ("", "{", "[]", "{}", '{"Results":NaN}', '{"advisories":1}',
                    '{"Results":[{"Vulnerabilities":{}}]}',
                    '{"Results":[],"advisories":[]}', '{"advisories":{"p":[1]}}'):
            with self.subTest(raw=raw):
                self.path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_report("demo", self.path)

    def cli(self, path):
        return subprocess.run(
            [sys.executable, "-m", "drupal_scanner", "--report", "demo", COMPOSER,
             "--report", "demo", path, "--output", self.path],
            text=True, capture_output=True, check=False,
        )

    def test_export_and_no_overwrite(self):
        result = self.cli(TRIVY)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Findings: 4", result.stdout)
        original = self.path.read_bytes()
        self.assertEqual(json.loads(original)["total"], 4)
        self.assertEqual(self.cli(COMPOSER).returncode, 2)
        self.assertEqual(original, self.path.read_bytes())

    def test_missing_or_invalid_input(self):
        source = self.path.with_name("input.json")
        for raw in (None, "{", "{}"):
            if raw is not None:
                source.write_text(raw, encoding="utf-8")
            result = self.cli(source)
            self.assertEqual(result.returncode, 2)
            self.assertIn("report 2", result.stderr)
            self.assertNotIn(str(source), result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(self.path.exists())
