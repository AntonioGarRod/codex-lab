"""Synthetic and anonymized regressions for Composer Audit and Trivy JSON."""

import json
import os
import subprocess
import sys
import unittest
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

from drupal_scanner.readers import read_report


FIXTURES = Path(__file__).parent / "fixtures"
COMPOSER = FIXTURES / "composer-2.11.json"
TRIVY = FIXTURES / "trivy-0.77.json"


class ProfileTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "private-path.json"
        self.out = self.root / "output.json"

    def read(self, data):
        self.source.write_text(json.dumps(data), encoding="utf-8")
        return read_report("site", self.source)

    def cli(self, *files, seed=0):
        args = [sys.executable, "-B", "-m", "drupal_scanner"]
        for path in files:
            args.extend(["--report", "site", path])
        return subprocess.run([*args, "--output", self.out], capture_output=True,
                              env={**os.environ, "PYTHONHASHSEED": str(seed)}, timeout=5)

    def test_composer_empty_policy_sections(self):
        for section in ("cooldown", "filter"):
            for value in ([], {}):
                with self.subTest(section=section, value=value):
                    self.assertEqual(self.read({"advisories": [], section: value}), [])

    def test_policy_results_are_not_vulnerabilities(self):
        for key, value in (
            ("filter", {"demo/pkg": [{"packageName": "demo/pkg", "listName": "malware",
                                      "constraint": "<2", "id": None, "url": None,
                                      "source": None, "reason": None}]}),
            ("cooldown", {"demo/pkg": {"prettyVersion": "1.0", "source": "published-time",
                                        "releaseDate": "2025-01-01T00:00:00+00:00",
                                        "availableIn": "1 day"}}),
            ("ignored-advisories", {"demo/pkg": [{"advisoryId": "A"}]}),
            ("unreachable-repositories", ["private-value"]),
        ):
            with self.subTest(section=key), self.assertRaisesRegex(ValueError, "Composer.*" + key):
                self.read({"advisories": [], key: value})
        with self.assertRaisesRegex(ValueError, "Composer.*advisories"):
            self.read({"abandoned": [], "filter": [], "cooldown": []})

    def test_malformed_composer_policy_sections(self):
        for key in ("filter", "cooldown"):
            for value in (None, False, 0, "none", [{"advisoryId": "A"}],
                          {"p": []}, {"p": {"advisoryId": "A"}}):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.read({"advisories": [], key: value})

    def test_trivy_producer(self):
        for info in ({"Version": "0.77.0"}, {"Version": "dev"},
                     {"Version": "client", "Server": {"Version": "server"}}):
            with self.subTest(info=info):
                self.assertEqual(self.read({"Trivy": info, "Results": []}), [])
        for bad in (None, [], 77, "0.77.0", {"Version": False}, {"Version": None},
                    {"Version": " "}, {"Server": []}, {"Server": {"Version": 1}},
                    {"Vulnerabilities": []}, {"Server": {"VulnerabilityID": "bad"}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read({"Trivy": bad, "Results": []})

    def test_server_metadata_boundaries(self):
        server = {"Version": "dev", "VulnerabilityDB": {"Version": 2},
                  "JavaDB": None, "CheckBundle": {"Digest": "sha256:example"}}
        self.assertEqual(self.read({"Trivy": {"Server": server}, "Results": []}), [])
        for bad in ({"VulnerabilityDB": {"Version": False}}, {"JavaDB": []},
                    {"CheckBundle": {"Digest": 1}}, {"CheckBundle": {"Secrets": []}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read({"Trivy": {"Server": bad}, "Results": []})

    def test_fingerprint_is_evidence_only(self):
        item = {"VulnerabilityID": "CVE-2099-1111", "PkgName": "demo/pkg",
                "InstalledVersion": "1", "FixedVersion": None}
        entries = [item, dict(item, Fingerprint="first"), dict(item, Fingerprint="second")]
        doc = {"Results": [{"Type": "composer", "Vulnerabilities": entries}]}
        self.source.write_text(json.dumps(doc), encoding="utf-8")
        proc = self.cli(self.source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        finding, = json.loads(self.out.read_bytes())["findings"]
        self.assertEqual(finding["identifiers"], ["CVE-2099-1111"])
        self.assertCountEqual([row["details"].get("Fingerprint")
                               for row in finding["observations"]], [None, "first", "second"])
        for bad in (False, None, {}, [], "  "):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read({"Results": [{"Vulnerabilities": [dict(item, Fingerprint=bad)]}]})

    def test_individual_and_combined_exports(self):
        observations = []
        for path in (COMPOSER, TRIVY):
            proc = self.cli(path)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(self.out.read_bytes())
            self.out.unlink()
            self.assertEqual(data["schema_version"], 2)
            finding, = data["findings"]
            row, = finding["observations"]
            self.assertEqual(row["package"], "demo/module")
            observations.append(row)
        advisory, vuln = observations
        self.assertEqual(advisory["advisory_id"], "PKSA-abcd-1234-efgh")
        self.assertEqual(advisory["severity_status"], "missing")
        self.assertIsNone(advisory["installed_version"])
        self.assertEqual(vuln["identifiers"], [advisory["cve"]])
        self.assertEqual(vuln["installed_version"], "1.2.0")
        self.assertEqual(vuln["severity"], "HIGH")
        self.assertIsNone(vuln["fixed_versions"])
        expected = json.loads(TRIVY.read_bytes())["Results"][0]["Vulnerabilities"][0]
        for key in ("Fingerprint", "DataSource", "PkgID", "CVSS", "CweIDs", "Status"):
            self.assertEqual(vuln["details"][key], expected[key])
        proc = self.cli(COMPOSER, TRIVY)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        raw = self.out.read_bytes()
        data = json.loads(raw)
        self.assertEqual(data["total"], 2)
        self.assertCountEqual([o for f in data["findings"] for o in f["observations"]],
                              observations)
        self.out.unlink()
        self.assertEqual(self.cli(TRIVY, COMPOSER, seed=42).returncode, 0)
        self.assertEqual(raw, self.out.read_bytes())

    def test_project_reports_preserve_shared_cve(self):
        # Same package and CVE, but only Trivy reports the installed version.
        composer = FIXTURES / "composer-project.json"
        trivy = FIXTURES / "trivy-project.json"
        proc = self.cli(composer, trivy)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(self.out.read_bytes(), parse_float=Decimal)
        self.assertEqual((report["schema_version"], report["total"], report["occurrences"]),
                         (2, 2, 2))
        self.assertEqual(report["summary"]["medium"], 1)
        self.assertEqual(report["summary"]["high"], 1)
        rows = {}
        for finding in report["findings"]:
            row, = finding["observations"]
            self.assertEqual(row["package"], "example/extension")
            self.assertEqual(row["installed_version"], finding["installed_version"])
            rows[row["tool"]] = row
        advisory, vuln = rows["composer"], rows["trivy"]
        self.assertIsNone(advisory["installed_version"])
        self.assertEqual(advisory["advisory_id"], "PKSA-1234-abcd-efgh")
        self.assertEqual(advisory["cve"], "CVE-2099-8765")
        self.assertEqual(vuln["identifiers"], [advisory["cve"]])
        self.assertEqual((advisory["severity"], vuln["severity"]), ("medium", "HIGH"))
        self.assertEqual((vuln["installed_version"], vuln["fixed_versions"]), ("9.8.7", "9.8.8"))
        original, = json.loads(composer.read_bytes())["advisories"]["example/extension"]
        self.assertCountEqual(advisory["sources"], original["sources"])
        result, = json.loads(trivy.read_bytes(), parse_float=Decimal)["Results"]
        record, = result["Vulnerabilities"]
        for key in ("Fingerprint", "CVSS", "PkgIdentifier", "DataSource", "SeveritySource"):
            self.assertEqual(vuln["details"][key], record[key])
        self.assertNotIn("Metadata", vuln["details"])

    def test_reject_unsafe_auxiliary_findings(self):
        for key, value in (("Secrets", [{"RuleID": "test", "Match": "private-value"}]),
                           ("Misconfigurations", [{"Status": "FAIL"}]),
                           ("MisconfSummary", {"Failures": 1}),
                           ("ExperimentalModifiedFindings", [{"Type": "vulnerability"}]),
                           ("CryptoFindings", [{"ID": "test"}]),
                           ("Packages", [{"PkgName": "p", "InstalledVersion": "1", "CVSS": {}}])):
            for root in ({}, {"Trivy": {"Version": "dev"}}):
                with self.subTest(section=key, root=root), self.assertRaises(ValueError):
                    self.read({**root, "Results": [{"Vulnerabilities": [], key: value}]})

    def test_misplaced_package_evidence(self):
        for key, value in (("Fingerprint", "example"), ("Severity", "CRITICAL")):
            item = {"PkgName": "demo/pkg", "InstalledVersion": "1", key: value}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "misplaced"):
                self.read({"Results": [{"Packages": [item], "Vulnerabilities": []}]})

    def test_empty_trivy_sections_and_legacy_metadata(self):
        empty = dict(Packages=[], Misconfigurations=[], CryptoFindings=[], CryptoAssets=[],
                     MisconfSummary={"Successes": 1, "Failures": 0}, Vulnerabilities=[],
                     ExperimentalModifiedFindings=None, Licenses=None,
                     Secrets=[{"Title": "synthetic", "Severity": "HIGH"}])
        self.source.write_text(json.dumps({"Results": [empty]}), encoding="utf-8")
        proc = self.cli(self.source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"secret_descriptors=1", proc.stdout)
        self.assertEqual(json.loads(self.out.read_bytes())["total"], 0)

    def test_non_vulnerability_inventory_notice(self):
        self.source.write_text(json.dumps({"Results": [{"Vulnerabilities": [],
            "Licenses": [{"PkgName": "demo/pkg", "Name": "test", "Severity": "HIGH"}]}]}))
        proc = self.cli(COMPOSER, self.source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(b"abandoned=1", proc.stdout)
        self.assertIn(b"licenses=1", proc.stdout)
        self.assertEqual(json.loads(self.out.read_bytes())["total"], 1)

    def test_bounded_context_and_no_partial_output(self):
        key = "private-value\n\x1b[0m" + "x" * 2000
        for label, doc in (
            ("Composer root", {"advisories": [], key: "secret"}),
            ("Composer advisory", {"advisories": {"pkg": [{key: True}]}}),
            ("Composer source", {"advisories": {"pkg": [{"sources": [{key: 1}]}]}}),
            ("Trivy root", {"Results": [], key: 1}),
            ("Trivy producer", {"Results": [], "Trivy": {key: 1}}),
            ("Trivy result", {"Results": [{key: 1}]}),
            ("Trivy vulnerability", {"Results": [{"Vulnerabilities": [{key: 1}]}]}),
            ("Composer filter", {"advisories": [], "filter": {"pkg": [{}]}}),
            ("Composer cooldown", {"advisories": [], "cooldown": {"pkg": {}}}),
        ):
            with self.subTest(context=label):
                self.source.write_text(json.dumps(doc))
                proc = self.cli(FIXTURES / "trivy.json", self.source)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(b"report 2", proc.stderr)
                self.assertIn(label.encode(), proc.stderr)
                self.assertLessEqual(len(proc.stderr), 1024)
                self.assertNotIn(b"private", proc.stderr)
                self.assertNotIn(b"\x1b", proc.stderr)
                self.assertFalse(proc.stdout)
                self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_duplicate_keys_in_new_structures(self):
        for raw in ('{"advisories":[],"filter":[],"filter":[]}',
                    '{"Results":[],"Trivy":{"Version":"v","Version":"w"}}',
                    '{"Results":[{"Vulnerabilities":[{"PkgName":"x",'
                    '"Fingerprint":"a","Fingerprint":"b"}]}]}'):
            self.source.write_text(raw)
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                read_report("site", self.source)
