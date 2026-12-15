"""Regression cases for report integrity and conservative identity."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from drupal_scanner.analysis import analyze
from drupal_scanner.readers import read_report


def result(*entries, kind="composer", target="composer.lock"):
    return {"Type": kind, "Class": "lang-pkgs", "Target": target,
            "Vulnerabilities": list(entries)}


def vulnerability(identifier="CVE-2099-1111", version="1"):
    return {"PkgName": "demo", "InstalledVersion": version,
            "VulnerabilityID": identifier, "Severity": "LOW"}


def composer(*entries):
    return {"advisories": {"demo": list(entries)}}


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "report.json"

    def read(self, data):
        raw = data if isinstance(data, str) else json.dumps(data)
        self.path.write_text(raw, encoding="utf-8")
        return read_report("site", self.path)

    def test_partial_trivy(self):
        for bad in ({}, vulnerability(), {"vulnerabilities": [vulnerability()]},
                    {"Target": 8}, {"Vulnerabilities": [{}]},
                    {"Type": 42, "Vulnerabilities": []}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read({"Results": [result(vulnerability()), bad]})

    def test_incomplete_composer(self):
        for bad in (composer({}), composer({"advisoryID": "PKSA-A"}),
                    {"advisories": [], "ignored-advisories": {"demo": [{}]}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(bad)

    def test_duplicate_keys(self):
        for raw in ('{"Results":[{}],"Results":[]}',
                    '{"advisories":{"demo":[{"advisoryId":"X"}],"demo":[]}}',
                    '{"Results":[{"Vulnerabilities":[{"PkgName":"x",'
                    '"Severity":"CRITICAL","Severity":"LOW"}]}]}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "duplicate"):
                self.read(raw)

    def test_schema_version(self):
        for version in (999, 1, None, "2", 2.0, True):
            with self.subTest(version=version), self.assertRaises(ValueError):
                self.read({"SchemaVersion": version, "Results": []})

    def test_ecosystems(self):
        rows = self.read({"Results": [result(vulnerability(), kind=kind)
                                      for kind in ("npm", "pip", None)]})
        report = analyze(rows)
        self.assertEqual(report["total"], 3)
        self.assertEqual({f["ecosystem"] for f in report["findings"]},
                         {"npm", "pip", None})
        self.assertTrue(all(o["class"] == "lang-pkgs" and "type" in o
                            for f in report["findings"] for o in f["observations"]))

    def test_local_sources(self):
        rows = self.read(composer(*[
            {"advisoryId": f"PKSA-{i}", "cve": f"CVE-2099-{i}",
             "sources": [{"name": source, "remoteId": "42"}]}
            for i, source in ((1111, "one"), (2222, "two"))]))
        report = analyze(rows)
        self.assertEqual(report["total"], 2)
        self.assertEqual({f["observations"][0]["sources"][0]["name"]
                          for f in report["findings"]}, {"one", "two"})

    def test_conflicting_bridge(self):
        rows = self.read(composer(
            {"advisoryId": "A", "cve": "CVE-2099-1111"},
            {"advisoryId": "B", "cve": "CVE-2099-2222"},
            {"advisoryId": "A", "cve": "CVE-2099-2222"}))
        self.assertEqual(analyze(rows)["total"], 3)
        self.assertEqual(analyze(rows[::-1]), analyze(rows))

    def test_cross_version_bridge(self):
        rows = self.read(composer(
            {"advisoryId": "A", "installedVersion": "1"},
            {"advisoryId": "B", "installedVersion": "1"},
            {"advisoryId": "A", "cve": "B", "installedVersion": "2"}))
        self.assertEqual(analyze(rows)["total"], 3)

    def test_unknown_version(self):
        rows = self.read(composer({"affectedVersions": "<2", "severity": "critical",
                                   "cve": "CVE-2099-1111"}))
        rows += self.read({"Results": [result(vulnerability(version="3"))]})
        report = analyze(rows)
        self.assertEqual(report["total"], 2)
        self.assertEqual({(f["installed_version"], f["severity"])
                          for f in report["findings"]}, {(None, "critical"), ("3", "low")})

    def test_target_occurrences(self):
        rows = self.read({"Results": [result(vulnerability(), target=t)
                                      for t in ("a", "b", "b")]})
        report = analyze(rows)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report.get("occurrences"), 2)
        finding = report["findings"][0]
        self.assertEqual(finding["targets"], ["a", "b"])
        self.assertEqual(len(finding["observations"]), 3)

    def test_order_and_schema(self):
        rows = self.read({"Results": [result(vulnerability("B"), vulnerability("A")),
                                      result(vulnerability("A"), target="other")]})
        self.assertEqual(analyze(rows), analyze(rows[::-1]))
        self.assertEqual(analyze(rows)["schema_version"], 2)

    def test_opaque_ids(self):
        for a, b in (("ß", "SS"), ("x", "X"), ("N/A", "N/A")):
            with self.subTest(ids=(a, b)):
                rows = self.read({"Results": [result(vulnerability(a), vulnerability(b))]})
                self.assertEqual(analyze(rows)["total"], 2)

    def test_normalize_cve_only_for_matching(self):
        rows = self.read({"Results": [result(vulnerability(), vulnerability("cve-2099-1111"))]})
        finding, = analyze(rows)["findings"]
        self.assertEqual(finding["identifiers"], ["CVE-2099-1111"])
        self.assertEqual({o["identifiers"][0] for o in finding["observations"]},
                         {"CVE-2099-1111", "cve-2099-1111"})

    def test_immutable_observation(self):
        row, = self.read({"Results": [result(vulnerability())]})
        identifiers = ["A"]
        copied = replace(row, identifiers=identifiers)
        identifiers.append("B")
        self.assertEqual(tuple(copied.identifiers), ("A",))
        self.assertIsInstance(row.identifiers, tuple)
        hash(copied)

    def test_conflicting_package_classes(self):
        a = result(vulnerability())
        b = dict(a, Class="os-pkgs")
        self.assertEqual(analyze(self.read({"Results": [a, b]}))["total"], 2)

    def test_unknown_version_conflicting_ranges(self):
        rows = self.read(composer({"advisoryId": "A", "affectedVersions": "<2"},
                                  {"advisoryId": "A", "affectedVersions": ">=3"}))
        self.assertEqual(analyze(rows)["total"], 2)

    def test_unrecognized_fields(self):
        for bad in (composer({"advisoryId": "A", "severty": "critical"}),
                    {"Results": [result(dict(vulnerability(), severity="CRITICAL"))]},
                    {"Results": [dict(result(), Class="secret")]},
                    {"Results": [], "Metadata": []},
                    {"advisories": [], "abandoned": 3}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(bad)

    def test_additional_evidence(self):
        row = dict(vulnerability(), Title="Unicode Ω", References=["synthetic"])
        data = analyze(self.read({"Results": [result(row)]}))
        observation = data["findings"][0]["observations"][0]
        self.assertEqual(observation.get("details"),
                         {"Title": "Unicode Ω", "References": ["synthetic"]})

    def test_valid_empty_and_missing_ids(self):
        empty = {"Target": "demo", "Type": "composer", "Class": "lang-pkgs"}
        self.assertEqual(self.read({"Results": [empty]}), [])
        rows = self.read({"Results": [result({"PkgName": "demo"}, {"PkgName": "demo"})]})
        self.assertEqual(analyze(rows)["total"], 2)

    def test_source_only(self):
        def source(name):
            return {"sources": [{"name": name, "remoteId": "42"}]}
        rows = self.read(composer(source("one"), source("two"), source("one")))
        self.assertEqual(analyze(rows)["total"], 2)

    def test_cross_version_global_alias(self):
        ghsa = "GHSA-2345-6789-cfgh"
        rows = self.read({"Results": [result(vulnerability(), vulnerability(ghsa))]})
        rows += self.read(composer({"installedVersion": "2", "cve": "CVE-2099-1111",
                                    "sources": [{"name": "example", "remoteId": ghsa}]}))
        self.assertEqual(analyze(rows)["total"], 3)

    def test_opaque_fields_do_not_share_a_namespace(self):
        rows = self.read(composer({"advisoryId": "42"}, {"cve": "42"}))
        self.assertEqual(analyze(rows)["total"], 2)

    def test_incomplete_ancillary_sections(self):
        for bad in ({"Results": [dict(result(), Packages="invalid")]},
                    {"Results": [dict(result(), ExperimentalModifiedFindings=False)]},
                    {"Results": [], "ArtifactName": []},
                    composer({"advisoryId": "A", "title": []})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(bad)

    def test_invalid_unicode_and_numbers(self):
        for bad in ({"Results": [], "Metadata": {"x": "\ud800"}},
                    '{"Results":[],"Metadata":{"x":1e999}}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(bad)

    def test_bad_labels_and_missing_remote_id(self):
        for bad in ({"advisories": {" ": []}}, composer({"packageName": "other"}),
                    composer({"sources": [{"name": "example"}]})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(bad)
        with self.assertRaisesRegex(ValueError, "blank"):
            read_report(" ", self.path)

    def test_nesting_limit(self):
        nested = "[" * 65 + "0" + "]" * 65
        with self.assertRaisesRegex(ValueError, "depth limit"):
            self.read('{"Results":[],"Metadata":{"deep":' + nested + '}}')
