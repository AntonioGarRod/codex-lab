"""Regression cases from the independent reviews of ebf6f2c and 8f0e39a."""
import errno
import itertools
import json
import os
import random
import subprocess
import sys
import time
import unittest
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from drupal_scanner.analysis import analyze
from drupal_scanner.export import publish
from drupal_scanner.readers import read_report
from tests.test_integrity import composer, result, vulnerability

CVE = "CVE-2099-1111"
GHSA = "GHSA-2345-6789-cfgh"
PKSA = "PKSA-1234-abcd-efgh"
NO_ID = {"PkgName": "synthetic/pkg", "InstalledVersion": "1.0", "Severity": "CRITICAL",
         "CweIDs": ["CWE-79"], "CVSS": {"synthetic": {"V3Score": 9.1}}}
LOW = dict(vulnerability(version="2"), PkgName="synthetic/other")


def trivy(*results):
    return {"SchemaVersion": 2, "Results": list(results)}


class ReviewTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "input"
        self.out = self.root / "output"

    def write(self, data):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.source.write_bytes(raw)

    def read(self, data, project="demo"):
        self.write(data)
        return read_report(project, self.source)

    def cli(self, *extra, seed=0, script=None):
        command = ["-m", "drupal_scanner"] if script is None else ["-c", script]
        return subprocess.run(
            [sys.executable, "-B", *command, "--report", "demo", self.source,
             "--output", self.out, *extra], capture_output=True, timeout=8,
            env={**os.environ, "PYTHONHASHSEED": str(seed)})

    def test_pair_matrix(self):
        # A match needs same-field agreement without a same-field veto.
        options = [x for x in itertools.product([None, "X", "Y"], repeat=2) if any(x)]
        pairs = list(itertools.combinations_with_replacement(options, 2))
        self.assertEqual(len(pairs), 36)
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                agree = any(x and x == y for x, y in zip(a, b))
                veto = any(x and y and x != y for x, y in zip(a, b))
                expected = 1 if agree and not veto else 2
                rows = self.read(composer(*[
                    dict(advisoryId=p, cve=c, severity="critical")
                    for p, c in (a, b)]))
                data = analyze(rows)
                self.assertEqual(data, analyze(rows[::-1]))
                self.assertEqual(data["summary"]["critical"], expected)
                self.assertEqual(data["total"], expected)
                self.assertEqual(sum(len(f["observations"]) for f in data["findings"]), 2)

    def test_namespace_preservation(self):
        rows = self.read(composer(dict(advisoryId="X", cve="X")))
        finding, = analyze(rows)["findings"]
        self.assertEqual({(q["namespace"], q["value"]) for q in finding["identity"]},
                         {("composer", "X"), ("composer:cve", "X")})
        self.assertEqual(finding["observations"][0]["identifiers"], ["X", "X"])

    def test_transitive_veto(self):
        a = dict(advisoryId="X", cve="X")
        b = dict(advisoryId="Y", cve="X")
        c = dict(advisoryId="X")
        for group in itertools.permutations([a, b, c]):
            data = analyze(self.read(composer(*group, a)))
            self.assertEqual(sorted(len(f["observations"]) for f in data["findings"]),
                             [1, 1, 2])
        rows = self.read(composer(a, c, dict(cve="X")))
        self.assertEqual(analyze(rows)["total"], 1)
        a, b = [dict(advisoryId=key, cve=CVE) for key in ("A", "B")]
        rows = self.read(composer(a, b, dict(cve=CVE), a, b))
        data = analyze(rows)
        self.assertEqual(data, analyze(rows[::-1]))
        self.assertEqual(sorted(len(f["observations"]) for f in data["findings"]),
                         [1, 2, 2])

    def test_authorities(self):
        authorities = ["a", "b", "a", None, "unknown"]
        for tool in ("trivy", "composer"):
            for identifier, expected in (("LOCAL-42", 3), (CVE, 1)):
                with self.subTest(tool=tool, identifier=identifier):
                    if tool == "trivy":
                        doc = trivy(result(*[
                            dict(vulnerability(identifier), DataSource={"ID": a})
                            for a in authorities]))
                    else:
                        doc = composer(*[
                            dict(advisoryId=identifier, composerRepository=a)
                            for a in authorities])
                    report = analyze(self.read(doc))
                    self.assertEqual(report["total"], expected)
                    if expected == 3:
                        self.assertEqual({f["identity"][0]["authority"]
                                          for f in report["findings"]}, {"a", "b", None})

    def test_no_authority_bridge(self):
        rows = self.read(composer(*[
            dict(advisoryId="A", cve=CVE, composerRepository=a) for a in ("one", "two")],
            dict(cve=CVE)))
        self.assertEqual(analyze(rows)["total"], 3)
        rows = self.read(composer(*[
            dict(cve="local", composerRepository=a) for a in ("one", "two")]))
        self.assertEqual(analyze(rows)["total"], 2)

    def test_cross_tool_alias(self):
        doc = composer(dict(installedVersion="1", advisoryId=PKSA, cve=CVE,
                            sources=[dict(name="example", remoteId=GHSA)]))
        records = [vulnerability(v) for v in (CVE, GHSA, PKSA)]
        report = analyze(self.read(doc) + self.read(trivy(result(*records))))
        self.assertEqual((report["total"], report["occurrences"]), (1, 2))
        self.assertEqual(len(report["findings"][0]["observations"]), 4)

    def test_scope_by_group_membership(self):
        rows = []
        scopes = itertools.product(["a", "b"], ["composer", "npm"],
                                   ["lang-pkgs", "os-pkgs"], ["p", "q"], ["1", "1.0", "2"])
        for project, kind, category, package, version in scopes:
            item = dict(vulnerability(version=version), PkgName=package)
            rows.extend(self.read(trivy(*[
                dict(result(item, kind=kind, target=t), Class=category)
                for t in ("a", "b", "b")]), project))
        data = analyze(rows)
        self.assertEqual((data["total"], data["occurrences"]), (48, 96))
        for finding in data["findings"]:
            self.assertEqual(finding["targets"], ["a", "b"])
            self.assertEqual(len(finding["observations"]), 3)
            scopes = {(o["project"], o["ecosystem"], o["class"], o["package"],
                       o["installed_version"]) for o in finding["observations"]}
            self.assertEqual(len(scopes), 1)

    def test_global_valid_and_almost_valid(self):
        for value in (CVE, GHSA, PKSA, "CVE-2099-123", "CVE-٢٠٩٩-1111",
                      "CVE-2099-1000 ", "GHSA-0000-2345-cfgh", "PKSA-demo-0001"):
            doc = trivy(result(vulnerability(value), vulnerability(value.lower())))
            self.assertEqual(analyze(self.read(doc))["total"],
                             1 if value in (CVE, GHSA, PKSA) else 2)

    def test_source_disambiguation(self):
        a, b = [dict(name=name, remoteId="42") for name in ("a", "b")]
        rows = self.read(composer(*[dict(sources=s) for s in
                                     ([a], [b], [a, a], [a, b], [a, b])]))
        data = analyze(rows)
        self.assertEqual((data["total"], data["occurrences"]), (4, 5))

    def test_misplaced_records(self):
        item = vulnerability()
        context = dict(Target="t", Type="composer", Class="lang-pkgs")
        for section in ("Packages", "Secrets", "Licenses", "Misconfigurations",
                        "CustomResources"):
            for extra in ({}, {"Vulnerabilities": []}, {"Vulnerabilities": [item]}):
                with self.subTest(section=section, extra=extra), self.assertRaises(ValueError):
                    self.read(trivy({**context, **extra, section: [item]}))
        for value in ([{"advisoryId": "A"}], {"p": [{"advisoryId": "A"}]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.read({"advisories": [], "abandoned": value})

    def test_legitimate_metadata(self):
        doc = trivy(dict(result(), Packages=[{"Name": "p", "Version": "1"}],
                         Secrets=[{"Severity": "HIGH", "Title": "synthetic"}],
                         MisconfSummary={"Successes": 1}, Licenses=[{"PkgName": "p"}]))
        doc["Metadata"] = {"example": {"VulnerabilityID": "literal"}}
        self.assertFalse(self.read(doc))
        self.assertFalse(self.read({"advisories": [], "abandoned": {"p": "replacement"}}))

    def test_inventory_misplaced_without_id(self):
        context = dict(Target="composer.lock", Type="composer", Class="lang-pkgs")
        for label, fields in (("omitted", {}), ("null", {"Vulnerabilities": None}),
                              ("empty", {"Vulnerabilities": []}),
                              ("mixed", {"Vulnerabilities": [LOW]})):
            with self.subTest(section=label):
                self.out = self.root / label
                self.write(trivy(dict(context, Packages=[NO_ID], **fields)))
                proc = self.cli()
                self.assertEqual(proc.returncode, 2)
                self.assertIn(b"misplaced vulnerability", proc.stderr)
                self.assertFalse(proc.stdout)
                self.assertFalse(self.out.exists())
                self.assertFalse(list(self.root.glob(".dss-*")))

    def test_inventory_evidence(self):
        package = {"PkgName": "synthetic/pkg", "InstalledVersion": "1.0"}
        for key in ("CVSS", "CweIDs"):
            item = {**package, key: NO_ID[key]}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "misplaced"):
                self.read(trivy(dict(result(), Packages=[item])))
        for extra in ({"VulnerabilityID": "CVE-2099-1112"}, {"FixedVersion": "2.0"}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "misplaced"):
                self.read(trivy(dict(result(), Packages=[dict(NO_ID, **extra)])))

    def test_inventory_correct_placement(self):
        for entries in ([NO_ID], [NO_ID, LOW]):
            with self.subTest(count=len(entries)):
                data = analyze(self.read(trivy(result(*entries))))
                self.assertEqual(data["total"], len(entries))
                self.assertEqual(data["summary"]["critical"], 1)
                self.assertEqual(data["summary"]["low"], len(entries) - 1)
                critical, = [f for f in data["findings"] if f["severity"] == "critical"]
                observation, = critical["observations"]
                self.assertEqual(observation["details"]["CVSS"],
                                 {"synthetic": {"V3Score": Decimal("9.1")}})
                self.assertEqual(observation["details"]["CweIDs"], NO_ID["CweIDs"])

    def test_inventory_metadata(self):
        package = {"Name": "synthetic/pkg", "Version": "1.0"}
        license_info = {"PkgName": "synthetic/pkg", "Severity": "HIGH", "Name": "test"}
        identity = {"PkgName": "synthetic/pkg", "InstalledVersion": "1.0"}
        for fields in (dict(Packages=[package]), dict(Licenses=[license_info]),
                       dict(Packages=[dict(package, Custom=NO_ID)]),
                       dict(Packages=[identity]),
                       dict(CustomResources=[dict(identity, CweIDs=[])])):
            with self.subTest(section=fields):
                self.assertFalse(self.read(trivy(dict(result(), **fields))))

    def test_inventory_rejects_later_result_before_publication(self):
        self.write(trivy(result(LOW), dict(result(), Packages=[NO_ID])))
        proc = self.cli()
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(proc.stdout)
        self.assertFalse(self.out.exists())
        self.assertFalse(list(self.root.glob(".dss-*")))

    def test_decimal_preservation(self):
        raw = (b'{"Results":[{"Vulnerabilities":[{"PkgName":"p","Custom":'
               b'{"big":9007199254740993.0,"tiny":1e-400,"array":[0.10000000000000001]}}]}]}')
        self.write(raw)
        self.assertEqual(self.cli().returncode, 0)
        data = json.loads(self.out.read_bytes(), parse_float=Decimal)
        self.assertEqual(data["findings"][0]["observations"][0]["details"]["Custom"],
                         json.loads(raw, parse_float=Decimal)["Results"][0]
                         ["Vulnerabilities"][0]["Custom"])

    def test_precision_bounds(self):
        def read_number(number):
            return self.read(b'{"Results":[],"Metadata":{"n":' + number + b'}}')
        for number in (b"9" * 100, b"1e-512", b"1e512", b"0." + b"9" * 99):
            self.assertEqual(read_number(number), [])
        for number in (b"9" * 101, b"1e-513", b"1e513", b"1." + b"9" * 100,
                       b"1e" + b"9" * 1024):
            with self.subTest(number=number[:12]), self.assertRaises(ValueError):
                read_number(number)

    def test_unknowns_and_raw_evidence(self):
        marks = [None, "N/A", " Unknown ", "-", "NONE", "null"]
        doc = trivy(*[result(dict(vulnerability(version=m), AffectedVersions=m),
                             target=m) for m in marks])
        report = analyze(self.read(doc))
        self.assertEqual((report["total"], report["occurrences"]), (1, len(marks)))
        finding, = report["findings"]
        self.assertIsNone(finding["installed_version"])
        self.assertEqual(finding["targets"], [])
        for key in ("installed_version", "affected_versions", "target"):
            self.assertCountEqual([o[key] for o in finding["observations"]], marks)
        self.assertEqual(analyze(self.read(trivy(
            result(vulnerability(version=None), vulnerability(version="1")))))["total"], 2)

        variants = [(None, None), (None, "<2"), (None, "<2"), (None, ">4"),
                    ("1", "<2"), ("1", None), ("1.0", "<2")]
        rows = self.read(composer(*[dict(cve=CVE, installedVersion=v, affectedVersions=r)
                                    for v, r in variants]))
        data = analyze(rows)
        self.assertEqual((data["total"], data["occurrences"]), (5, 7))

    def test_missing_and_placeholder_keys(self):
        records = []
        for mark in (None, "-", " N/A ", "nOnE", "nULl", "  unknown"):
            records.append(result(vulnerability(mark), vulnerability(mark)))
            item = dict(vulnerability(), PkgName=mark)
            records.extend([result(item, item), result(vulnerability(), vulnerability(),
                                                       kind=mark)])
        self.assertEqual(analyze(self.read(trivy(*records)))["total"], 36)

    def test_severity_quality(self):
        values = ["LOW", "CRITCAL", None, "unknown", "N/A"]
        doc = trivy(result(*[dict(vulnerability(), Severity=v) for v in values]))
        report = analyze(self.read(doc))
        self.assertEqual(report["summary"]["low"], 1)
        self.assertEqual(report["severity_quality"],
                         {"missing": 1, "unknown": 2, "unrecognized": 1})
        finding, = report["findings"]
        self.assertCountEqual([o["severity"] for o in finding["observations"]], values)
        self.assertCountEqual([o["severity_status"] for o in finding["observations"]],
                              ["known", "unrecognized", "missing", "unknown", "unknown"])
        self.assertIn(b"unrecognized=1", self.cli().stdout)
        raw = ["  moderate ", " Critical ", "low", "OTHER", None, "HIGH"]
        doc = trivy(result(*[dict(vulnerability(), Severity=v) for v in raw]))
        report = analyze(self.read(doc))
        self.assertEqual(report["summary"]["critical"], 1)
        finding, = report["findings"]
        self.assertCountEqual([o["severity"] for o in finding["observations"]], raw)

    def test_bad_later_report(self):
        self.write(trivy(result(vulnerability())))
        bad = self.root / "later"
        for raw in (b'{"advisories":[],"Results":[]}',
                    b'{"SchemaVersion":true,"Results":[]}',
                    b'{"Results":[],"Metadata":{"x":"\\udc00"}}',
                    b'{"Results":[{"Vulnerabilities":[{"PkgName":{}}]}]}',
                    b'{"Results":[{"ExperimentalModifiedFindings":[{}]}]}',
                    b'{"advisories":[],"ignored-advisories":[{}]}',
                    b'{"advisories":{"p":[{"advisoryId":"X","installedVersion":false}]}}',
                    b'{"Results":[],"Metadata":{"a":1,"\\u0061":2}}',
                    b'{"Results":[],"Metadata":{"x":"\xff"}}',
                    b'{"Results":[],"Metadata":{"n":Infinity}}',
                    b'{"advisories":[],"abandoned":[{"advisoryId":"X"}]}'):
            bad.write_bytes(raw)
            self.assertEqual(self.cli("--report", "demo", bad).returncode, 2)
            self.assertFalse(self.out.exists())

    def test_depth(self):
        for depth in (64, 65, 2000):
            n = depth - 2
            raw = b'{"Results":[],"Metadata":{"x":' + b'[' * n + b'0' + b']' * n + b'}}'
            if depth == 64:
                self.assertFalse(self.read(raw))
            else:
                with self.assertRaises(ValueError):
                    self.read(raw)

    def test_permutation(self):
        rng = random.Random(434)
        records = [result(dict(vulnerability(v), Custom={"n": n, "z": ["Ω", n]},
                               DataSource={"ID": "test"}), target=t)
                   for n, v, t in itertools.product(range(3), [CVE, GHSA, PKSA, "X", "-"],
                                                    ["a", "b", None])]
        other = self.root / "composer"
        aliases = [dict(advisoryId=x, cve=y, installedVersion="1", severity="moderate",
                        sources=[dict(name="demo", remoteId=GHSA)])
                   for x, y in (("A", CVE), ("A", "CVE-2099-2222"), ("B", CVE), (PKSA, CVE))]
        expected = None
        for seed in range(16):
            rng.shuffle(records)
            rng.shuffle(aliases)
            other.write_bytes(json.dumps(composer(*aliases)).encode())
            self.write(trivy(*records))
            self.assertEqual(self.cli("--report", "demo", other, seed=seed).returncode, 0)
            raw = self.out.read_bytes()
            data = json.loads(raw)
            self.assertEqual(sum(len(f["observations"]) for f in data["findings"]), 49)
            if expected is not None:
                self.assertEqual(raw, expected)
            expected = raw
            self.out.unlink()

    def test_bytes_boundaries_unicode(self):
        data = analyze(self.read(trivy(result(dict(vulnerability(), Title="😀" * 4096)))))
        publish(data, self.out, 100000)
        raw = self.out.read_bytes()
        self.out.unlink()
        with self.assertRaises(ValueError):
            publish(data, self.out, len(raw) - 1)
        publish(data, self.out, len(raw))
        self.assertEqual(self.out.read_bytes(), raw)

    def test_prelink_failure(self):
        self.write(trivy(result(vulnerability())))
        for operation in ("fsync", "fchmod", "link"):
            with self.subTest(operation=operation), patch(
                    "os." + operation, side_effect=OSError(errno.EIO, "synthetic")):
                with self.assertRaises(OSError):
                    publish({}, self.out, 100)
                self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_same_file_and_hard_link(self):
        self.write(trivy(result(vulnerability())))
        os.link(self.source, self.out)
        original = self.source.read_bytes()
        for destination in (self.source, self.out):
            with self.assertRaises(FileExistsError):
                publish({}, destination, 100)
            self.assertEqual(self.source.read_bytes(), original)
            self.assertTrue(self.source.samefile(self.out))

    def test_descriptor_on_replacement(self):
        self.write(trivy(result(vulnerability())))
        other = self.root / "other"
        other.write_bytes(b'{"Results":[]}')
        read = os.read

        def replace(fd, size):
            if other.exists():
                os.replace(other, self.source)
            return read(fd, size)

        with patch("os.read", side_effect=replace):
            self.assertEqual(len(read_report("p", self.source)), 1)
        self.assertEqual(read_report("p", self.source), [])

    def test_link_at_publish(self):
        self.write(trivy())
        original = os.link

        def insert_link(old, new):
            self.out.symlink_to(self.source)
            return original(old, new)

        with patch("os.link", side_effect=insert_link), self.assertRaises(FileExistsError):
            publish({}, self.out, 100)
        self.assertTrue(self.out.is_symlink())
        self.assertFalse(list(self.root.glob(".dss-*")))

    def test_post_publish_status(self):
        self.write(trivy(result(vulnerability())))
        proc = self.cli(script="""
import sys
from pathlib import Path
from drupal_scanner.__main__ import main

def fail_cleanup(event, args):
    if event == 'os.remove' and Path(args[0]).name.startswith('.dss-'):
        raise PermissionError('synthetic cleanup fault')

sys.addaudithook(fail_cleanup)
main()
""")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(self.out.read_bytes())["total"], 1)
        self.assertTrue(next(self.root.glob(".dss-*")).samefile(self.out))
        self.assertIn(b"already published", proc.stderr)
        self.assertEqual(self.cli().returncode, 2)

    def test_diagnostics(self):
        key = b"private-marker" + b"x" * 8192
        for data in (b'{"Results":[],"' + key + b'":1,"' + key + b'":2}',
                     b'{"advisories":{"private-marker":false}}',
                     b'{"Results":[],"private-marker":true}'):
            self.write(data)
            proc = self.cli()
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn(b"private-marker", proc.stderr[:1024])
            self.assertLessEqual(len(proc.stderr), 1024)
            self.assertFalse(self.out.exists())

    def test_summary_only(self):
        rows = self.read(trivy(result(vulnerability(), vulnerability())))
        full = analyze(rows)
        self.assertEqual(analyze(rows, include_findings=False),
                         {k: v for k, v in full.items() if k != "findings"})

    def test_ci(self):
        workflow = Path(".github/workflows/tests.yml").read_text()
        for version in ("3.12", "3.13", "3.14"):
            self.assertIn(f'"{version}"', workflow)
        for action in ("checkout", "setup-python"):
            self.assertRegex(workflow, rf"uses: actions/{action}@[a-f0-9]{{40}}\b")
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn("contents: read", workflow)

    def test_partial_trivy_context(self):
        for bad in (dict(Target="N/A"), dict(Type="-"), dict(MisconfSummary=False),
                    dict(Packages=[{"Vulnerabilities": [vulnerability()]}])):
            entry = {"Target": "t", "Type": "composer", "Class": "lang-pkgs"}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.read(trivy({**entry, **bad}))

    def test_safe_errors(self):
        self.write(trivy())
        for option in ("--private-marker", "--max-input-bytes=private-marker"):
            proc = self.cli(option)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn(b"private-marker", proc.stderr)
        self.out.write_bytes(b"existing")
        proc = self.cli()
        self.assertIn(b"not published", proc.stderr)
        self.assertNotIn(bytes(self.out), proc.stderr)
        self.assertEqual(self.out.read_bytes(), b"existing")

    def test_memory_error(self):
        self.write(trivy())
        proc = self.cli(script="""
from unittest.mock import patch
from drupal_scanner.__main__ import main
with patch('drupal_scanner.__main__.analyze', side_effect=MemoryError):
    main()
""")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertIn(b"memory", proc.stderr)
        self.assertFalse(self.out.exists())

    def test_auxiliary_boundaries(self):
        for doc in ({"advisories": [], "abandoned": {"advisoryId": "A", "severity": "low"}},
                    dict(trivy(), BOM=False),
                    trivy(result(dict(vulnerability(), DataSource={"ID": []}))),
                    composer({"advisoryId": "A", "composerRepository": []})):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                self.read(doc)
        extra = {"Name": "p", "Custom": {"VulnerabilityID": "an example"}}
        self.assertFalse(self.read(trivy(dict(result(), Packages=[extra]))))
        self.assertFalse(self.read(dict(trivy(), BOM={"components": []})))

    def test_many_writers_observed(self):
        self.write(trivy(result(*[vulnerability(str(i)) for i in range(1200)])))
        writers = [subprocess.Popen(
            [sys.executable, "-B", "-m", "drupal_scanner", "--report", f"p{i}",
             self.source, "--output", self.out], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) for i in range(8)]
        sample = None
        try:
            for _ in range(1000):
                if self.out.exists():
                    raw = self.out.read_bytes()
                    if sample is not None:
                        self.assertEqual(raw, sample)
                    sample = raw
                if all(p.poll() is not None for p in writers):
                    break
                time.sleep(0.01)
            self.assertEqual(sorted(p.wait(timeout=3) for p in writers), [0] + [2] * 7)
        finally:
            for proc in writers:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        raw = self.out.read_bytes()
        if sample is not None:
            self.assertEqual(raw, sample)
        data = json.loads(raw)
        self.assertEqual(data["total"], 1200)
        self.assertEqual(len({f["project"] for f in data["findings"]}), 1)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(self.root.glob(".dss-*")))
