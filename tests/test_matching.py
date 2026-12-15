"""Cross-check union-find against an independent pairwise graph traversal."""

import itertools
import random
import unittest
from collections import defaultdict

from drupal_scanner.matching import components
from drupal_scanner.models import Observation, Source


def reference(rows):
    # The generator uses only these two families, plus opaque IDs.
    def keys(row):
        result = set()
        for value in row.identifiers:
            if value.lower().startswith("cve-"):
                result.add(("CVE", value.upper()))
            elif value.startswith("GHSA-"):
                result.add(("GHSA", value))
            else:
                result.add((row.tool, value))
        if not result and row.sources:
            source, = row.sources
            result.add(("source:" + source.name, source.remote_id))
        return frozenset(result)

    def scope(row):
        category = "lang-pkgs" if row.tool == "composer" else row.trivy_class
        return (row.project, row.package, row.ecosystem, category,
                row.installed_version, None if row.installed_version else row.affected_versions)

    ids = [keys(row) for row in rows]
    adjacent = [set() for _ in rows]
    for i, j in itertools.combinations(range(len(rows)), 2):
        if not rows[i].package or not rows[i].ecosystem:
            continue
        if scope(rows[i]) == scope(rows[j]) and ids[i] & ids[j]:
            adjacent[i].add(j)
            adjacent[j].add(i)

    groups = []
    remaining = set(range(len(rows)))
    while remaining:
        stack = [remaining.pop()]
        cluster = []
        values = defaultdict(set)
        while stack:
            i = stack.pop()
            cluster.append(i)
            for namespace, value in ids[i]:
                values[namespace].add(value)
            stack.extend(adjacent[i] & remaining)
            remaining.difference_update(adjacent[i])
        conflict = any(len(options) > 1 for options in values.values())
        buckets = defaultdict(list)
        for i in cluster:
            buckets[ids[i] if conflict else None].append(rows[i].path)
        groups.extend(sorted(bucket) for bucket in buckets.values())
    return sorted(groups)


class MatchingTests(unittest.TestCase):
    def test_reference_graphs(self):
        rng = random.Random(926)
        names = ["CVE-2099-1111", "cve-2099-1111", "CVE-2099-2222",
                 "GHSA-2345-6789-cfgh", "a", "A"]
        for trial in range(1500):
            rows = []
            for index in range(rng.randrange(25)):
                tool = rng.choice(["trivy", "composer"])
                ecosystem = "composer" if tool == "composer" else rng.choice(
                    ["composer", "composer", "pip", None])
                ids = tuple(rng.choices(names, k=rng.randrange(4)))
                rows.append(Observation(
                    rng.choice(["p", "p", "q"]), tool, str(index),
                    rng.choice(["x", "x", "y", None]), ids,
                    installed_version=rng.choice([None, "1", "1", "2"]),
                    affected_versions=rng.choice(["<2", None]),
                    target=rng.choice(["a", "b"]), ecosystem=ecosystem,
                    trivy_class=rng.choice(["lang-pkgs", "lang-pkgs", "os-pkgs"]),
                    sources=(Source(rng.choice(["one", "two"]), "42"),)
                    if not ids and tool == "composer" else (),
                ))
            expected = reference(rows)
            for order in range(4):
                if order:
                    rng.shuffle(rows)
                actual = sorted(sorted(r.path for r in group) for group in components(rows))
                self.assertEqual(actual, expected, (trial, order))
