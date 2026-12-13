"""Conservative alias matching inside exact package and version scopes."""

import re
from collections import defaultdict

from .models import Observation

GLOBAL = re.compile(
    r"(CVE)-[0-9]{4}-[0-9]{4,}|(GHSA)-[23456789cfghjmpqrvwx]{4}"
    r"(?:-[23456789cfghjmpqrvwx]{4}){2}|(PKSA)(?:-[a-z0-9]{4}){3}",
    re.ASCII | re.IGNORECASE,
)
PLACEHOLDERS = {"", "-", "n/a", "none", "null", "unknown"}
type Token = tuple[str, str]


def usable(text):
    return text is not None and text.strip().lower() not in PLACEHOLDERS


def tokens(row: Observation) -> frozenset[Token]:
    """Opaque remote IDs are local to a named source and never bridge aliases."""
    keys = set()
    for value in row.identifiers:
        if usable(value):
            if GLOBAL.fullmatch(value):
                keys.add((value.split("-")[0].upper(), value.upper()))
            elif row.tool == "composer" and value == row.cve:
                keys.add(("composer:cve", value))
            else:
                keys.add((row.tool, value))

    local = set()
    for source in row.sources:
        value = source.remote_id
        if usable(value):
            if GLOBAL.fullmatch(value):
                keys.add((value.split("-")[0].upper(), value.upper()))
            elif usable(source.name):
                local.add(("source:" + source.name, value))
    if not keys and len(local) == 1:
        return frozenset(local)
    return frozenset(keys)


def components(rows: list[Observation]):
    """Build candidates by union-by-size, then split contradictory components."""
    parents = list(range(len(rows)))
    sizes = [1] * len(rows)
    seen = {}
    signatures = []

    def root(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for index, row in enumerate(rows):
        signature = tokens(row)
        signatures.append(signature)
        if not usable(row.package) or not usable(row.ecosystem):
            continue
        category = "lang-pkgs" if row.tool == "composer" else row.trivy_class
        constraint = row.affected_versions if not usable(row.installed_version) else None
        scope = (row.project, row.ecosystem, category, row.package,
                 row.installed_version, constraint)
        for token in signature:
            previous = seen.setdefault((scope, token), index)
            a, b = root(index), root(previous)
            if a != b:
                if sizes[a] < sizes[b]:
                    a, b = b, a
                parents[b] = a
                sizes[a] += sizes[b]

    groups = defaultdict(list)
    for index in range(len(rows)):
        groups[root(index)].append(index)

    for indices in groups.values():
        aliases = {key for i in indices for key in signatures[i]}
        if len(aliases) == len({namespace for namespace, _ in aliases}):
            yield [rows[i] for i in indices]
        else:
            # Resolving conflicts greedily would make results order-dependent.
            exact = defaultdict(list)
            for i in indices:
                exact[signatures[i]].append(rows[i])
            yield from exact.values()
