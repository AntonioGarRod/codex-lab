"""Conservative alias matching inside exact package and version scopes."""

import re
from collections import defaultdict

from .models import Observation, known

GLOBAL = re.compile(
    r"(CVE)-[0-9]{4}-[0-9]{4,}|(GHSA)-[23456789cfghjmpqrvwx]{4}"
    r"(?:-[23456789cfghjmpqrvwx]{4}){2}|(PKSA)(?:-[a-z0-9]{4}){3}",
    re.ASCII | re.IGNORECASE,
)
# Namespace, issuing authority (empty for global or unspecified), value.
type Token = tuple[str, str, str]


def tokens(row: Observation) -> frozenset[Token]:
    """Use the declared field, never an equality test against another ID."""
    keys = set()
    authority = known(row.authority) or ""

    def add(namespace, value):
        if known(value) is None:
            return
        if GLOBAL.fullmatch(value):
            keys.add((value.partition("-")[0].upper(), "", value.upper()))
        elif namespace:
            keys.add((namespace, authority, value))

    if row.tool == "composer" and (row.advisory_id is not None or row.cve is not None):
        add("composer", row.advisory_id)
        add("composer:cve", row.cve)
        # Additional untyped aliases can only supply globally recognizable IDs.
        for value in row.identifiers:
            add(None, value)
    else:
        for value in row.identifiers:
            add(row.tool, value)

    local = set()
    for source in row.sources:
        value = known(source.remote_id)
        if value and GLOBAL.fullmatch(value):
            add(None, value)
        elif value and known(source.name):
            local.add(("source", source.name, value))
    if not keys and len(local) == 1:
        return frozenset(local)
    return frozenset(keys)


def components(rows: list[Observation]):
    """Build candidates by union-by-size, then split contradictory components."""
    parents = list(range(len(rows)))
    sizes = [1] * len(rows)
    seen = {}

    def root(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for index, row in enumerate(rows):
        if not known(row.package) or not known(row.ecosystem):
            continue
        category = "lang-pkgs" if row.tool == "composer" else row.trivy_class
        version = known(row.installed_version)
        constraint = None if version else known(row.affected_versions)
        scope = (row.project, row.ecosystem, category, row.package, version, constraint)
        for token in tokens(row):
            previous = seen.setdefault((scope, token), index)
            a, b = root(index), root(previous)
            if a != b:
                if sizes[a] < sizes[b]:
                    a, b = b, a
                parents[b] = a
                sizes[a] += sizes[b]

    # Release the index before building the export. Singletons need no conflict pass.
    del seen, sizes
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[root(index)].append(row)
    del parents

    for group in groups.values():
        if len(group) == 1:
            yield group
            continue
        exact = defaultdict(list)
        for row in group:
            exact[tokens(row)].append(row)
        aliases = {key for signature in exact for key in signature}
        if len(aliases) == len({namespace for namespace, _, _ in aliases}):
            yield group
        else:
            # Contradictory values or issuers must not connect via another alias.
            yield from exact.values()
