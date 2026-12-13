"""Immutable scanner evidence and per-run resource limits."""

from dataclasses import dataclass


PLACEHOLDERS = {"", "-", "n/a", "none", "null", "unknown"}


def known(text: str | None) -> str | None:
    """Keep known text literal. Only the marker check ignores case and padding."""
    if text is None or text.strip().lower() in PLACEHOLDERS:
        return None
    return text


@dataclass(frozen=True, slots=True)
class Limits:
    input_bytes: int = 16 * 1024 * 1024
    observations: int = 100_000
    field_length: int = 4096
    output_bytes: int = 128 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Source:
    name: str | None
    remote_id: str | None


@dataclass(frozen=True, slots=True)
class Observation:
    project: str
    tool: str
    path: str
    package: str | None
    identifiers: tuple[str, ...]
    installed_version: str | None = None
    severity: str | None = None
    affected_versions: str | None = None
    fixed_versions: str | None = None
    target: str | None = None
    ecosystem: str | None = None
    trivy_type: str | None = None
    trivy_class: str | None = None
    sources: tuple[Source, ...] = ()
    advisory_id: str | None = None
    cve: str | None = None
    details_json: str = "{}"
    authority: str | None = None

    def __post_init__(self):
        # Detach caller-owned sequences, including those passed via replace().
        object.__setattr__(self, "identifiers", tuple(self.identifiers))
        object.__setattr__(self, "sources", tuple(self.sources))
