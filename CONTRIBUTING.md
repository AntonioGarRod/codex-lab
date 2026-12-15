# Contributing

Use Python 3.12 from the repository root. Follow AGENTS.md and PEP 8.
For a new reader, register its format marker, map fields to Observation
and add synthetic populated, empty and malformed cases. Check that existing
formats still produce the same counts.

Run python3.12 -m unittest discover -v and the README examples.
Include behavior changes, test results and limitations in the review description.
