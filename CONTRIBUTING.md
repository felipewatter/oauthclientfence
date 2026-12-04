# Contributing / Contribuição

Use Python 3.11–3.14. Fork and create a topic branch. Run `python -m unittest discover -s tests -v`, `python scripts/build.py`, `python scripts/smoke.py`. Include a synthetic regression test for each bug and update docs/rules when changing semantics. Avoid third-party runtime dependencies, network access, secret inputs and nondeterministic output. Discuss incompatible schema changes first. Keep rule IDs stable; document new rules and release changes. Submit a pull request; require all matrix jobs to pass before merge. Security reports follow SECURITY.md.
