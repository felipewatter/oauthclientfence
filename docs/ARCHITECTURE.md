# Architecture

![Architecture](assets/architecture.svg)

`model.py` bounds and validates JSON; data is represented by immutable dataclasses. `engine.py` checks the normalized contract and compares sets/scalars. `cli.py` produces deterministic findings with stable fingerprints and byte-level input digests; it returns exit 0, 1 or 2. `scripts/build.py` emits fixed-timestamp, uncompressed ZIP files, with a Python zipapp entry point, and `scripts/smoke.py` checks the result. No external service, database, dependency or privileged permission is required at runtime.

![Gate flow](assets/gate.svg)

CI must load the baseline and policy from a protected source, not silently accept the versions supplied by the same untrusted PR. Example: checkout trusted base and copy approved files to a separate location, then run the reviewed tool on candidate data. Do not run arbitrary untrusted PR code with write tokens. A successful report is only one review input.
