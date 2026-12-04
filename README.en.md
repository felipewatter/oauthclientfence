# OAuthClientFence

**OAuth & OpenID Connect Client Security Governance Engine**

[![CI](https://github.com/felipewatter/oauthclientfence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/oauthclientfence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/oauthclientfence)](https://github.com/felipewatter/oauthclientfence/releases) [![MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

[Português](README.md) | English

Offline, vendor-neutral analysis of declared OAuth 2.0 and OpenID Connect client configurations. It helps IAM, AppSec and DevSecOps teams review unsafe configurations and security-sensitive changes before deployment. It is not an identity provider or runtime scanner.

![Architecture](docs/assets/architecture.svg)

## Features

20 audit rules and 5 drift rule types cover deprecated flows, S256 PKCE, exact redirects, URI syntax, approved hosts/scopes, public/confidential authentication, refresh replay declarations, browser origins and multiple issuers. Strict bounded JSON rejects unknown fields, duplicate keys/items and invalid types. Deterministic text, JSON and SARIF reports expose rule IDs, counts, severity, stable fingerprints and input SHA-256 digests rather than raw URIs. Zero third-party runtime dependencies, network access or administrative privileges.

## Quick start

Python 3.11–3.14, from the repository root:

```sh
git clone https://github.com/felipewatter/oauthclientfence.git
cd oauthclientfence
python -m oauthclientfence audit --inventory examples/baseline.json --policy examples/policy.json
python -m oauthclientfence audit --inventory examples/candidate.json --policy examples/policy.json --format json
python -m oauthclientfence diff --baseline examples/baseline.json --inventory examples/candidate.json --policy examples/policy.json --format sarif
```

The baseline passes; the unsafe fixture blocks. Download the portable `oauthclientfence-1.0.0.pyz` from the release and verify its checksum before running `python oauthclientfence-1.0.0.pyz --version`.

![Change governance](docs/assets/gate.svg)

Exit 0 = no findings at/above threshold; 1 = blocked; 2 = invalid input/arguments. Default threshold is high, `--fail-on medium` also blocks medium findings. A pass does not mean there are no findings. Protect the baseline and policy independently of the change proposer. The tool does not implement approvals or modify the baseline. Treat report identifiers as potentially confidential. SARIF output does not include source locations; code-scanning ingestion is not verified.

## Tests and portable build

```sh
python -m compileall -q oauthclientfence scripts tests
python -m unittest discover -s tests -v
python scripts/build.py
python scripts/smoke.py
```

CI is configured for 12 OS/Python combinations; tag-triggered release independently repeats tests before publishing portable and source archives with SHA-256 checksums. Checksums do not establish authenticity.

## Documentation and scope

[Architecture](docs/ARCHITECTURE.md) · [Input contract](docs/INPUT.md) · [Rule catalog](docs/RULES.md) · [Threat model](docs/THREAT_MODEL.md) · [Releasing](docs/RELEASING.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md).

No live provider API adapters, no runtime checks, no tokens, no secret processing, no DNS resolution, no automatic remediation. Manual normalization is required. Declared PKCE, refresh protection and mix-up defenses are not proof of effective enforcement. Strict local policy excludes native custom schemes and HTTPS IP literals. Host approval does not constrain ports or paths; compare exact strings to a protected baseline. Not a compliance certification. See [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html).

Maintainer: Felipe Silva ([@felipewatter](https://github.com/felipewatter)). [MIT License](LICENSE).
