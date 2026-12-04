# Threat model / Modelo de ameaças

## Assets and trust boundaries
The protected assets are authorization codes, tokens, callback destinations, scope boundaries and the approval baseline. Inventory is untrusted; policy and baseline must be reviewed and protected against modification by the same principal proposing a client change. SHA-256 hashes bind reports to input bytes but do not sign or authenticate them. No server is contacted. Reports contain rule IDs, pseudonymous client IDs, field names and counts; IDs themselves can still be confidential. Store reports with least privilege.

| Threat | Control | Residual risk |
|---|---|---|
| Authorization code interception | S256 declaration, exact redirects, strict URI checks | Cannot prove runtime PKCE enforcement |
| Token replay | Refresh protection declaration | No observation of rotation or sender binding |
| Untrusted callback or scope expansion | Exact DNS host/scope policy, baseline set comparisons | Approved host may itself be compromised; host policy does not restrict port/path |
| Mix-up | Multiple issuer declaration requires defense | `iss` validation / distinct redirects are not independently verified |
| Input injection or resource abuse | Bounded JSON, duplicate rejection, ASCII profile, static messages | Files may contain sensitive strings; no sandbox or arbitrary file isolation |
| Baseline tampering | External protected approval process, byte digest | No signature, approval or tamper-proof storage built in |
| CI supply chain | Full-SHA action pins, read-only tests, isolated publish job | Runners, repository admins and pinned action code remain trusted |

## Non-goals
No live OAuth requests, no provider API adapters, no exploit simulation, no credential handling, no token cryptography, no browser-specific parser, no automatic remediation, no proof of compliance, no network/DNS resolution. The strict profile excludes custom-scheme native redirects and HTTPS IP literals. Native loopback is a local policy exception, not a live redirect matching implementation. This is a conservative organizational profile, not an exhaustive RFC conformance test. User-supplied files should be local regular files from trusted storage; the CLI is not an untrusted file-upload service.
