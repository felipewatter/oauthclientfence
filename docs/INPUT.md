# Input contract (schema v1)

Only UTF-8 JSON objects, maximum 2 MiB per file. Duplicate JSON keys, unknown or missing fields, invalid types, non-finite numbers and duplicate list members are rejected. Inventory must contain 1–500 clients, each list at most 100 entries; printable non-space ASCII strings up to 2048 characters. Identifiers use 1–80 characters matching `[A-Za-z0-9][A-Za-z0-9_.-]*`. Do not use real secrets as values. Examples are synthetic.

Inventory root: `schema_version` (integer 1), `clients` (array). All fields below are mandatory; empty arrays are explicit.

| Field | Type / values |
|---|---|
| id | Pseudonymous unique ID |
| kind | web, spa, native, service |
| auth_method | none, client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth |
| grants | authorization_code, refresh_token, client_credentials, implicit, password, device_code |
| redirects | Exact registered URI strings |
| origins | Browser origins with scheme and optional port, no path |
| scopes | Scope strings, case-sensitive |
| issuers | Exact issuer URI strings |
| pkce | S256, plain, none |
| redirect_match | exact, pattern |
| refresh_protection | rotation, sender_constrained, none |
| mixup_defense | iss, distinct_redirect, none |

Policy root: `schema_version` (1), `redirect_hosts` (exact lowercase DNS names), `issuer_hosts` (same), `allowed_scopes` (array), `allow_native_loopback` (boolean). No wildcards or automatic suffix matching. Host allowlists do not approve port/path separately; protect exact strings with a baseline. A native HTTP redirect must use literal `127.0.0.1` or `[::1]`, explicit path and optional port; no localhost hostname. Private custom schemes are intentionally out of scope. HTTPS origins require no trailing slash. URI syntax checks are conservative, not complete URL equivalence. Provider-specific grant names must be normalized manually using an independently reviewed mapping. `kind=web` describes a confidential server-side client, not a public browser client.

`diff` audits the entire candidate and compares all fields against baseline; arrays are sets for drift purposes (order ignored). Removal findings are medium, additions/scalar changes high. Use `--fail-on medium` to require review of removals. Any input error exits 2; no partial report.
