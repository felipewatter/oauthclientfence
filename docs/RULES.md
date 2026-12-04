# Rule catalog

Severity is a local governance decision, not CVSS. Every finding is aggregated per rule/client/field; `count` counts affected values. Audit findings use OFC; drift uses OFD.

| ID | Severity | Meaning |
|---|---|---|
| OFC001 | critical | Deprecated implicit or password grant |
| OFC002 | high | Authorization code requires S256 PKCE |
| OFC003 | critical | Non-exact redirect matching |
| OFC004 | high | Invalid or unsafe redirect URI |
| OFC005 | high | Redirect host not approved |
| OFC006 | high | Public client declares confidential authentication |
| OFC007 | high | Confidential client lacks authentication |
| OFC008 | critical | Public client uses client credentials grant |
| OFC009 | high | Refresh tokens lack declared replay protection |
| OFC010 | high | Unapproved scope |
| OFC011 | high | Missing or unsafe issuer |
| OFC012 | high | Multiple issuers without declared mix-up defense |
| OFC013 | medium | Symmetric client authentication; prefer asymmetric |
| OFC014 | high | Unsafe or unapproved browser origin |
| OFC015 | high | Authorization code without redirect URI |
| OFC016 | high | Service client declares interactive behavior |
| OFC017 | high | No grant declared |
| OFC018 | medium | Redirect or origin without interactive grant |
| OFC019 | high | Refresh grant without an initial interactive grant |
| OFC020 | high | Browser origin declared by non-browser client |
| OFD001 | high | New client requires baseline approval |
| OFD002 | medium | Client removed; review dependency impact |
| OFD003 | high | Security-sensitive scalar changed |
| OFD004 | high | Security-sensitive set expanded |
| OFD005 | medium | Security-sensitive set reduced |

## Standards mapping
OFC001, OFC002, OFC003, OFC004, OFC009, OFC012 and OFC013 relate to the security guidance in RFC 9700 §§2.1–2.6; native loopback is based on RFC 8252 §7.3. Other rules are conservative organizational policy and consistency checks. Refresh protection and mix-up checks examine declarations only. OFD rules are local change control, not RFC requirements.
