# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.4.x | Yes |
| < 0.4 | No |

Security fixes are backported only to the latest minor release line (`0.4.x`).

## Reporting a vulnerability

Do not open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately using GitHub Security Advisories:
https://github.com/Lemon4ksan/goose-edge/security/advisories/new

Include as much of the following as you can:
- Affected component and version (or commit SHA).
- Minimal configuration or request sequence that reproduces the issue.
- Impact assessment (for example, request smuggling, TLS/SNI bypass, auth bypass, memory exhaustion, or crash).

## Coordinated disclosure timeline

We follow a coordinated vulnerability disclosure process:
- Acknowledgement: within 48 hours of receiving a private report.
- Triage and remediation target: 7 days for critical issues, up to 30 days for high and medium severity vulnerabilities.
- Public disclosure: coordinated with the reporter once a patched release is available, or up to 90 days after the initial report.

## Scope

Security reports cover:
- HTTP/1.1, HTTP/2, HTTP/3, and L4 TCP dataplane code (`dataplane/`).
- TLS termination, SNI/ALPN routing, mTLS, and ACME handling (`dataplane/`, `acme_mgr/`).
- Request routing, header normalization, and config parsing/validation (`router/`, `config/`).
- Control plane API, authentication, and cluster state/snapshot codecs (`control/`, `state/`).
- Gateway lifecycle and native C shims (`gateway/`, `shim/`).
