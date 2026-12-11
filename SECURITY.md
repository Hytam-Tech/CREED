# Security Policy

Creed is a security tool, so we hold it to the standard we ask of others.

## Supported versions

Fixes land on the latest release. If you are on an older version, upgrade first.

| Version | Supported |
| :--- | :--- |
| latest `0.1.x` | ✅ |
| older | ❌ |

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.**

Report privately through GitHub Security Advisories:

👉 https://github.com/Hytam-Tech/CREED/security/advisories/new

That channel keeps the report private until a fix is out. If you cannot use it,
open a minimal public issue that says only "security report pending" and a
maintainer will reach out with a private channel.

Please include:

- What you were doing and what you expected.
- The exact command or input that triggers it.
- The version (`creed --version`) and platform.
- Impact and, if you have one, a suggested fix.

## What is in scope

Vulnerabilities **in Creed itself**, for example:

- Command injection in a check, a transport, or a shell-out.
- A credential, token, or engagement file written to a world-readable path, a
  log, or a report it should not be in.
- The tool contacting a host outside the configured engagement scope.
- A crashing panic that corrupts an engagement database or report.
- A check that reports a **false positive** as a confirmed finding, or a
  **false negative** on a case it claims to cover.

## What is out of scope

- Findings Creed **reports about a target** — that is the tool working. Report
  those to the target's owner or program, not here.
- Missing hardening on a target Creed scanned.
- Denial of service that requires the operator to point Creed at a host they
  do not own.

## Response

We aim to acknowledge within a few days, agree on a disclosure timeline, and
credit you in the release notes unless you prefer to stay anonymous.
