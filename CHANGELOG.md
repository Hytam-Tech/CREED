# Changelog

All notable changes to Creed are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-12

The release that adds **live website exposure scanning** on top of the GitHub
secret auditor, and proves every finding before it lands in the report.

### Added

- `creed web` — scan live websites, one host or a whole inventory.
  - `web scan`, `web hunt` (with loop), `web verify`, `web report`, `web diff`,
    `web discover`.
- Exposure checks, each with a stored proof `web verify` re-runs later:
  - TLS certificate (expired, wrong host, untrusted).
  - Subdomain takeover — CNAME still points at a dangling provider (16 provider
    fingerprints: Vercel, GitHub Pages, S3, Netlify, Fastly, Azure, Pantheon,
    Shopify, Zendesk, Tumblr, and more).
  - Security headers, cookie flags, and CORS posture.
  - Exposed paths and admin/login panels — reported only when the real login page
    is served, and never when the panel merely redirects to a login gate.
  - Debug error pages and developer endpoints (Ignition, Telescope, Horizon,
    Spring Actuator, Symfony profiler) — only when the response carries real
    internals.
  - GraphQL introspection, email posture (SPF/DMARC), open redirect.
  - Injection probes: SQL injection (timing-based), reflected XSS (with optional
    headless confirmation), SSRF, **SSTI** (confirmed by arithmetic, not echo),
    and **XXE** (only against a discovered XML request body).
  - Behind a login: access-control / IDOR and unsigned JWT (`alg:none`).
- **Live proof for every finding.** `web verify` replays each one later and
  prints `VERIFIED`, `STALE`, `GONE`, or `SKIPPED`.
- **HTML report** (`report.html`) alongside `report.md` and `report.json`,
  self-contained with a collapsible proof per finding.
- **Change tracking.** `web diff` labels every real finding `NEW` / `STILL` /
  `FIXED`, and each `web scan` prints the same counts on its own.
- **Accepted baseline.** `web report --accept <fingerprint>` moves a reviewed
  finding out of the alerting set.
- **Program-policy exclusions.** Findings your program excludes (missing header,
  TLS config, DMARC/SPF, routine cookie flags, technology fingerprint) are moved
  into an "Excluded by Program Policy" section and never counted as issues.
- **Live progress spinner** showing each host's phase
  (`resolve → fetch → probe → report`), so a long run never looks like a hang.
- Authenticated scanning: `--cookie`, `--bearer`, `--header`, a second identity
  for IDOR, `--replay-cookies`, and `--intrusive` probes.
- Subdomain discovery (`web discover`) and an autonomous `web hunt` loop with
  batteries-included egress (direct/Tor), request budgets, and notifications.
- CI workflow (`fmt`, `clippy -D warnings`, `test`, `build --release`).

### Changed

- `--verify` (live credential verification, which connects to the named service)
  is now **off by default**; pass `--verify` to enable it.
- Summary lines now separate **`findings`** (real issues) from **`notes`**
  (observed but not actionable), so the count reflects only what matters.

### Fixed

- `web diff` could never report `NEW`: each scan overwrote the snapshot before
  comparing. The diff now runs before the snapshot is advanced.
- The diff no longer counts program-excluded notes as findings.

## [0.1.0] - 2026-12-08

First public release.

### Added

- `creed hunt | scan | repo | org | targets` — audit exposed credentials across
  public GitHub repositories and commit histories.
- 56 provider signatures with **live verification**: a key is only reported once
  the provider that issued it confirms it still works.
- Zero-clone scanning of repository history through the GitHub API.
- JSON and text output; strict mode that shows only proven-live credentials.

[0.1.2]: https://github.com/Hytam-Tech/CREED/releases/tag/v0.1.2
[0.1.0]: https://github.com/Hytam-Tech/CREED/releases/tag/v0.1.0
