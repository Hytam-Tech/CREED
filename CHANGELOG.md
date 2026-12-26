# Changelog

All notable changes to Creed are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3] - 2026-12-27

Hardens live probing and expands what the scanner can prove.

### Added

- **Cookie value intelligence** — decodes F5 `BIGipServer` hex-encoded IPv4
  values and dotted private addresses in cookie values, flagging internal IP
  disclosure.
- **HSTS directive validation** — weak `max-age`, missing `includeSubDomains`,
  and missing `preload`.
- **Modern header checks** — `Permissions-Policy` wildcard directives, legacy
  `X-XSS-Protection`, `Cross-Origin-Opener/Resource/Embedder-Policy` gaps, and
  missing `security.txt`.
- **Edge and framework fingerprinting** — F5 BIG-IP detection (`TS*` /
  `BIGipServer` cookies, reject pages), Next.js deployment metadata (`dpl=`,
  `x-nextjs-*` headers), an HTTP:80 vs HTTPS fingerprint comparison, and
  asset-divergence notes with resolved IPs.
- **`--max-time <secs>`** — per-host crawl deadline; on expiry the scan stops
  and still writes a partial report (default 300, `0` off).
- **`--passive-discover`** — seeds a single-target scan with passive subdomain
  feeds (crt.sh, OTX, RapidDNS, HackerTarget, UrlScan) with wildcard-DNS
  warnings.
- **Local file inclusion / path traversal** check with a benign control value.
- **Caching transport** for pure-path GETs and bounded intra-host concurrency.

### Changed

- `organizational_domain` now honours multi-label public suffixes (`go.id`,
  `ac.id`, `or.id`, `web.id`, and peers), fixing false missing-DMARC/SPF
  findings on `.id` domains.
- Cookie `Secure` / `HttpOnly` / `SameSite` gaps are reported as findings
  instead of being excluded as routine hygiene.
- Discovered origins under CSP `connect-src` or embedded in JavaScript are
  probed with read-only GET/OPTIONS; origins and scripts are now collected from
  every crawled page, not just the root.

### Fixed

- Redirect `Set-Cookie` headers are preserved for downstream checks.
- Unbounded scans no longer hang without output; expiry produces a partial
  report and a status note.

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

[0.1.3]: https://github.com/Hytam-Tech/CREED/releases/tag/v0.1.3
[0.1.2]: https://github.com/Hytam-Tech/CREED/releases/tag/v0.1.2
[0.1.0]: https://github.com/Hytam-Tech/CREED/releases/tag/v0.1.0
