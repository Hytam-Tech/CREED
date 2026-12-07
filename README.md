<p align="center">
  <img src="assets/creed-logo.svg" alt="Creed - Automated Exposure Assessment Tool" width="520" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-Edition%202024-orange?style=flat-square&logo=rust" alt="Rust Edition 2024" />
  <img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Patterns-56%20Signatures-0EA5E9?style=flat-square" alt="56 Signatures" />
  <img src="https://img.shields.io/badge/Runtime-Tokio%20Async-6366F1?style=flat-square" alt="Tokio Async" />
</p>

<p align="center">
  An asynchronous Rust CLI for auditing exposed credentials, configuration files, and API keys across public GitHub repositories and commit histories.
</p>

---

## Table of Contents

- [Features](#features)
- [Detection & Verification Matrix](#detection--verification-matrix)
- [Quick Start](#quick-start)
- [Complete Usage Guide](#complete-usage-guide)
  - [1. Ordered Sweep (`hunt`)](#1-ordered-sweep-hunt)
  - [2. Custom Query (`scan`)](#2-custom-query-scan)
  - [3. Single Repository Audit (`repo`)](#3-single-repository-audit-repo)
  - [4. Organization / User Audit (`org`)](#4-organization--user-audit-org)
  - [5. Batch Target File (`targets`)](#5-batch-target-file-targets)
  - [Flags Reference](#flags-reference)
- [Output Files & Caching](#output-files--caching)
- [Architecture](#architecture)
- [Known Limitations](#known-limitations)
- [Development & Contributing](#development--contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Features

- **Zero-Clone Concurrent API Pipeline:** Searches `api.github.com/search/code` (`100` results/page, up to `10` pages = `1,000` results/query) and fetches matched files directly through the GitHub Contents / Git Blobs APIs (`6` concurrent workers, `2 MB` per-file limit, binary and HTML error responses rejected). Every query reports `results returned / total_count`, per-page errors, and GitHub's `incomplete_results` flag; `--strict-coverage` turns any partial or page-capped result set into a failed run.
- **Smart Tree Expansion:** Automatically inspects `git/trees/HEAD?recursive=1` for each matched repository in `hunt` / `scan` and queues up to `15` additional high-signal files per repo (`.env*`, `config.*`, `settings.py`, `docker-compose*`, `*.pem`, `*.key`, `id_rsa`, `id_ecdsa`, `id_ed25519`, `credentials`, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `terraform.tfvars`, `kubeconfig`, `.gitlab-ci.yml`) while skipping tests, lockfiles, docs, examples, sample files, and build/tooling configs (`tsconfig`, `eslint`, `webpack`, `vite`, `tailwind`, etc.).
- **Commit History Inspection:**
  - `--history[=N]`: Zero-clone concurrent commit diff scanning via `GET /repos/{owner}/{repo}/commits/{sha}` (`Accept: application/vnd.github.diff`).
  - `--full-history`: Temporary `git clone --bare` + streaming `git log --all -p --no-color` across every commit and branch with `0` REST API calls, cleaned up automatically on completion and on `Ctrl+C`.
- **High-Precision Filtering:** Combines **56 detection signatures across 7 credential families** with Shannon entropy thresholds, repeated-character rejection, placeholder/template blacklists, and external-only host validation for database URIs (rejects `localhost`, `127.0.0.1`, RFC1918/CGNAT/link-local IPs, and single-label Docker hostnames). Supabase JWTs are decoded and only reported when the payload carries `role: service_role`.
- **Strict Live Verification:** Validates supported API keys against official provider endpoints using **both** HTTP status codes and provider-specific JSON schema checks, and probes leaked infrastructure directly — Redis `AUTH`/`PING` (TLS for `rediss://`), PostgreSQL wire-protocol connect, ClickHouse HTTP `SELECT 1` (`8123` and TLS `8443`), AWS `sts:GetCallerIdentity` (SigV4), Azure Shared Key, Supabase admin API, Doppler, Twilio, Vault `lookup-self`, and Shopify/Docker login — reporting `VALID`, `UNVERIFIED`, `DEAD / INVALID`, or `RETRY` for transient provider failures.
- **Token Rotation & Persistent SHA Cache:**
  - Loads `GITHUB_TOKEN` and all `GITHUB_TOKEN_*` variables from `.env`, rotating deterministically and automatically disabling any token that returns `HTTP 401`.
  - Caches scanned file SHAs, commit SHAs (`commit:<sha>`), and permanent fetch skips (`Oversized`, `HTTP 422`, `HTTP 404`, `Binary/NonUTF8`) in `.creed_cache.txt` (in-memory during execution, auto-compacted at `50,000` entries).

---

## Detection & Verification Matrix

Creed ships **56 detection signatures** across **7 credential families**. Only live-verified `VALID` credentials are written to `valid_creds.txt`.

HTTP-verified rows normally report `VALID` or `DEAD / INVALID`; a provider that returns a success status with an unexpected JSON payload is reported as `UNVERIFIED` rather than guessed at. Transient rate limits, timeouts, and 5xx responses report `RETRY` and are never cached, so the next run retries them.

### AI & Model APIs

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **OpenAI Key** | `sk-proj-*`, `sk-svcacct-*`, `sk-admin-*` | `GET api.openai.com/v1/models` (`data` array) | `VALID` / `INVALID` |
| **OpenAI Legacy** | `sk-*` (48 chars) | `GET api.openai.com/v1/models` (`data` array) | `VALID` / `INVALID` |
| **Anthropic Key** | `sk-ant-api03-*` | `GET api.anthropic.com/v1/models` (`data` array) | `VALID` / `INVALID` |
| **Google Cloud / Gemini** | `AIza*` | `GET generativelanguage.googleapis.com/v1beta/models` | `VALID` / `INVALID` |
| **Groq API Key** | `gsk_*` | `GET api.groq.com/openai/v1/models` | `VALID` / `INVALID` |
| **HuggingFace Token** | `hf_*` | `GET huggingface.co/api/whoami-v2` | `VALID` / `INVALID` |
| **Replicate Token** | `r8_*` | `GET api.replicate.com/v1/account` | `VALID` / `INVALID` |
| **OpenRouter Key** | `sk-or-v1-*` | `GET openrouter.ai/api/v1/key` | `VALID` / `INVALID` |
| **Perplexity Key** | `pplx-*` | Format & entropy only | `UNVERIFIED` |
| **xAI Key** | `xai-*` | Format & entropy only | `UNVERIFIED` |

### Cloud & Payments

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **AWS Access Key ID** | `AKIA*`, `ASIA*` | `sts:GetCallerIdentity` (SigV4) when `AWS_SECRET_ACCESS_KEY` is in the same file | `VALID` / `INVALID` / `UNVERIFIED` (no pairing) / `RETRY` |
| **Stripe Live / Restricted** | `sk_live_*`, `rk_live_*` | `GET api.stripe.com/v1/account` | `VALID` / `INVALID` |
| **Google OAuth Client Secret** | `GOCSPX-*` | Format & entropy only | `UNVERIFIED` |
| **Google OAuth Access Token** | `ya29.*` | `GET oauth2.googleapis.com/tokeninfo` | `VALID` / `INVALID` |
| **Azure Storage Key** | `AccountName=*;AccountKey=*` | `GET {account}.blob.../?comp=list` (Shared Key signature) | `VALID` / `INVALID` |
| **DigitalOcean Token** | `dop_v1_*` | `GET api.digitalocean.com/v2/account` | `VALID` / `INVALID` |
| **Supabase Service Key** | HS256 JWT with `role: service_role` | `GET {ref}.supabase.co/auth/v1/admin/users` (project ref taken from the JWT) | `VALID` / `INVALID` / `UNVERIFIED` |

### Developer, VCS & Infrastructure

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **GitHub PAT / OAuth / App** | `ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `github_pat_*` | `GET api.github.com/user`; `ghs_` uses `/installation/repositories` | `VALID` / `INVALID` |
| **GitHub Refresh Token** | `ghr_*` | Format only (requires client secret) | `UNVERIFIED` |
| **GitLab Token** | `glpat-*` | `GET gitlab.com/api/v4/user` | `VALID` / `INVALID` |
| **npm Token** | `npm_*` | `GET registry.npmjs.org/-/whoami` | `VALID` / `INVALID` |
| **PyPI Token** | `pypi-*` | Format only (no whoami endpoint) | `UNVERIFIED` |
| **Docker Token** | `dckr_pat_*` | `POST hub.docker.com/v2/users/login` when the Docker username is in the same file | `VALID` / `INVALID` / `UNVERIFIED` (no pairing) |
| **Terraform Cloud Token** | `atlasv1.*` | `GET app.terraform.io/api/v2/account/details` | `VALID` / `INVALID` |
| **HashiCorp Vault Token** | `hvs.*`, `hvb.*` | `GET {VAULT_ADDR}/v1/auth/token/lookup-self` when `VAULT_ADDR` is in the same file | `VALID` / `INVALID` / `UNVERIFIED` (no pairing) / `RETRY` |
| **Doppler Token** | `dp.pt.*`, `dp.st.*`, `dp.sa.*` | `GET api.doppler.com/v3/me` | `VALID` / `INVALID` |
| **1Password Service Token** | `ops_*` | Format only | `UNVERIFIED` |

### SaaS & Productivity

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **Shopify Token** | `shpat_*`, `shpca_*`, `shppa_*` | `GET https://{shop}.myshopify.com/admin/api/2024-01/shop.json` when the shop domain is in the same file | `VALID` / `INVALID` / `UNVERIFIED` (no pairing) |
| **Notion Token** | `secret_*`, `ntn_*` | `GET api.notion.com/v1/users/me` | `VALID` / `INVALID` |
| **Linear Token** | `lin_api_*` | `POST api.linear.app/graphql` (`viewer`) | `VALID` / `INVALID` |
| **Airtable Token** | `pat*.*` | `GET api.airtable.com/v0/meta/whoami` | `VALID` / `INVALID` |
| **New Relic API Key** | `NRAK-*` | `GET api.newrelic.com/v2/users.json` | `VALID` / `INVALID` |

### Messaging & Email

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **SendGrid API Key** | `SG.*` | `GET api.sendgrid.com/v3/user/profile` | `VALID` / `INVALID` |
| **Twilio API Key** | `SK[0-9a-f]{32}` | `GET api.twilio.com/.../Accounts/{sid}.json` (Basic auth) when Account SID + Secret are in the same file | `VALID` / `INVALID` / `UNVERIFIED` (no pairing) |
| **Slack Token** | `xox[baprs]-*`, `xapp-*`, `xoxe.xoxp-*` | `auth.test`; `xapp-` uses `apps.connections.open` | `VALID` / `INVALID` / `UNVERIFIED` |
| **Slack Webhook** | `hooks.slack.com/services/*` | Format only (not triggered) | `UNVERIFIED` |
| **Discord Bot Token** | `<id>.<ts>.<hmac>` | `GET discord.com/api/v10/users/@me` | `VALID` / `INVALID` |
| **Discord Webhook** | `discord.com/api/webhooks/*` | Format only (not triggered) | `UNVERIFIED` |
| **Telegram Bot** | `<id>:AA*` | `GET api.telegram.org/bot<token>/getMe` | `VALID` / `INVALID` |
| **Mailgun Key** | `key-<32 hex>` | `GET api.mailgun.net/v3/domains` | `VALID` / `INVALID` |
| **Brevo API Key** | `xkeysib-*` | `GET api.brevo.com/v3/account` | `VALID` / `INVALID` |
| **Resend Key** | `re_*_*` | `GET api.resend.com/domains` | `VALID` / `INVALID` |

### Databases & Brokers

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **MongoDB URI** | `mongodb(+srv)://*` | External host & credential format; TCP reachability of the host | `UNVERIFIED` |
| **PostgreSQL URI** | `postgres(ql)://*` | Wire-protocol `SELECT 1` connect (`tokio-postgres`, no TLS) | `VALID` / `INVALID` / `UNVERIFIED` / `RETRY` |
| **MySQL URI** | `mysql://*` | External host & credential format; TCP reachability of the host | `UNVERIFIED` |
| **Redis URI** | `redis://*`, `rediss://*` | `AUTH` + `PING` (TLS handshake for `rediss://`) | `VALID` / `INVALID` / `UNVERIFIED` / `RETRY` |
| **MSSQL URI** | `sqlserver://*` | External host & credential format; TCP reachability of the host | `UNVERIFIED` |
| **AMQP URI** | `amqp(s)://*` | External host & credential format; TCP reachability of the host | `UNVERIFIED` |
| **SMTP URI** | `smtp(s)://*` | External host & credential format; TCP reachability of the host | `UNVERIFIED` |
| **ClickHouse URI** | `clickhouse://*` | `GET /?query=SELECT 1` on port `8123` (plain) or `8443` (TLS) | `VALID` / `INVALID` / `UNVERIFIED` |

### Private Keys

| Credential Type | Pattern / Prefix | Verification Method | Output Status |
| :--- | :--- | :--- | :--- |
| **RSA / OpenSSH / PGP / EC / PKCS#8 / Encrypted keys** | `-----BEGIN ... PRIVATE KEY-----` | PEM/PGP block structure & length check | `UNVERIFIED` |

---

## Quick Start

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (Edition 2024 / Cargo)
- `git` (only required when using `--full-history`)
- At least one GitHub Personal Access Token (PAT) — no write scopes needed for public repositories

### 1. Clone & Build

```bash
git clone https://github.com/yourusername/creed.git
cd creed
cargo build --release
```

The compiled binary will be at `./target/release/creed`.

### 2. Configure `.env`

Copy `.env.example` to `.env` and add your GitHub token(s):

```bash
cp .env.example .env
```

```env
GITHUB_TOKEN_1=your_github_personal_access_token_here
# Optional: add more tokens to increase throughput and rate limits
# GITHUB_TOKEN_2=your_second_github_personal_access_token_here
```

### 3. Run Your First Audit

```bash
# Audit a single repository (tree + last 25 commits) and show only live-verified VALID keys
./target/release/creed repo owner/repo --history --strict
```

---

## Complete Usage Guide

All commands can be run with `./target/release/creed ...` or `cargo run --release -- ...`.

### 1. Ordered Sweep (`hunt`)

Sweeps **174 built-in queries across 63 providers** in deterministic category order (AI → Cloud & Payments → Developer/VCS → SaaS → Messaging & Email → Databases → Private Keys → Generic configs), with automatic Smart Tree Expansion on every matched repository. Use `--list-queries` to print the exact matrix and `--provider=a,b` to focus a sweep.

```bash
# Single full sweep (174 queries, 1 page each), show only VALID findings
./target/release/creed hunt --strict

# Fail the run if GitHub returns a partial or page-capped result set
./target/release/creed hunt --strict-coverage

# Focus on specific providers (aliases like `claude` and `gcp` work)
./target/release/creed hunt --provider=openai,anthropic,github --strict

# Print the provider/query matrix without making any request
./target/release/creed --list-queries

# Single full sweep with 2 pages per query + 5 recent commits per repo
./target/release/creed hunt 2 --history --strict

# Show all findings (VALID, UNVERIFIED, and DEAD/INVALID)
./target/release/creed hunt --history

# Continuous loop mode (waits 15s between full sweeps)
./target/release/creed hunt loop --strict
```

### 2. Custom Query (`scan`)

Run any GitHub Code Search query (`1`–`10` pages, `100` results/page) with automatic Smart Tree Expansion. A query that hits the page cap or returns `incomplete_results=true` prints a coverage warning; add `--strict-coverage` to make that a failed run.

```bash
# Scan 1 page for .env files mentioning OPENAI_API_KEY
./target/release/creed scan "filename:.env OPENAI_API_KEY" 1 --strict

# Scan 2 pages + last 10 commits per matched repo
./target/release/creed scan "extension:py \"AIzaSy\"" 2 --history=10 --strict
```

### 3. Single Repository Audit (`repo`)

Audit a specific `owner/repo` cleanly.

```bash
# Fast API tree scan (up to 300 prioritized files, no clone)
./target/release/creed repo owner/repo --strict

# API tree scan + last 25 commits (default for repo mode)
./target/release/creed repo owner/repo --history --strict

# API tree scan + custom commit depth (1-100)
./target/release/creed repo owner/repo --history=50 --strict

# 100% commit history across ALL branches via temporary bare clone (0 REST API calls)
./target/release/creed repo owner/repo --full-history --strict
```

### 4. Organization / User Audit (`org`)

Lists all non-archived public repositories (up to `100`, sorted by most recently updated) for a GitHub organization or user account and audits each repository.

```bash
# Audit an organization or user (tree + last 10 commits per repo)
./target/release/creed org my-org --history --strict

# Audit full git history of every public repo in an org
./target/release/creed org my-org --full-history --strict
```

### 5. Batch Target File (`targets`)

Create a plain text file (e.g., `targets.txt`) with one `owner/repo` per line (blank lines and `#` comments are ignored):

```text
# Authorized assessment scope
acme-org/backend-api
acme-org/mobile-app
```

Run the batch audit:

```bash
./target/release/creed targets targets.txt --history=10 --strict
./target/release/creed targets targets.txt --full-history --strict
```

### Flags Reference

| Flag | Applies To | Description |
| :--- | :--- | :--- |
| `--strict` | All modes | Only print and save live-verified `VALID` credentials (hides `UNVERIFIED` and `DEAD / INVALID`). |
| `--strict-coverage` | `hunt`, `scan` | Exit `1` when a query reports `incomplete_results=true`, loses a page, or hits the page cap before `total_count` is exhausted. |
| `--provider=a,b` | `hunt` | Restrict the sweep to named providers; canonical names and aliases are accepted (run `--list-queries` for the full list). |
| `--list-queries` | standalone | Print the provider/lane/query matrix and exit without requiring a token. |
| `--history` | All modes | Scan recent commit diffs via GitHub API (defaults: `25` for `repo`, `10` for `org`/`targets`, `5` for `hunt`/`scan`). |
| `--history=N` | All modes | Scan `N` recent commits per repository (`1`–`100`). |
| `--full-history` | `repo`, `org`, `targets` | Bare-clone and stream `git log --all -p` across every commit and branch (`0` REST API quota). |
| `-h`, `--help` | standalone | Print modes, flags, finding states, and examples, then exit `0`. |

---

## Output Files & Caching

Findings are written immediately as they are discovered (safe to interrupt with `Ctrl+C`):

- **Terminal:** Real-time alerts with masked values (`head...tail`), live progress bars, per-query summaries, error breakdowns, and a final `VALID CREDENTIALS THIS SESSION` summary box on exit.
- **`loot/<credential_type>.txt`:** Categorized `VALID` and `UNVERIFIED` findings containing status, full value, source file/commit, and direct GitHub URL. `DEAD / INVALID` findings are printed to the terminal but not written to loot. In `--strict` mode, only `VALID` findings are written.
- **`valid_creds.txt`:** One-line summary of confirmed `VALID` credentials only (`[Type] value - source (detail)`).
- **`.creed_cache.txt`:** Persistent local SHA cache of scanned files, commits, and permanent fetch skips. Entries are written only after verification reaches a terminal status; transient failures are retried on the next run. `--strict` runs record strict-scoped keys so a later non-strict run still shows the findings that were suppressed. The cache is versioned (`creed-cache-v2`); a legacy cache from before verification-aware caching is moved aside to `.creed_cache.txt.pre-v2` on first start. Delete the cache file (`rm -f .creed_cache.txt`) to force a fresh rescan.

---

## Architecture

```text
src/
├── main.rs                    # CLI entry point, flag parsing, mode dispatch, exit codes
├── domain/
│   └── repository.rs          # CodeMatch, CommitInfo, SearchOutcome, FetchError, ScanRepository trait
├── usecase/
│   └── scan_usecase.rs        # Orchestration, tree expansion, diff filtering, SHA cache, reporting
└── infra/
    ├── github_api.rs          # GitHub REST client (adaptive search paging, org/user repos, trees, blobs, diffs)
    ├── queries.rs             # 63-provider / 174-query matrix, aliases, --provider filtering
    ├── regex_parser.rs        # 56 detection signatures, entropy, placeholder & DB-host filters
    ├── live_probe.rs          # Bounded TCP probes (Redis AUTH/PING) + public-IP DNS guard
    ├── signing.rs             # Pure AWS SigV4 and Azure Shared Key signers
    └── verifier.rs            # Shared HTTP client with strict JSON schema verification
```

---

## Known Limitations

- **GitHub Rate Limits:** `/search/code` is limited to `10` requests/minute per token. `hunt` paces the 174-query matrix automatically (`7s` for 1 token, `4s` for 2+ tokens); the **core** API budget (`5000`/hr) is paced separately per token with worker concurrency scaled to the token count, so tree expansion and history deep-dives no longer drain the hourly quota. `403/429` responses are retried after `retry-after`/`x-ratelimit-reset` (capped at `60s`), and an unrecoverable reset is skipped instead of stalling.
- **Broad-Pool Quota Guard:** A query whose result pool exceeds GitHub's `1000`-result cap returns a near-random slice of it, so tree expansion and history deep-diving are skipped for those lanes to protect the core quota; target a repo/org or use a filename-scoped query for a full-coverage audit.
- **Oversized Files & Diffs:** Files and commit diffs exceeding `2 MB` (or rejected by GitHub with `HTTP 422`) are skipped and cached permanently so they are not retried.
- **Non-HTTP-Verifiable Types:** Private keys, webhooks, and tokens with no usable check (1Password, PyPI, Google OAuth client secret, GitHub refresh token) are validated by format/entropy only and reported as `UNVERIFIED`. MySQL, MongoDB, MSSQL, AMQP, and SMTP URIs are reported `UNVERIFIED` with a TCP-reachability note.
- **Same-File Pairing:** AWS (`AWS_SECRET_ACCESS_KEY`), Twilio (Account SID + API secret / auth token), Vault (`VAULT_ADDR`), Shopify (`*.myshopify.com` domain), and Docker (username) are verified only when the second half appears in the same file; a lone half is `UNVERIFIED`.
- **SSRF Guard:** Every probe that connects to a host taken from the leaked value resolves it first and refuses private, loopback, link-local, CGNAT, and reserved addresses (DB URIs are additionally rejected at parse time). DNS is resolved before the check and again by the client, which narrows the DNS-rebinding window rather than closing it.
- **Search Coverage Is Observable, Not Infinite:** a query returns at most `1,000` results (`100`/page × `10` pages), and GitHub Code Search only indexes the default branch. `hunt` now reports `returned/total`, per-page errors, and `incomplete_results`; raise the page argument or use `--strict-coverage` when a partial sweep is unacceptable.
- **Global Search Freshness:** Broad `/search/code` queries mostly return older indexed repositories where major-provider keys are frequently already revoked. For real assessments, targeted `repo`, `org`, and `targets` audits with `--history` / `--full-history` are significantly more effective.

---

## Development & Contributing

Contributions, bug reports, and new provider verifiers are welcome. Before opening a pull request, ensure formatting, lints, and unit tests pass:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## License

This project is licensed under the [MIT License](LICENSE).

---

## Disclaimer

Creed is built strictly for educational purposes, defensive DevSecOps auditing, authorized penetration testing, and bug bounty programs. Do not run this tool against systems or repositories without explicit authorization. The authors assume no liability for misuse.
