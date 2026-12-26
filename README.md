<p align="center">
  <img src="assets/creed-logo.png" alt="Creed - Automated Exposure Assessment Tool" width="680" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-Edition%202024-orange?style=flat-square&logo=rust" alt="Rust Edition 2024" />
  <img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Runtime-Tokio%20Async-6366F1?style=flat-square" alt="Tokio Async" />
  <a href="https://github.com/Hytam-Tech/CREED/actions/workflows/ci.yml"><img src="https://github.com/Hytam-Tech/CREED/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Hytam-Tech/CREED/releases"><img src="https://img.shields.io/github/v/release/Hytam-Tech/CREED?style=flat-square" alt="Latest release" /></a>
</p>

<p align="center">
  Finds exposed secrets and weak spots — on public GitHub and on live websites — and proves every finding is real before it lands in the report.
</p>

---

## What Creed is

One command-line program, two jobs.

**Find leaked credentials.** It searches public GitHub repositories and commit history for API keys, tokens, database logins, and private keys, then asks the provider that issued each key whether it still works. Working keys are separated from dead ones.

**Map a website's weak spots.** Give it a domain or a list of hosts. It walks the site, checks the usual exposed files, open admin panels, missing security headers, weak cookies, leftover debug error pages, and reachable cloud services, then writes a report you can hand to a client.

What matters most: **a finding is not a guess.** Every item in the report comes with a command you can paste into a terminal to see the same result yourself, plus a `verify` command that re-runs the check later to prove the issue is still there.

---

## Table of Contents

- [Install](#install)
- [Quick start](#quick-start)
- [How to use it: websites](#how-to-use-it-websites)
  - [Scan one site](#scan-one-site)
  - [Scan many sites](#scan-many-sites)
  - [Scan a site behind a login](#scan-a-site-behind-a-login)
  - [Check two accounts against each other (IDOR)](#check-two-accounts-against-each-other-idor)
  - [Turn on the deeper checks](#turn-on-the-deeper-checks)
  - [Find subdomains](#find-subdomains)
  - [Let it hunt on its own](#let-it-hunt-on-its-own)
  - [See what changed since last time](#see-what-changed-since-last-time)
  - [Rebuild the report](#rebuild-the-report)
  - [Re-check the findings](#re-check-the-findings)
  - [Look closer at one finding](#look-closer-at-one-finding)
- [How to use it: GitHub](#how-to-use-it-github)
  - [hunt — the full sweep](#hunt--the-full-sweep)
  - [scan — your own query](#scan--your-own-query)
  - [repo — one repository](#repo--one-repository)
  - [org — a whole organization](#org--a-whole-organization)
  - [targets — a list of repositories](#targets--a-list-of-repositories)
- [Reading the report](#reading-the-report)
- [Why you can trust a finding](#why-you-can-trust-a-finding)
- [All flags](#all-flags)
- [Files Creed writes](#files-creed-writes)
- [What it checks for](#what-it-checks-for)
- [Supported credentials](#supported-credentials)
- [Limits](#limits)
- [Authorized use](#authorized-use)

---

## Install

Three steps.

**1. Install Rust** (skip if `cargo --version` already works):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

**2. Build Creed:**

```bash
git clone https://github.com/yourusername/creed.git
cd creed
cargo build --release
```

The program is now at `./target/release/creed`. Copy it anywhere on your `PATH`, or call it by full path.

**Prefer `cargo run`?** You can skip the build output path and run straight from the source tree. The `--` separates Cargo's own flags from Creed's arguments, so keep it:

```bash
cargo run -- web scan --target example.com --engagement ./creed-example
cargo run -- hunt --strict
```

Every example in this guide works either way — just replace `./target/release/creed` with `cargo run --`. The release binary is faster; `cargo run` is handy while you're hacking on the code.

**3. Add a GitHub token** — only needed for the GitHub modes. The website scanner works without it.

```bash
cp .env.example .env
```

Open `.env` and paste one personal access token. A read-only token is enough; no write permissions are required.

```env
GITHUB_TOKEN_1=your_github_personal_access_token_here
# Optional. More tokens means higher rate limits:
# GITHUB_TOKEN_2=your_second_token_here
```

Check it works:

```bash
./target/release/creed --help
./target/release/creed web help
```

---

## Quick start

The whole loop is four steps, about five minutes.

**Step 1 — scan a site:**

```bash
./target/release/creed web scan \
  --target https://example.com \
  --engagement ./creed-example \
  --client example
```

- `--engagement` is the folder where results are kept.
- `--client` is the label printed at the top of the report.

Creed prints a summary line when it finishes:

```
[+] done targets=1 resolved=1 fetched=42 failed=0 skipped=0 secrets=0 confirmed=0 exposures=8 findings=8 notes=4
[*] report: ./creed-example/report.md
```

`findings` are real issues. `notes` are things it noticed but are not actionable on their own (a missing security header your program excludes, a CDN port, a third-party source map). They are kept for context and never counted as issues.

**Step 2 — read the report.** Two formats are written: `report.md` for the terminal and email, `report.html` for the browser.

```bash
less ./creed-example/report.md          # or open the HTML in a browser:
xdg-open ./creed-example/report.html    # macOS: open  ./creed-example/report.html
```

Both open with a table saying how many Critical / High / Medium / Low / Info issues were found, then one entry per finding, each with the exact command that reproduces it.

**Step 3 — reproduce one finding by hand.** Copy any `Reproduce:` line from the report and paste it into a terminal. You should see the same evidence Creed saw. If you don't, that finding is wrong.

**Step 4 — re-check everything later:**

```bash
./target/release/creed web verify --engagement ./creed-example
```

Every finding gets one line: `VERIFIED`, `STALE`, `GONE`, or `SKIPPED`, with the reason.

That is the whole loop. Every time you re-scan the same site, Creed also prints what moved since the last run (`new`, `still`, `fixed`) so you can see at a glance what got fixed and what came back. Everything below is options on top of it.

---

## How to use it: websites

### Scan one site

```bash
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --client acme
```

`--target` takes a bare host (`app.example.com`), a host with a port (`app.example.com:8443`), or a full URL (`https://app.example.com`). The same formats work one-per-line in an inventory file.

Good defaults to know:

- `--concurrency 3` to `8` is a sensible range for a live client site. Higher finishes faster but is noisier.
- `--timeout 20` stops one slow or dead host from stalling the whole run.
- `--profile stealth` makes Creed pace itself harder when you must stay quiet.
- `--delay 250` pauses 250 ms between requests, to stay under an edge rate limit.

Scanning your own test box, or anything you want to be gentle with? Start quiet:

```bash
./target/release/creed web scan \
  --target https://staging.example.com \
  --engagement ./creed-web/mybox \
  --profile stealth --concurrency 1 --delay 300 --depth 0
```

That fetches the home page, paces every request, and runs the standard checks without crawling — a good first look before a deeper run.

### Scan many sites

Put one host per line in a text file. Blank lines and lines starting with `#` are ignored. A line can be a bare host (`app.example.com`), a host with a port (`app.example.com:8443`), or a full URL (`https://app.example.com`).

```bash
# Scan the whole list
./target/release/creed web scan --inventory hosts.txt --engagement ./creed-web/acme --client acme

# Same list, but skip hosts that already finished
./target/release/creed web scan --inventory hosts.txt --engagement ./creed-web/acme --resume

# Fast pass: fetch each home page, run no checks, verify nothing
./target/release/creed web scan --inventory hosts.txt --engagement ./creed-web/acme --no-checks --no-verify
```

Output from subfinder or amass works as-is.

### Scan a site behind a login

Private pages usually hold the interesting problems. Creed can scan with your session, and it asks for one thing: **a piece of text that only a logged-in user can see.**

**Step 1 — log in** to the site in your browser, as the user you're testing.

**Step 2 — copy the session.** Open DevTools → Network → click any request → copy the whole value of the `Cookie:` request header.

**Step 3 — pick a marker.** Find text on a private page that does not appear anywhere public: a username, an invoice number, a balance label. For example: `Hello John Smith`.

**Step 4 — scan with the session:**

```bash
./target/release/creed web scan \
  --target https://app.example.com \
  --engagement ./creed-web/acme \
  --cookie "JSESSIONID=abc123; AltoroAccounts=%22..." \
  --auth-marker "Hello John Smith"
```

**Step 5 — read the result.** Two things can come back:

- **Authentication bypass** — a page that should require the login served your marker to a request with no cookie at all.
- **JWT with no signature** — if your cookie or bearer token is a JWT and the server accepts a rewritten copy with the signature stripped, that is reported as Critical. It needs no secret to exploit, so it means anyone can forge any identity.

Both only fire when the marker actually shows up. A page that returns `200` with a login form is not a bypass, and is not reported.

### Check two accounts against each other (IDOR)

IDOR means account B can read account A's private page. You need two accounts you control.

**Step 1 — get both sessions** the same way as above: cookie A and cookie B.

**Step 2 — scan with both:**

```bash
./target/release/creed web scan \
  --target https://app.example.com \
  --engagement ./creed-web/acme \
  --cookie "session=AAAA" \
  --cookie-b "session=BBBB" \
  --auth-marker "Hello John Smith"
```

**Step 3 — read the finding.** `IDOR: a second identity can read a private page` means account B's request came back with account A's marker. The report's reproduction is a two-line recipe: sign in as B, then request A's URL.

**Step 4 — re-check it.** `web verify` needs account B again, so pass the second cookie:

```bash
./target/release/creed web verify --engagement ./creed-web/acme --cookie-b "session=BBBB"
```

Without `--cookie-b` the finding reports `SKIPPED`, on purpose — Creed will not pretend it re-checked something it could not.

### Turn on the deeper checks

All off by default. Each one sends more requests, so turn on only the ones the engagement allows.

```bash
# Try one default password per admin panel, fill in forms, test for SSRF
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --intrusive

# A short list of real paths, plus a small port sweep
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --deep

# Cloud services on the host, and public storage buckets named after it
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --cloud

# Render JavaScript-only pages in a real browser first
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --headless

# Present a real Chrome TLS/HTTP2 fingerprint
./target/release/creed web scan --target app.example.com --engagement ./creed-web/acme --impersonate
```

What each one does:

- **`--intrusive`** tries one default password per admin panel (Tomcat, Grafana, Jenkins, Nacos, WordPress), stops that panel the moment it sees a lockout, and turns on the probes that can change the server: filling in forms (feedback, comments, login) and trying SSRF. Without it, an unauthenticated scan only follows links and probes read-only URL parameters — it never submits a form that writes.
- **`--deep`** tries a short list of real paths, plus a port sweep on `80`, `443`, `8080`, `8443`, and `22`. It reuses your auth headers, so private paths surface too.
- **`--cloud`** looks for Elasticsearch `:9200`, Docker `:2375`, etcd `:2379`, Kubernetes `:6443`, and public S3 / GCS / Azure / Firebase buckets named after the host. A bucket only counts when it returns a real file listing; a login page or permission error does not.
- **`--headless`** opens the page in the Chromium / Chrome / Brave already on your machine, waits for any challenge to clear, then scans the rendered page. Point at a specific browser with `CREED_BROWSER=/usr/bin/chromium`.
- **`--impersonate`** runs a `curl-impersonate` binary so the handshake looks like real Chrome. Point at it with `CREED_CURL`. If the binary is missing, the scan stops with an error rather than quietly falling back. Any `curl` works as a stand-in for the request path (`CREED_CURL=/usr/bin/curl`), but only the real `curl-impersonate` changes the fingerprint.

### Find subdomains

```bash
./target/release/creed web discover --domain acme.com --engagement ./creed-web/acme
./target/release/creed web scan --inventory ./creed-web/acme/discovered.txt --engagement ./creed-web/acme
```

This uses passive sources only. If one source fails it is skipped and the others still report. Add `--verbose` to print every host as it is found.

### Let it hunt on its own

Hunt pulls hostnames from public sources and scans them in a loop, until a budget runs out or several passes in a row find nothing new. Wildcard DNS and parked domains are skipped.

```bash
# Hunt for 30 minutes, at most 500 hosts
./target/release/creed web hunt --engagement ./creed-hunt --limit 500 --duration 30m

# Stay inside a request budget
./target/release/creed web hunt --engagement ./creed-hunt --max-requests 20000

# Bigger batches, deeper crawl
./target/release/creed web hunt --engagement ./creed-hunt --exhaustive --duration 2h

# Repeat forever, every 6 hours
./target/release/creed web hunt loop --interval 6h --engagement ./creed-hunt

# Anonymously through Tor (aborts if Tor is not really up — no direct fallback)
./target/release/creed web hunt --engagement ./creed-hunt --egress tor --limit 200
```

Blocked hosts go back in the queue after `--requeue-after` (default 6h), up to `--max-attempts` tries.

Send yourself a summary after each pass:

```bash
./target/release/creed web hunt --engagement ./creed-hunt --duration 1h \
  --notify-webhook https://hooks.example.com/creed
```

Or to Telegram with `--telegram-token <token> --telegram-chat <chat_id>`.

### See what changed since last time

```bash
./target/release/creed web diff --engagement ./creed-web/acme
```

Each real finding is labelled `NEW`, `STILL`, or `FIXED`. Notes are not diffed — only issues are. On a retainer, this is the line that shows the client what got fixed and what came back.

You do not have to remember to run this. Every `web scan` prints the same `new` / `still` / `fixed` counts on its own, comparing against the previous run before it saves this one.

### Rebuild the report

```bash
./target/release/creed web report --engagement ./creed-web/acme
```

Rebuilds `report.md`, `report.json`, and `report.html` from the stored database. It does not scan anything.

Have a finding you have reviewed and accepted and do not want to see again? Pass it into the baseline:

```bash
./target/release/creed web report --engagement ./creed-web/acme --accept <fingerprint>
```

That finding is moved into an "Accepted baseline" note and stops re-alerting on later scans. The fingerprint is printed in the report.

### Re-check the findings

```bash
./target/release/creed web verify --engagement ./creed-web/acme
```

One line per finding with `VERIFIED`, `STALE`, `GONE`, or `SKIPPED`, plus the reason. Run it before you send a report, and again a month later if the client asks whether the issues were fixed.

A finding found behind a login is re-checked with that same session, so pass the same auth flags you scanned with.

### Look closer at one finding

Each finding has a fingerprint shown in the report. To print the evidence behind it again:

```bash
./target/release/creed web explain <fingerprint> --engagement ./creed-web/acme
```

That prints the exact request, the response status, and the text that matched.

---

## How to use it: GitHub

These modes search public GitHub, expand every matching repository, optionally read commit history, and check each credential against the provider that issued it.

Every hit gets a status: `VALID` (tested live and it works), `UNVERIFIED` (looks real, no safe way to test it), or `DEAD / INVALID` (the provider rejected it). Add `--strict` to see only `VALID`.

### hunt — the full sweep

Runs Creed's built-in query library across every supported provider.

```bash
# One full sweep, only working credentials
./target/release/creed hunt --strict

# Two result pages per query, last 5 commits of each matched repo
./target/release/creed hunt 2 --history --strict

# Only some providers (aliases like claude and gcp work)
./target/release/creed hunt --provider=openai,anthropic,github --strict

# Print the query list without making a single request
./target/release/creed hunt --list-queries

# Sweep forever, 15 seconds between passes
./target/release/creed hunt loop --strict
```

Add `--strict-coverage` if a partial result set should count as a failure (GitHub capped the results, or reported an incomplete search).

### scan — your own query

```bash
# .env files mentioning an OpenAI key
./target/release/creed scan "filename:.env OPENAI_API_KEY" 1 --strict

# Google API keys in Python files, 2 pages deep, last 10 commits per repo
./target/release/creed scan "extension:py \"AIzaSy\"" 2 --history=10 --strict
```

### repo — one repository

```bash
# File tree only, no clone
./target/release/creed repo owner/repo --strict

# File tree plus the last 25 commits
./target/release/creed repo owner/repo --history --strict

# A custom commit depth (1–100)
./target/release/creed repo owner/repo --history=50 --strict

# Entire history of every branch, via a temporary bare clone (no API quota)
./target/release/creed repo owner/repo --full-history --strict
```

### org — a whole organization

Every non-archived public repository, up to 100, most recently updated first.

```bash
./target/release/creed org my-org --history --strict
./target/release/creed org my-org --full-history --strict
```

### targets — a list of repositories

One `owner/repo` per line. Blank lines and lines starting with `#` are ignored.

```text
# Authorized assessment scope
acme-org/backend-api
acme-org/mobile-app
```

```bash
./target/release/creed targets targets.txt --history=10 --strict
./target/release/creed targets targets.txt --full-history --strict
```

---

## Reading the report

Every report opens with a **Host Status** table. Read it before the findings — it says how much the scan actually covered.

| Status | What it means | What to do |
| :--- | :--- | :--- |
| `clean` | Every check ran, nothing found. | Nothing. |
| `partial` | Checks ran, but some paths were blocked or some pages failed. The findings are real; the silence is not proof. | Retry those paths, or scan again later. |
| `blocked` | A WAF or bot challenge refused the scan at the door. | Try `--headless`, `--impersonate`, or ask the client to allowlist you. |
| `needs-auth` | The home page answered `401` or `403` — a login wall. Any finding would be about the wall, not the app, so none are reported. | Log in and pass `--cookie` / `--bearer`, or scan a public path. |
| `throttled` | The host rate-limited the scan (it answered `429`). | Wait and rescan, lower `--concurrency`, raise `--timeout`, or add `--delay`. |
| `untestable` | Every path returned the same page (a JavaScript-only app). Nothing could be checked. | Use `--headless`, or test the API directly. |
| `error` | The host did not answer at all. | Check the DNS, port, and certificate. |

The report then splits into three sections:

- **Findings** — real issues. These are counted in the severity totals, and these are what `web verify` re-checks and `web diff` tracks.
- **Surface Notes** — things the scan noticed that are not worth acting on by themselves, like an edge/CDN port or a framework-only source map. They are kept for context and never counted as issues.
- **Excluded by Program Policy** — things observed that the program's own rules exclude from bounties (a missing security header, TLS config, DMARC/SPF, a technology fingerprint). Each carries the reason it was set aside. Submit nothing from this list.

Each finding lists its severity, how sure Creed is, the URL, a one-line impact, the command that reproduces it, and the steps a person would take.

---

## Why you can trust a finding

The rules Creed holds itself to:

- **Every finding has a reproduction.** If the command in the report doesn't work in your terminal, the finding is wrong.
- **`verify` re-runs the check.** It does not read a saved flag. `VERIFIED` means the evidence was just reproduced; `STALE` means the page changed and the issue is gone; `GONE` means the page or host is unreachable now.
- **A status code is never proof.** An admin panel is only reported if its actual login page came back, not merely a `200`. A private page is only reported as readable if text that only a logged-in user should see is visible without logging in.
- **Blocked is not clean.** When a WAF, a challenge page, or a JavaScript-only app hides the site, the host is marked `blocked` or `untestable`. You will never see "0 findings" standing in for "we couldn't look." A host that rate-limits mid-scan is marked `throttled`, not `clean`.
- **Noise is kept out of the counts.** Things that look like issues but aren't actionable stay in Surface Notes, separate from the Findings.

---

## All flags

### Web scan

| Flag | What it does |
| :--- | :--- |
| `--target <domain>` | Scan one host. |
| `--inventory <file>` | Scan a list of hosts, one per line. |
| `--engagement <dir>` | Where results are stored (default `./creed-web`). |
| `--client <name>` | Name printed at the top of the report. |
| `--profile client\|stealth\|hunt` | Speed and quietness preset. |
| `--concurrency <n>` | How many hosts to scan at once. |
| `--timeout <secs>` | Per-request timeout. |
| `--max-body <bytes>` | Largest response to keep in memory. |
| `--depth <n>` | How far to follow links (default 3, `0` off). |
| `--max-pages <n>` | Page limit per host (default 500). |
| `--max-time <secs>` | Wall-clock cap per host; on expiry the scan stops and still writes a partial report (default 300, `0` off). |
| `--passive-discover` | Seed a single-target scan with passive subdomain feeds (crt.sh, OTX, RapidDNS, HackerTarget, UrlScan). |
| `--seed <n>` | Use the same probe paths on every run. |
| `--delay <ms>` | Pause between requests, to stay under a rate limit (0–60000). |
| `--resume` | Skip hosts that already finished. |
| `--verbose` | Print progress for each host. |
| `--no-checks` | Skip the exposure checks. |
| `--verify` | Prove a leaked credential by connecting to the live service (off by default). |
| `--no-verify` | Skip live credential checking (the default). |
| `--cookie <K=V>` | Session cookie (repeatable). |
| `--bearer <tok>` | `Authorization: Bearer` header. |
| `--header <K: V>` | Extra request header (repeatable). |
| `--auth-marker <str>` | Text only a logged-in user sees. Turns on the access-control and JWT checks. |
| `--cookie-b <K=V>` | A second account's cookie, for IDOR (repeatable). |
| `--replay-cookies` | Replay a verified cookie and confirm access with the marker. |
| `--intrusive` | One default password per panel, form probes, SSRF. |
| `--deep` | A short path list, plus a TCP port sweep. |
| `--cloud` | Cloud services on the host, and public buckets. |
| `--headless` | Render JavaScript and challenge pages in a real browser. |
| `--impersonate` | A real Chrome TLS/HTTP2 fingerprint via `curl-impersonate`. |
| `--origin-ip <ip[:port]>` | Send requests to this IP while keeping the real Host and hostname (for an origin behind a CDN). |
| `--origin-insecure` | Accept an origin certificate that does not match the hostname. |

Auth flags are only sent to hosts inside the engagement, never to a redirect target outside it.

### Web verify

`web verify` re-runs each finding's proof against the live target and prints `VERIFIED`, `STALE`, `GONE`, or `SKIPPED`.

Pass the same auth flags you scanned with, or a finding behind a login is re-requested anonymously and comes back `GONE`.

| Flag | Meaning |
| :--- | :--- |
| `--engagement <dir>` | Engagement to re-check (default `./creed-web`). |
| `--cookie <K=V>` | Session cookie, so a finding behind a login is re-checked with it (repeatable). |
| `--bearer <tok>` | `Authorization: Bearer` header. |
| `--header <K: V>` | Extra request header (repeatable). |
| `--cookie-b <K=V>` | Second account's cookie, so an IDOR finding is re-checked instead of skipped (repeatable). |
| `--impersonate` | Re-check through the `curl-impersonate` transport the scan used. |

A proof that sets a header itself — the forged JWT, the second IDOR identity — keeps its own value. Your session headers are added only where the proof left the header unset.

### Web hunt

| Flag | What it does |
| :--- | :--- |
| `--limit <n>` | Stop after n hosts. |
| `--duration <t>` | Stop after this long (`30m`, `2h`). |
| `--max-requests <n>` | Stop after this many requests. |
| `--dry-cycles <n>` | Stop after n empty passes (default 3). |
| `--requeue-after <t>` | Retry a blocked host after this delay (default 6h). |
| `--max-attempts <n>` | Give up on a host after n tries (default 3). |
| `--batch <n>` | Hosts pulled from each source per pass (default 25). |
| `--exhaustive` | Bigger batches, deeper crawl. |
| `--interval <t>` | Sleep between passes in `hunt loop` (default 6h). |
| `--egress direct\|tor` | Network path. `tor` aborts if no real Tor exit is found. |
| `--tor-proxy <addr>` | SOCKS proxy (default `127.0.0.1:9050`). |
| `--notify-webhook <url>` | POST a summary after each pass. |
| `--telegram-token <t>` / `--telegram-chat <id>` | Push the summary to Telegram. |
| `--notify-interval <t>` | Minimum gap between notifications (default 60s). |
| `--verify` | Prove a leaked credential by connecting to the live service (off by default). |

### Web report

| Flag | What it does |
| :--- | :--- |
| `--engagement <dir>` | Engagement to rebuild (default `./creed-web`). |
| `--accept <fingerprint>` | Accept a finding into the baseline so it stops re-alerting (repeatable). |

### Web discover

| Flag | What it does |
| :--- | :--- |
| `--domain <domain>` | Domain to enumerate. |
| `--engagement <dir>` | Write `discovered.txt` here. |
| `--verbose` | Print every host found. |

### GitHub modes

| Flag | What it does |
| :--- | :--- |
| `--strict` | Only show and save credentials proven live. |
| `--strict-coverage` | Exit non-zero when a search set was partial or capped. |
| `--history[=N]` | Read the last N commits per repo. |
| `--full-history` | Read every branch's full history (no API quota). |
| `--provider=a,b` | Restrict `hunt` to named providers. |
| `--list-queries` | Print the query list and exit. |

---

## Files Creed writes

**Website modes** keep everything in the engagement folder:

| File | What's in it |
| :--- | :--- |
| `report.md` | The report you send to a client. |
| `report.json` | The same thing, machine-readable. |
| `report.html` | The same report as a single self-contained web page (open it in a browser). |
| `creed.db` | A database of hosts, URLs, and findings. |
| `engagement.toml` | Engagement settings. |
| `findings_snapshot.json` | Used by `web diff` to spot changes. |
| `baseline.json` | Findings you have accepted, so they stop re-alerting (see `--accept`). |
| `discovered.txt` | The subdomain list from `web discover`. |

**GitHub modes** write as they go, so `Ctrl+C` is safe:

| File | What's in it |
| :--- | :--- |
| `loot/<type>.txt` | Every `VALID` and `UNVERIFIED` hit, with the source file, commit, and URL. |
| `valid_creds.txt` | One line per confirmed credential. |
| `.creed_cache.txt` | What was already scanned. Delete it to force a full rescan. |

Secret values are always masked in the terminal and in the report.

---

## What it checks for

Every check below comes with a proof that `verify` re-runs later. Findings that fall under your program's own exclusions (missing header, TLS config, DMARC, technology fingerprint) are moved into a separate "Excluded by Program Policy" section and never counted as issues.

**On every scan:**

- **TLS certificate** — an expired, wrong-host, or untrusted certificate. The host is marked `blocked` with the reason named, never a vague `error`.
- **Subdomain takeover** — the host still points (by CNAME) at a third-party provider that no longer serves it, and the page carries that provider's "not found" message. Sixteen providers are recognised (Vercel, GitHub Pages, S3, Netlify, Fastly, Azure, Pantheon, Shopify, Zendesk, Tumblr, and more). That name is an unclaimed resource someone else can claim.
- **Security headers and cookies** — weak HSTS (`max-age` below 15552000, missing `includeSubDomains` or `preload`), CSP that allows inline scripts, `unsafe-eval`, wildcard origins, or leaves `object-src`/`base-uri` open, and CORS that trusts any origin or allows credentials. Missing `Cross-Origin-*-Policy`, `Permissions-Policy` wildcards, legacy `X-XSS-Protection`, and a missing `security.txt` are reported too. Cookies without `Secure`, `HttpOnly`, or `SameSite` are findings, and a cookie value that leaks an internal IP (F5 `BIGipServer` hex encoding or a dotted private address) is flagged.
- **Edge and framework fingerprint** — F5 BIG-IP (`TS*` / `BIGipServer` cookies, reject pages) and Next.js deployment metadata (`x-nextjs-*` headers, `dpl=` build id), plus an HTTP:80 vs HTTPS fingerprint comparison and asset-divergence notes when a client-referenced origin resolves to a different IP.
- **Exposed paths** — admin and login panels, `.git`, backups, config files. A panel is reported only when its real login page is served, not on a bare `200`.
- **Admin panels** — a panel that redirects to a real login gate (SSO, `/login`) is gating, not exposing, and is not reported.
- **Debug error pages and developer endpoints** — an app left in debug mode answers a request for a route that does not exist with a full stack trace: absolute server paths, framework and PHP versions, the SQL it ran, and the values it bound. Creed sends one harmless request to a made-up API route, then checks the usual framework developer endpoints (Ignition, Telescope, Horizon, Spring Actuator, Symfony profiler). Anything exposed is reported with the exact `curl` to see it. A plain "not found" stays silent — it only counts when the response really carries internals.
- **GraphQL introspection** — an unauthenticated introspection query that returns the whole schema.
- **Email records** — SPF and DMARC for the domain. A wildcard CNAME that swallows the DMARC record, so no policy is served at all, is reported as the real cause rather than as a plain "missing DMARC."
- **Open redirect** — a redirect parameter that sends the browser to a host outside the target.

**Injection probes** (run on a normal unauthenticated scan; behind a login they need `--intrusive`):

- **SQL injection** — an error string from the database, or a blind delay that repeats on a second round.
- **Reflected XSS** — the payload comes back unescaped. With `--headless` it must actually change the rendered page.
- **SSRF** — the server fetches your canary URL and echoes it back.
- **Server-side template injection (SSTI)** — a template expression is evaluated by the server. Confirmed by arithmetic: `{{1337*1337}}` must come back as `1787569`, which a plain reflection cannot produce.
- **XML external entity (XXE)** — only against an endpoint whose request body is XML. The parser resolves an entity that reads a local file, and the file contents come back.
- **Local file inclusion / path traversal** — a file, path, page, or template parameter that climbs out of the web root and returns the contents of `/etc/passwd` or `win.ini`, while a benign control value does not.

Behind a login, two more run when you pass `--auth-marker`:

- **Access control / IDOR** — a page that should need a login serves text only that user should see, or a second account can read the first account's private page.
- **JWT with no signature** — the server accepts a token with the signature stripped, which means anyone can forge any identity. Reported Critical.

---

## Supported credentials

56 credential types, in 7 families. Each comes back `VALID`, `UNVERIFIED`, or `DEAD / INVALID`.

<details>
<summary>Show the full list</summary>

**AI and model APIs** — OpenAI (legacy, project, service, admin), Anthropic, Google Gemini, Groq, HuggingFace, Replicate, OpenRouter are checked live; Perplexity and xAI by format only.

**Cloud and payments** — AWS access keys (checked when the secret is in the same file), Stripe live/restricted, Google OAuth tokens, Azure Storage keys, DigitalOcean, Supabase service keys are checked live; Google OAuth client secrets by format only.

**Developer and infrastructure** — GitHub PATs/OAuth/App tokens, GitLab, npm, Terraform Cloud, HashiCorp Vault (when `VAULT_ADDR` is present), Doppler are checked live; PyPI, 1Password, GitHub refresh tokens by format only.

**SaaS** — Shopify (when the shop domain is present), Notion, Linear, Airtable, New Relic are checked live.

**Messaging and email** — Slack (tokens and webhooks), Discord (bots and webhooks), Telegram, Mailgun, Brevo, Resend are checked live; unresolved webhooks by format only.

**Databases and brokers** — PostgreSQL connects live; Redis runs `AUTH`/`PING` live; ClickHouse runs `SELECT 1` live; MongoDB, MySQL, MSSQL, AMQP, and SMTP are format-checked with a TCP reachability note.

**Private keys** — RSA, OpenSSH, PGP, EC, PKCS#8, and encrypted PEM blocks are validated by structure.

</details>

---

## Limits

- **GitHub search is capped.** A query returns at most 1,000 results and only searches the default branch. Use `--strict-coverage` when a partial sweep is unacceptable, or target a specific repo or org for full coverage.
- **Some secrets come in pairs.** AWS, Twilio, Vault, Shopify, and Docker need their other half (a secret, SID, address, domain, or username) in the same file. A lone half is `UNVERIFIED`, not a false alarm.
- **Some secrets can't be tested.** Private keys, webhooks, and tokens with no safe endpoint are checked by format only.
- **Broad searches turn up old code.** For real depth, audit specific repos or orgs with `--history` or `--full-history`.
- **A WAF can stop the scan.** That is recorded as `blocked`, never as "clean." `--impersonate` changes the network fingerprint and `--headless` runs the JavaScript gate, but there is no CAPTCHA solver and no proxy rotation beyond Tor.
- **Rate limits are handled, not bypassed.** A host that answers `429` mid-scan is marked `throttled`. Raise `--delay` or lower `--concurrency` and rescan.
- **SSRF needs an answer.** If a server fetches your URL but never echoes anything back (blind SSRF), it is not reported. Silence is not claimed as a finding.
- **IDOR is page-level.** Creed compares what two accounts can read on crawled pages. It does not walk through numeric IDs looking for other people's objects.
- **SQL injection is timing-based.** Detection and confirmation measure response time. Data extraction is not automated.
- **SSTI confirms by arithmetic, not by a payload echo.** A page that merely reflects `{{7*7}}` is not reported — the server must actually compute the value.
- **XXE needs an XML request body.** With no discovered XML endpoint there is nothing to inject into, so the check stays silent rather than guessing one and manufacturing a false positive.
- **XSS proof needs a browser.** With `--headless`, a payload must actually change the rendered page. Without it, the finding is a reflection, labelled as one.
- **`--impersonate` and `--egress tor` need software you may not have.** A real fingerprint change needs `curl-impersonate`; a plain `curl` set as `CREED_CURL` runs the same request path but not the fingerprint. Tor needs a running daemon. Both fail loudly rather than pretending to work.
- **IDOR re-check needs the second account.** `web verify` reports `SKIPPED` unless you pass `--cookie-b` again.
- **Email checks cover SPF and DMARC, not DKIM.** A DKIM selector can't be discovered from the domain alone, so a guess would be worthless. SPF and DMARC are the records that can be read without a secret.

---

## Authorized use

> **Please use Creed responsibly.** It sends real requests to real hosts, and even a read-only scan can show up in access logs and trigger rate limits or alerts. The safest place to try it is your own lab or a test system you control. When you test outside your lab, do it only on systems you own, systems you have written permission to test, or a published bug-bounty scope that covers the target. Testing a system without authorization may be illegal, even if nothing is changed. The authors are not responsible for misuse or for any damage caused by running Creed.

Creed is meant for your own assets, for client engagements you are permitted to run, and for public bug-bounty scopes. It is not meant for systems you have no right to test.

---

## License

MIT. See [LICENSE](LICENSE).
