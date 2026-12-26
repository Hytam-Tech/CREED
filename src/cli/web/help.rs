#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HelpScope {
    All,
    Scan,
    Hunt,
    Verify,
}

pub fn print_help(scope: HelpScope) {
    print!("{}", help_text(scope));
}

pub fn help_text(scope: HelpScope) -> String {
    let mut out = String::new();
    let scan = matches!(scope, HelpScope::All | HelpScope::Scan);
    let hunt = matches!(scope, HelpScope::All | HelpScope::Hunt);
    let verify = matches!(scope, HelpScope::All | HelpScope::Verify);

    out.push_str("creed web\n\nUSAGE\n");
    if scan {
        out.push_str("  creed web scan --inventory <file> --engagement <dir> [flags]\n");
        out.push_str("  creed web scan --target <domain> --engagement <dir> [flags]\n");
    }
    if hunt {
        out.push_str("  creed web hunt --engagement <dir> --limit <n>|--duration <t> [flags]\n");
        out.push_str("  creed web hunt loop --interval <t> --engagement <dir> [flags]\n");
    }
    if scope == HelpScope::All {
        out.push_str("  creed web diff --engagement <dir>\n");
        out.push_str("  creed web discover --domain <domain> [--engagement <dir>]\n");
        out.push_str("  creed web report --engagement <dir> [--accept <fingerprint>]\n");
    }
    if verify {
        out.push_str("  creed web verify --engagement <dir> [--cookie <n=v>] [--cookie-b <n=v>] [--bearer <tok>] [--header <Name: V>] [--impersonate]\n");
        out.push_str("  creed web explain <fingerprint> [--engagement <dir>]\n");
    }
    out.push('\n');

    if scan {
        out.push_str("SCAN FLAGS\n");
        out.push_str("  --inventory <file>   host list from subfinder/amass (one per line)\n");
        out.push_str("  --target <domain>    single target instead of an inventory\n");
        out.push_str("  --engagement <dir>   output directory (default ./creed-web)\n");
        out.push_str("  --client <name>      engagement client label\n");
        out.push_str("  --profile <name>     client | stealth | hunt\n");
        out.push_str("  --concurrency <n>    parallel targets (default from profile)\n");
        out.push_str("  --timeout <secs>     per-request timeout (default 45)\n");
        out.push_str("  --max-body <bytes>   response body cap (default 2097152)\n");
        out.push_str("  --verify             prove leaked credentials against the live service (default off)\n");
        out.push_str("  --no-verify          skip live credential verification (default)\n");
        out.push_str("  --no-checks          skip calibration and exposure checks\n");
        out.push_str("  --depth <n>          crawl depth, same-origin links (default 3, 0 off)\n");
        out.push_str(
            "  --max-pages <n>      pages fetched beyond the root per target (default 500)\n",
        );
        out.push_str(
            "  --max-time <secs>    per-host crawl time cap; partial report on expiry (default 300, 0 off)\n",
        );
        out.push_str("  --replay-cookies     replay a verified session cookie to prove access\n");
        out.push_str("  --auth-marker <str>  authenticated-access marker required by replay\n");
        out.push_str(
            "  --header <Name: V>   extra request header, repeatable (in-scope hosts only)\n",
        );
        out.push_str("  --cookie <name=value>  session cookie, repeatable (in-scope hosts only)\n");
        out.push_str(
            "  --cookie-b <n=v>     second identity cookie for the IDOR check, repeatable\n",
        );
        out.push_str("  --bearer <token>     Authorization: Bearer header (in-scope hosts only)\n");
        out.push_str(
            "  --origin-ip <ip[:port]>  pin DNS to an origin IP, keeping Host/SNI (--target)\n",
        );
        out.push_str(
            "  --origin-insecure    accept an origin certificate that does not match the host\n",
        );
        out.push_str(
            "  --intrusive          default-credential attempt; POST form + SSRF probes\n",
        );
        out.push_str("  --deep               curated directory brute + TCP port sweep\n");
        out.push_str("  --cloud              on-host cloud services + public object stores (S3/GCS/Azure/Firebase)\n");
        out.push_str(
            "  --headless           render CDN/bot JS challenges through a system browser\n",
        );
        out.push_str(
            "  --impersonate        TLS/HTTP2 fingerprint via curl-impersonate (Chrome)\n",
        );
        out.push_str("  --resume             skip targets already completed\n");
        out.push_str("  --seed <n>           fixed calibration seed for a reproducible run\n");
        out.push_str("  --delay <ms>         pause between requests to avoid edge rate limits\n");
        out.push_str("  --proxy <url>        route requests through HTTP/SOCKS5 proxy\n");
        out.push_str("  --config <file>      load defaults from a TOML config file\n");
        out.push_str("  --checks <a,b>       run only named checks (path,headers,cookies,admin,debug,xss,sqli,ssrf,ssti,xxe,lfi,...)\n");
        out.push_str("  --exclude-checks <a,b> skip named checks\n");
        out.push_str("  --exclude-host <h>   deny host/subdomain from scope (repeatable)\n");
        out.push_str("  --exclude-path <p>   skip crawl paths with prefix (repeatable; /logout auto-guarded with auth)\n");
        out.push_str("  --wordlist <file>    custom path list for --deep\n");
        out.push_str("  --ports <p1,p2>      custom TCP ports for --deep\n");
        out.push_str("  --verbose            per-target progress\n\n");
    }

    if hunt {
        out.push_str("HUNT FLAGS\n");
        out.push_str("  --egress <mode>      direct | tor (default direct)\n");
        out.push_str("  --tor-proxy <addr>   SOCKS proxy (default 127.0.0.1:9050)\n");
        out.push_str("  --limit <n>          max hosts to scan this run\n");
        out.push_str("  --duration <t>       hard time stop (e.g. 30m, 2h)\n");
        out.push_str("  --max-requests <n>   hard request budget\n");
        out.push_str("  --dry-cycles <n>     consecutive empty cycles before stop (default 3)\n");
        out.push_str(
            "  --requeue-after <t>  cooldown before retrying a blocked host (default 6h)\n",
        );
        out.push_str("  --max-attempts <n>   per-host attempt cap (default 3)\n");
        out.push_str("  --batch <n>          hosts pulled per source per cycle (default 25)\n");
        out.push_str("  --depth <n>          crawl depth for scanned hosts (default 3)\n");
        out.push_str("  --max-pages <n>      pages per host beyond the root (default 500)\n");
        out.push_str(
            "  --exhaustive         exhaustive profile: batch 100, depth 5, 2000 pages/host\n",
        );
        out.push_str("  --interval <t>       loop mode sleep between passes (default 6h)\n");
        out.push_str("  --notify-webhook <u> POST cycle summaries to a webhook URL\n");
        out.push_str("  --telegram-token <t> Telegram bot token (with --telegram-chat)\n");
        out.push_str("  --telegram-chat <id> Telegram chat id (with --telegram-token)\n");
        out.push_str("  --notify-interval <t> minimum time between notifications (default 60s)\n");
        out.push_str("  --verify             prove leaked credentials against the live service (default off)\n");
        out.push_str("  --seed <n>           fixed calibration seed for a reproducible run\n\n");
    }

    if scope == HelpScope::All {
        out.push_str("DISCOVER FLAGS\n");
        out.push_str("  --domain <domain>    seed domain to enumerate passive sources for\n");
        out.push_str("  --engagement <dir>   write discovered.txt (scan --inventory input)\n");
        out.push_str("  --verbose            print every discovered host\n\n");
        out.push_str("REPORT FLAGS\n");
        out.push_str(
            "  --accept <fingerprint>  accept a finding into baseline.json; it is demoted to a\n",
        );
        out.push_str(
            "                          note and stops re-alerting on later rescans (repeatable)\n\n",
        );
    }

    if verify && scope != HelpScope::All {
        out.push_str("VERIFY FLAGS\n");
        out.push_str("  --engagement <dir>   engagement directory (default ./creed-web)\n");
        out.push_str(
            "  --cookie <name=value>  session cookie for the control request, repeatable\n",
        );
        out.push_str("  --cookie-b <n=v>     second identity cookie, repeatable\n");
        out.push_str("  --bearer <token>     Authorization: Bearer header\n");
        out.push_str("  --header <Name: V>   extra request header, repeatable\n");
        out.push_str("  --proxy <url>        route verify requests through HTTP/SOCKS5 proxy\n");
        out.push_str(
            "  --impersonate        TLS/HTTP2 fingerprint via curl-impersonate (Chrome)\n\n",
        );
    }

    out.push_str("OUTPUT\n");
    out.push_str(
        "  <dir>/engagement.toml  <dir>/creed.db  <dir>/report.md  <dir>/report.json  <dir>/report.html\n",
    );
    out
}
