use super::*;

use crate::domain::web::finding::{Finding, FindingClass};

pub async fn scan(args: &[String]) -> Result<(), String> {
    let parsed = match parse_scan_args(args) {
        Ok(parsed) => parsed,
        Err(message) if message == "usage requested" => {
            print_help(HelpScope::Scan);
            return Ok(());
        }
        Err(message) => return Err(message),
    };

    std::fs::create_dir_all(&parsed.engagement_dir)
        .map_err(|error| format!("cannot create engagement dir: {}", error))?;

    let (source, scope, label, target_count): (
        Arc<dyn crate::domain::web::ports::TargetSource>,
        Scope,
        String,
        usize,
    ) = if let Some(inventory_path) = &parsed.inventory {
        let source =
            InventorySource::from_file(inventory_path).map_err(|error| error.to_string())?;
        if source.targets_snapshot().is_empty() {
            return Err(format!(
                "inventory '{}' has no valid targets",
                inventory_path.display()
            ));
        }
        for warning in source.warnings() {
            eprintln!("{} inventory: {}", "[~]".yellow(), warning);
        }
        let scope = Scope::from_hosts(source.targets_snapshot().iter().map(|t| t.host.clone()));
        let label = inventory_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .unwrap_or_else(|| "inventory".to_string());
        let count = source.targets_snapshot().len();
        (Arc::new(source), scope, label, count)
    } else {
        let raw = parsed.target.clone().expect("target checked");
        let base_source = InventorySource::from_text(&raw);
        let target = base_source
            .targets_snapshot()
            .first()
            .cloned()
            .ok_or_else(|| format!("invalid target '{}'", raw))?;
        if parsed.passive_discover {
            let resolver = SystemResolver::new();
            if let Some(ip) = discover::wildcard_address(&resolver, &target.host).await {
                eprintln!(
                    "{} wildcard DNS: *.{} resolves to {}; feed hosts may be wildcard records",
                    "[!]".yellow().bold(),
                    target.host,
                    ip
                );
            }
            let sources: Vec<Arc<dyn crate::domain::web::ports::HostDiscovery>> = vec![
                Arc::new(CrtShDiscovery::new()),
                Arc::new(OtxDiscovery::new()),
                Arc::new(RapidDnsDiscovery::new()),
                Arc::new(HackerTargetDiscovery::new()),
                Arc::new(UrlScanDiscovery::new()),
            ];
            let outcome = tokio::time::timeout(
                Duration::from_secs(20),
                discover::discover(&sources, &target.host),
            )
            .await;
            if let Ok(outcome) = outcome {
                for error in &outcome.errors {
                    eprintln!("{} {}", "[~]".yellow(), error);
                }
                let mut text = raw.clone();
                for host in &outcome.hosts {
                    if host != &target.host {
                        text.push('\n');
                        text.push_str(host);
                    }
                }
                let source = InventorySource::from_text(&text);
                let count = source.targets_snapshot().len();
                println!(
                    "{} passive discovery added {} host(s)",
                    "[*]".bright_black(),
                    count.saturating_sub(1)
                );
                let scope = Scope::from_domain(&target.host);
                let label = target.host.clone();
                (Arc::new(source), scope, label, count)
            } else {
                println!(
                    "{} passive discovery timed out; scanning target only",
                    "[~]".yellow()
                );
                let scope = Scope::from_domain(&target.host);
                let label = target.host.clone();
                (Arc::new(StaticSource::new(target)), scope, label, 1)
            }
        } else {
            let scope = Scope::from_domain(&target.host);
            let label = target.host.clone();
            (Arc::new(StaticSource::new(target)), scope, label, 1)
        }
    };

    let scope = if parsed.exclude_hosts.is_empty() {
        scope
    } else {
        scope.with_deny(
            parsed
                .exclude_hosts
                .iter()
                .map(|host| crate::domain::web::scope::ScopeRule::Subdomain(host.clone())),
        )
    };

    let engagement_id = parsed
        .engagement_dir
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "engagement".to_string());

    let engagement = Engagement {
        id: engagement_id,
        client: parsed.client.clone().unwrap_or_else(|| label.clone()),
        profile: parsed.profile,
        scope: scope.clone(),
    };

    let toml_text = toml::to_string_pretty(&engagement)
        .map_err(|error| format!("cannot render engagement.toml: {}", error))?;
    std::fs::write(parsed.engagement_dir.join("engagement.toml"), toml_text)
        .map_err(|error| format!("cannot write engagement.toml: {}", error))?;

    let store = SqliteStore::open(parsed.engagement_dir.join("creed.db"))
        .map_err(|error| error.to_string())?;

    let origin = match &parsed.origin_ip {
        Some(value) => {
            let raw = parsed
                .target
                .clone()
                .ok_or_else(|| "--origin-ip requires --target".to_string())?;
            let target = InventorySource::from_text(&raw)
                .targets_snapshot()
                .first()
                .cloned()
                .ok_or_else(|| format!("invalid target '{}'", raw))?;
            let addr = parse_origin_addr(value, target.scheme.default_port())?;
            Some((target.host, addr))
        }
        None => None,
    };

    let transport: Arc<dyn crate::domain::web::ports::Transport> = if parsed.impersonate {
        if !crate::infra::web::fetch::impersonate::CurlImpersonate::available() {
            return Err(
                "--impersonate needs curl-impersonate on PATH (or set CREED_CURL)".to_string(),
            );
        }
        println!(
            "{} TLS fingerprint impersonation on (curl-impersonate)",
            "[*]".bright_black()
        );
        Arc::new(
            crate::infra::web::fetch::impersonate::CurlImpersonate::new(scope)
                .map_err(|error| error.to_string())?,
        )
    } else {
        match &origin {
            Some((host, addr)) => {
                println!(
                    "{} origin {} pinned to {} (TLS verification {})",
                    "[*]".bright_black(),
                    host.cyan(),
                    addr,
                    if parsed.origin_insecure { "off" } else { "on" }
                );
                Arc::new(
                    HttpTransport::with_origin_and_proxy(
                        scope,
                        host,
                        std::slice::from_ref(addr),
                        parsed.origin_insecure,
                        parsed.proxy.as_deref(),
                    )
                    .map_err(|error| error.to_string())?,
                )
            }
            None => {
                if let Some(proxy) = &parsed.proxy {
                    println!("{} proxy {}", "[*]".bright_black(), proxy.cyan());
                }
                Arc::new(
                    HttpTransport::with_proxy(scope, parsed.proxy.as_deref())
                        .map_err(|error| error.to_string())?,
                )
            }
        }
    };
    let (transport, throttled) =
        crate::infra::web::fetch::pace::PacedTransport::new(transport, parsed.delay);
    let transport: Arc<dyn crate::domain::web::ports::Transport> = Arc::new(
        crate::infra::web::fetch::cache::CachingTransport::new(Arc::new(transport)),
    );
    if !parsed.delay.is_zero() {
        println!(
            "{} pacing requests at {} ms",
            "[*]".bright_black(),
            parsed.delay.as_millis()
        );
    }
    let secrets = Arc::new(CreedSecrets::new());
    let detector: Arc<dyn crate::domain::web::ports::SecretDetector> = secrets.clone();
    let verifier: Arc<dyn crate::domain::web::ports::SecretVerifier> = secrets;

    let cloud_transport =
        HttpTransport::new(Scope::allow_all()).map_err(|error| error.to_string())?;
    let deps = ScanDeps {
        source,
        resolver: Arc::new(SystemResolver::new()),
        transport,
        store: Arc::new(store),
        detector,
        verifier,
        port_scan: Arc::new(crate::infra::web::portscan::TcpPortScanner),
        cloud_transport: Arc::new(cloud_transport),
    };

    let auth = AuthContext::from_parts(&parsed.headers, &parsed.cookies, parsed.bearer.as_deref())?;
    let auth_b = AuthContext::from_parts(&[], &parsed.cookies_b, None)?;
    if parsed.headless && !crate::infra::web::fetch::headless::available() {
        eprintln!(
            "[!] --headless set but no browser found on PATH (set CREED_BROWSER); JS challenges stay unresolved"
        );
    }
    let wordlist = match &parsed.wordlist {
        Some(path) => {
            let content = std::fs::read_to_string(path)
                .map_err(|error| format!("cannot read wordlist '{}': {error}", path.display()))?;
            let entries: Vec<String> = content
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    if line.starts_with('/') {
                        line.to_string()
                    } else {
                        format!("/{line}")
                    }
                })
                .collect();
            if entries.is_empty() {
                return Err(format!("wordlist '{}' has no paths", path.display()));
            }
            Some(entries)
        }
        None => None,
    };

    let config = ScanConfig {
        engagement: engagement.clone(),
        concurrency: parsed
            .concurrency
            .unwrap_or_else(|| parsed.profile.default_concurrency()),
        timeout: parsed.timeout,
        max_body: parsed.max_body,
        verify_secrets: parsed.verify,
        resume: parsed.resume,
        checks: parsed.checks,
        verbose: parsed.verbose,
        depth: parsed.depth,
        max_pages: parsed.max_pages,
        max_time: (parsed.max_time > Duration::ZERO).then_some(parsed.max_time),
        replay_cookies: parsed.replay_cookies,
        auth_marker: parsed.auth_marker.clone(),
        auth,
        auth_b,
        intrusive: parsed.intrusive,
        deep: parsed.deep,
        cloud: parsed.cloud,
        headless: parsed.headless,
        seed: parsed.seed,
        throttled,
        only_checks: parsed.only_checks.clone(),
        exclude_checks: parsed.exclude_checks.clone(),
        exclude_paths: parsed.exclude_paths.clone(),
        wordlist,
        ports: parsed.ports.clone(),
    };

    println!(
        "{} {} ({} targets, profile {}, verify {}, auth {})",
        "[*] web scan".bright_green().bold(),
        label.cyan(),
        target_count,
        parsed.profile.as_str(),
        if parsed.verify { "on" } else { "off" },
        if config.auth.is_empty() { "off" } else { "on" }
    );

    let stats = execute(&deps, &config).await.map_err(|error| match error {
        crate::usecase::web::run_scan::ScanError::Empty => "no targets to scan".to_string(),
        other => other.to_string(),
    })?;

    println!(
        "{} targets={} resolved={} fetched={} failed={} skipped={} secrets={} confirmed={} exposures={} findings={} notes={}",
        "[+] done".bright_green().bold(),
        stats.targets,
        stats.resolved,
        stats.fetched,
        stats.failed,
        stats.skipped,
        stats.secrets,
        stats.valid_secrets,
        stats.exposures,
        stats.findings,
        stats.notes
    );
    for error in &stats.errors {
        eprintln!("{} {}", "[~]".yellow(), error);
    }

    write_report(
        &parsed.engagement_dir,
        &engagement,
        &deps.store,
        &stats.errors,
    )
    .await?;
    print_scan_diff(&parsed.engagement_dir, &engagement, &deps.store).await?;
    write_snapshot(&parsed.engagement_dir, &deps.store, &engagement).await?;
    println!(
        "{} {}",
        "[*] report:".bright_black(),
        parsed.engagement_dir.join("report.md").display()
    );
    Ok(())
}

pub async fn discover_cmd(args: &[String]) -> Result<(), String> {
    let mut domain: Option<String> = None;
    let mut engagement: Option<PathBuf> = None;
    let mut verbose = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        match name {
            "--domain" => domain = Some(take_value(args, &mut index, inline)?),
            "--engagement" => {
                engagement = Some(PathBuf::from(take_value(args, &mut index, inline)?))
            }
            "--verbose" => verbose = true,
            "--help" | "-h" => {
                print_help(HelpScope::All);
                return Ok(());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        index += 1;
    }

    let domain = domain.ok_or_else(|| "--domain is required".to_string())?;
    let domain = crate::domain::web::hunt::normalize_host(&domain)
        .ok_or_else(|| format!("invalid domain '{}'", domain))?;

    let resolver = SystemResolver::new();
    if let Some(ip) = discover::wildcard_address(&resolver, &domain).await {
        eprintln!(
            "{} wildcard DNS: *.{} resolves to {}; brute-force feeds may include non-existent hosts",
            "[!]".yellow().bold(),
            domain,
            ip
        );
    }

    let sources: Vec<Arc<dyn crate::domain::web::ports::HostDiscovery>> = vec![
        Arc::new(CrtShDiscovery::new()),
        Arc::new(OtxDiscovery::new()),
        Arc::new(RapidDnsDiscovery::new()),
        Arc::new(HackerTargetDiscovery::new()),
        Arc::new(UrlScanDiscovery::new()),
    ];

    println!(
        "{} {} ({} sources)",
        "[*] web discover".bright_green().bold(),
        domain.cyan(),
        sources.len()
    );
    let outcome = discover::discover(&sources, &domain).await;
    for error in &outcome.errors {
        eprintln!("{} {}", "[~]".yellow(), error);
    }
    if verbose {
        for host in &outcome.hosts {
            println!("  {}", host);
        }
    }
    println!(
        "{} discovered {} host(s)",
        "[+] done".bright_green().bold(),
        outcome.hosts.len()
    );

    if let Some(dir) = engagement {
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("cannot create engagement dir: {}", error))?;
        let path = dir.join("discovered.txt");
        let body: String = outcome
            .hosts
            .iter()
            .map(|host| format!("{}\n", host))
            .collect();
        std::fs::write(&path, body)
            .map_err(|error| format!("cannot write {}: {}", path.display(), error))?;
        println!("{} {}", "[*] inventory:".bright_black(), path.display());
    }
    Ok(())
}

pub async fn report_cmd(args: &[String]) -> Result<(), String> {
    let mut dir = PathBuf::from("./creed-web");
    let mut accept: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        match name {
            "--engagement" => dir = PathBuf::from(take_value(args, &mut index, inline)?),
            "--accept" => accept.push(take_value(args, &mut index, inline)?),
            "--help" | "-h" => {
                print_help(HelpScope::All);
                return Ok(());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        index += 1;
    }

    let engagement_text = std::fs::read_to_string(dir.join("engagement.toml"))
        .map_err(|error| format!("cannot read engagement.toml: {}", error))?;
    let engagement: Engagement = toml::from_str(&engagement_text)
        .map_err(|error| format!("cannot parse engagement.toml: {}", error))?;

    let (store, history) = SqliteStore::open_report(&dir.join("creed.db"), &engagement)
        .map_err(|error| error.to_string())?;
    let hosts = store
        .load_hosts(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let mut findings = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    for fingerprint in &accept {
        let total = record_baseline(&dir, fingerprint)?;
        println!(
            "{} accepted {} ({} in baseline)",
            "[*]".bright_black(),
            fingerprint,
            total
        );
    }
    let excluded = apply_baseline(&dir, &mut findings).await?;
    if excluded > 0 {
        println!(
            "{} {} finding(s) excluded by baseline",
            "[*]".bright_black(),
            excluded
        );
    }
    let errors = load_errors(&store, &engagement.id).await?;
    let instances = store
        .load_instances(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let statuses = store
        .load_target_statuses(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    drop(store);
    let rendered = report::render_with_history(
        &engagement,
        &hosts,
        &findings,
        &instances,
        &statuses,
        &errors,
        Some(&history),
    );
    report::write(&dir, &rendered).map_err(|error| format!("cannot write report: {}", error))?;

    let surfaced = findings
        .iter()
        .filter(|finding| finding.class() == FindingClass::Finding)
        .count();
    println!(
        "{} {} findings, {} notes across {} hosts -> {}",
        "[+] report".bright_green().bold(),
        surfaced,
        findings.len() - surfaced,
        hosts.len(),
        dir.join("report.md").display()
    );
    Ok(())
}

pub fn find_by_fingerprint<'a>(
    findings: &'a [crate::domain::web::finding::Finding],
    fingerprint: &str,
) -> Option<&'a crate::domain::web::finding::Finding> {
    findings
        .iter()
        .find(|finding| finding.fingerprint == fingerprint)
}

pub async fn explain_cmd(args: &[String]) -> Result<(), String> {
    let mut dir = PathBuf::from("./creed-web");
    let mut fingerprint: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        match name {
            "--engagement" => dir = PathBuf::from(take_value(args, &mut index, inline)?),
            "--help" | "-h" => {
                print_help(HelpScope::Verify);
                return Ok(());
            }
            other if other.starts_with("--") => return Err(format!("unknown flag '{}'", other)),
            _ => fingerprint = Some(arg.clone()),
        }
        index += 1;
    }
    let fingerprint =
        fingerprint.ok_or("usage: creed web explain <fingerprint> [--engagement <dir>]")?;

    let engagement_text = std::fs::read_to_string(dir.join("engagement.toml"))
        .map_err(|error| format!("cannot read engagement.toml: {}", error))?;
    let engagement: Engagement = toml::from_str(&engagement_text)
        .map_err(|error| format!("cannot parse engagement.toml: {}", error))?;
    let store = SqliteStore::open(dir.join("creed.db")).map_err(|error| error.to_string())?;
    let findings = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let finding = find_by_fingerprint(&findings, &fingerprint)
        .ok_or_else(|| format!("no finding {}", fingerprint))?;

    println!(
        "{} {}",
        "[+] explain".bright_green().bold(),
        finding.fingerprint
    );
    println!("  title:      {}", finding.title);
    println!("  severity:   {}", finding.severity.as_str());
    println!("  confidence: {}", finding.confidence.as_str());
    println!("  host:       {}", finding.hostname);
    println!("  url:        {}", finding.url);
    println!(
        "{}",
        serde_json::to_string_pretty(&finding.detail).unwrap_or_else(|_| "{}".to_string())
    );
    Ok(())
}

pub async fn verify_cmd(args: &[String]) -> Result<(), String> {
    use crate::usecase::web::verify::{Verdict, evaluate};

    let mut dir = PathBuf::from("./creed-web");
    let mut cookies_b: Vec<String> = Vec::new();
    let mut cookies: Vec<String> = Vec::new();
    let mut headers: Vec<String> = Vec::new();
    let mut bearer: Option<String> = None;
    let mut proxy: Option<String> = None;
    let mut impersonate = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        match name {
            "--engagement" => dir = PathBuf::from(take_value(args, &mut index, inline)?),
            "--cookie-b" => cookies_b.push(take_value(args, &mut index, inline)?),
            "--cookie" => cookies.push(take_value(args, &mut index, inline)?),
            "--header" => headers.push(take_value(args, &mut index, inline)?),
            "--bearer" => bearer = Some(take_value(args, &mut index, inline)?),
            "--proxy" => proxy = Some(take_value(args, &mut index, inline)?),
            "--impersonate" => impersonate = true,
            "--help" | "-h" => {
                print_help(HelpScope::Verify);
                return Ok(());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        index += 1;
    }

    let engagement_text = std::fs::read_to_string(dir.join("engagement.toml"))
        .map_err(|error| format!("cannot read engagement.toml: {}", error))?;
    let engagement: Engagement = toml::from_str(&engagement_text)
        .map_err(|error| format!("cannot parse engagement.toml: {}", error))?;

    let store = SqliteStore::open(dir.join("creed.db")).map_err(|error| error.to_string())?;
    let findings = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;

    let scope = engagement.scope.clone();
    let inner: Box<dyn crate::domain::web::ports::Transport> = if impersonate {
        if !crate::infra::web::fetch::impersonate::CurlImpersonate::available() {
            return Err(
                "--impersonate needs curl-impersonate on PATH (or set CREED_CURL)".to_string(),
            );
        }
        Box::new(
            crate::infra::web::fetch::impersonate::CurlImpersonate::new(scope)
                .map_err(|error| error.to_string())?,
        )
    } else {
        Box::new(
            HttpTransport::with_proxy(scope, proxy.as_deref())
                .map_err(|error| error.to_string())?,
        )
    };
    // under a session is re-checked under that same session, not anonymously.
    let auth = AuthContext::from_parts(&headers, &cookies, bearer.as_deref())?;
    let transport =
        crate::usecase::web::verify::AuthedTransport::new(inner.as_ref(), auth.headers().to_vec());
    let resolver = SystemResolver::new();
    let secondary = AuthContext::from_parts(&[], &cookies_b, None)?;
    let secondary = (!cookies_b.is_empty()).then(|| secondary.headers());

    let (mut verified, mut stale, mut gone, mut skipped) = (0usize, 0usize, 0usize, 0usize);
    for finding in &findings {
        let outcome = evaluate(
            finding,
            &transport,
            &resolver,
            Duration::from_secs(15),
            2 * 1024 * 1024,
            secondary,
        )
        .await;
        let label = match outcome.verdict {
            Verdict::Verified => {
                verified += 1;
                outcome.verdict.label().bright_green()
            }
            Verdict::Stale => {
                stale += 1;
                outcome.verdict.label().bright_yellow()
            }
            Verdict::Gone => {
                gone += 1;
                outcome.verdict.label().bright_red()
            }
            Verdict::Skipped => {
                skipped += 1;
                outcome.verdict.label().bright_black()
            }
        };
        println!(
            "  {} {} [{}] {} — {}",
            label,
            finding.severity.as_str(),
            finding.hostname,
            finding.title,
            outcome.reason
        );
    }

    let surfaced = findings
        .iter()
        .filter(|finding| finding.class() == FindingClass::Finding)
        .count();
    println!(
        "{} verified={} stale={} gone={} skipped={} ({} findings, {} notes)",
        "[+] verify".bright_green().bold(),
        verified,
        stale,
        gone,
        skipped,
        surfaced,
        findings.len() - surfaced
    );
    Ok(())
}

pub async fn write_report(
    dir: &Path,
    engagement: &Engagement,
    store: &Arc<dyn crate::domain::web::ports::FindingsStore>,
    errors: &[String],
) -> Result<(), String> {
    let hosts = store
        .load_hosts(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let mut findings = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    apply_baseline(dir, &mut findings).await?;
    let instances = store
        .load_instances(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let statuses = store
        .load_target_statuses(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let rendered = report::render(engagement, &hosts, &findings, &instances, &statuses, errors);
    report::write(dir, &rendered).map_err(|error| format!("cannot write report: {}", error))
}

pub async fn load_errors(store: &SqliteStore, engagement_id: &str) -> Result<Vec<String>, String> {
    let Some(raw) = store
        .latest_stats(engagement_id)
        .await
        .map_err(|error| error.to_string())?
    else {
        return Ok(Vec::new());
    };
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
    Ok(value
        .get("errors")
        .and_then(|errors| errors.as_array())
        .map(|errors| {
            errors
                .iter()
                .filter_map(|error| error.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default())
}

pub const SNAPSHOT_FILE: &str = "findings_snapshot.json";

pub fn snapshot_path(dir: &Path) -> PathBuf {
    dir.join(SNAPSHOT_FILE)
}

pub async fn write_snapshot(
    dir: &Path,
    store: &Arc<dyn FindingsStore>,
    engagement: &Engagement,
) -> Result<(), String> {
    let findings = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let snapshot = diff_engine::snapshot_of(&findings);
    let text = serde_json::to_string_pretty(&snapshot)
        .map_err(|error| format!("cannot render snapshot: {}", error))?;
    std::fs::write(snapshot_path(dir), text)
        .map_err(|error| format!("cannot write snapshot: {}", error))
}

/// Print what changed since the previous scan, before the snapshot is advanced.
/// Without this the snapshot is overwritten every run and `NEW` could never be
/// observed.
pub async fn print_scan_diff(
    dir: &Path,
    engagement: &Engagement,
    store: &Arc<dyn FindingsStore>,
) -> Result<(), String> {
    let previous = diff_engine::load_snapshot(&snapshot_path(dir));
    if previous.is_empty() {
        return Ok(());
    }
    let current = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let entries = diff_engine::diff(&previous, &current);
    let count = |status: diff_engine::DiffStatus| {
        entries
            .iter()
            .filter(|entry| entry.status == status)
            .count()
    };
    println!(
        "{} new={} still={} fixed={}",
        "[*] changes vs previous:".bright_black(),
        count(diff_engine::DiffStatus::New),
        count(diff_engine::DiffStatus::Still),
        count(diff_engine::DiffStatus::Fixed),
    );
    for entry in entries
        .iter()
        .filter(|entry| entry.status == diff_engine::DiffStatus::New)
    {
        println!(
            "  {} {} — {}",
            "NEW".red().bold(),
            entry.severity.as_str(),
            entry.title
        );
    }
    Ok(())
}

/// Demote findings listed in `baseline.json` to accepted notes so an
/// already-reviewed finding stops re-alerting on every rescan.
pub async fn apply_baseline(dir: &Path, findings: &mut [Finding]) -> Result<usize, String> {
    let fingerprints = diff_engine::baseline_fingerprints(&diff_engine::baseline_path(dir))?;
    if fingerprints.is_empty() {
        return Ok(0);
    }
    let accepted: std::collections::HashSet<&str> =
        fingerprints.iter().map(String::as_str).collect();
    let mut demoted = 0;
    for finding in findings.iter_mut() {
        if finding.class() != FindingClass::Note && accepted.contains(finding.fingerprint.as_str())
        {
            finding.demote_out_of_scope("Accepted baseline");
            demoted += 1;
        }
    }
    Ok(demoted)
}

/// Append a fingerprint to the baseline, deduplicated, and report the total.
pub fn record_baseline(dir: &Path, fingerprint: &str) -> Result<usize, String> {
    let path = diff_engine::baseline_path(dir);
    let mut known = diff_engine::baseline_fingerprints(&path)?;
    if !known.iter().any(|entry| entry == fingerprint) {
        known.push(fingerprint.to_string());
    }
    known.sort();
    known.dedup();
    let text = serde_json::to_string_pretty(&known)
        .map_err(|error| format!("cannot render baseline: {}", error))?;
    std::fs::write(&path, text)
        .map_err(|error| format!("cannot write {}: {}", path.display(), error))?;
    Ok(known.len())
}
