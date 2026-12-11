use super::*;

pub async fn hunt_command(args: &[String]) -> Result<(), String> {
    let parsed = match parse_hunt_args(args) {
        Ok(parsed) => parsed,
        Err(message) if message == "usage requested" => {
            print_help(HelpScope::Hunt);
            return Ok(());
        }
        Err(message) => return Err(message),
    };

    if !parsed.loop_mode {
        return hunt_once(parsed).await;
    }

    let interval = parsed.interval;
    loop {
        let pass = parsed.clone();
        if let Err(message) = hunt_once(pass).await {
            eprintln!("{} hunt pass: {}", "[!]".red().bold(), message);
        }
        println!(
            "{} sleeping {} before next hunt pass",
            "[*]".bright_black(),
            human_duration(interval)
        );
        tokio::time::sleep(interval).await;
    }
}

pub async fn hunt_once(parsed: HuntArgs) -> Result<(), String> {
    std::fs::create_dir_all(&parsed.engagement_dir)
        .map_err(|error| format!("cannot create engagement dir: {}", error))?;

    let engagement_id = parsed
        .engagement_dir
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "hunt".to_string());
    let engagement = Engagement {
        id: engagement_id,
        client: parsed.client.clone().unwrap_or_else(|| "hunt".to_string()),
        profile: Profile::Hunt,
        scope: Scope::default(),
    };
    let toml_text = toml::to_string_pretty(&engagement)
        .map_err(|error| format!("cannot render engagement.toml: {}", error))?;
    std::fs::write(parsed.engagement_dir.join("engagement.toml"), toml_text)
        .map_err(|error| format!("cannot write engagement.toml: {}", error))?;

    let store = SqliteStore::open(parsed.engagement_dir.join("creed.db"))
        .map_err(|error| error.to_string())?;

    let (transports, resolver): (
        Arc<dyn crate::domain::web::ports::TransportFactory>,
        Arc<dyn crate::domain::web::ports::Resolver>,
    ) = match parsed.egress {
        Egress::Direct => {
            let factory =
                HttpTransportFactory::new().map_err(|error| format!("transport: {}", error))?;
            let client = reqwest::Client::builder()
                .user_agent(crate::infra::web::source::USER_AGENT)
                .build()
                .map_err(|error| format!("doh client: {}", error))?;
            (Arc::new(factory), Arc::new(DohResolver::new(client)))
        }
        Egress::Tor => {
            let tor = Arc::new(TorClientFactory::new(parsed.tor_proxy.clone()));
            let exit = tor
                .verify_exit()
                .await
                .map_err(|error| format!("tor exit check failed: {}", error))?;
            println!(
                "{} tor exit ip {}",
                "[*] egress".bright_green().bold(),
                exit.cyan()
            );
            if exit.starts_with("127.") || exit == "unknown" {
                return Err("refusing to run: tor exit check did not return a Tor exit".to_string());
            }
            let factory = HttpTransportFactory::with_rotator(tor.clone())
                .map_err(|error| format!("tor transport: {}", error))?;
            let client = tor
                .build_proxied()
                .map_err(|error| format!("doh client: {}", error))?;
            (Arc::new(factory), Arc::new(DohResolver::new(client)))
        }
    };

    let secrets = Arc::new(CreedSecrets::new());
    let detector: Arc<dyn crate::domain::web::ports::SecretDetector> = secrets.clone();
    let verifier: Arc<dyn crate::domain::web::ports::SecretVerifier> = secrets;

    let skip: Arc<dyn crate::domain::web::ports::SkipList> = match TrancoSkipList::load().await {
        Ok(list) => {
            println!(
                "{} tranco skip list {} domains",
                "[*] sources".bright_black(),
                list.len()
            );
            Arc::new(list)
        }
        Err(error) => {
            eprintln!(
                "{} tranco skip list unavailable ({}); continuing without it",
                "[~]".yellow(),
                error
            );
            Arc::new(TrancoSkipList::from_domains(Vec::new()))
        }
    };

    let meter = Arc::new(crate::domain::web::hunt::RequestMeter::new());
    let mut sources: Vec<Arc<dyn crate::domain::web::ports::HuntSource>> = Vec::new();
    for (label, query) in QUERIES {
        sources.push(Arc::new(UrlScanSource::new(label, query, meter.clone())));
    }
    sources.push(Arc::new(InternetDbSource::new(meter.clone())));
    sources.push(Arc::new(CertStreamSource::new(meter.clone())));

    let notifier = build_notifier(&parsed);

    let deps = HuntDeps {
        sources,
        transports,
        resolver,
        store: Arc::new(store),
        detector,
        verifier,
        skip,
        meter,
        notifier,
    };

    let config = HuntConfig {
        engagement: engagement.clone(),
        concurrency: parsed
            .concurrency
            .unwrap_or_else(|| Profile::Hunt.default_concurrency()),
        timeout: parsed.timeout,
        max_body: parsed.max_body,
        verify_secrets: parsed.verify,
        checks: parsed.checks,
        verbose: parsed.verbose,
        limit: parsed.limit,
        max_requests: parsed.max_requests,
        duration: parsed.duration,
        dry_cycles: parsed.dry_cycles,
        requeue_after: parsed.requeue_after,
        max_attempts: parsed.max_attempts,
        batch: parsed.batch,
        depth: parsed.depth,
        max_pages: parsed.max_pages,
        seed: parsed.seed,
    };

    println!(
        "{} profile hunt, egress {}, batch {}, dry-cycles {}",
        "[*] web hunt".bright_green().bold(),
        if parsed.egress == Egress::Tor {
            "tor"
        } else {
            "direct"
        },
        config.batch,
        config.dry_cycles
    );

    let summary = run_hunt::execute(&deps, &config)
        .await
        .map_err(|error| error.to_string())?;

    println!(
        "{} cycles={} scanned={} findings={} secrets={} exposures={} stop={}",
        "[+] hunt done".bright_green().bold(),
        summary.cycles,
        summary.scanned,
        summary.findings,
        summary.secrets,
        summary.exposures,
        summary.stopped_by
    );
    for cycle in &summary.per_cycle {
        println!(
            "  cycle {}: new_hosts={} scanned={} findings={} dry_streak={}",
            cycle.cycle, cycle.new_hosts, cycle.scanned, cycle.findings, cycle.dry_streak
        );
        for error in &cycle.errors {
            eprintln!("{} {}", "[~]".yellow(), error);
        }
    }

    write_report(&parsed.engagement_dir, &engagement, &deps.store, &[]).await?;
    print_scan_diff(&parsed.engagement_dir, &engagement, &deps.store).await?;
    write_snapshot(&parsed.engagement_dir, &deps.store, &engagement).await?;
    println!(
        "{} {}",
        "[*] report:".bright_black(),
        parsed.engagement_dir.join("report.md").display()
    );
    Ok(())
}

pub async fn diff_cmd(args: &[String]) -> Result<(), String> {
    let mut dir = PathBuf::from("./creed-web");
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

    let store = SqliteStore::open(dir.join("creed.db")).map_err(|error| error.to_string())?;
    let current = store
        .load_findings(&engagement.id)
        .await
        .map_err(|error| error.to_string())?;
    let previous = diff_engine::load_snapshot(&snapshot_path(&dir));

    let entries = diff_engine::diff(&previous, &current);
    let count = |status: diff_engine::DiffStatus| {
        entries
            .iter()
            .filter(|entry| entry.status == status)
            .count()
    };
    println!(
        "{} new={} still={} fixed={}",
        "[+] diff".bright_green().bold(),
        count(diff_engine::DiffStatus::New),
        count(diff_engine::DiffStatus::Still),
        count(diff_engine::DiffStatus::Fixed)
    );
    for entry in &entries {
        let label = match entry.status {
            diff_engine::DiffStatus::New => "NEW".red().bold(),
            diff_engine::DiffStatus::Still => "STILL".yellow(),
            diff_engine::DiffStatus::Fixed => "FIXED".green(),
        };
        println!(
            "  {} {:?} {} [{}] {}",
            label, entry.severity, entry.title, entry.hostname, entry.url
        );
    }

    let store_arc: Arc<dyn FindingsStore> = Arc::new(store);
    write_snapshot(&dir, &store_arc, &engagement).await?;
    Ok(())
}

pub fn build_notifier(parsed: &HuntArgs) -> Option<Arc<dyn crate::domain::web::ports::Notifier>> {
    let mut channels: Vec<Arc<dyn crate::domain::web::ports::Notifier>> = Vec::new();
    if let Some(url) = &parsed.notify_webhook {
        channels.push(Arc::new(WebhookNotifier::new(url.clone())));
    }
    match (&parsed.telegram_token, &parsed.telegram_chat) {
        (Some(token), Some(chat)) => {
            channels.push(Arc::new(TelegramNotifier::new(token.clone(), chat.clone())))
        }
        (None, None) => {}
        _ => eprintln!(
            "{} telegram needs both --telegram-token and --telegram-chat; skipping",
            "[~]".yellow()
        ),
    }
    if channels.is_empty() {
        return None;
    }
    Some(Arc::new(RateLimitedNotifier::new(
        Arc::new(MultiNotifier::new(channels)),
        parsed.notify_interval,
    )))
}

pub fn human_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{}s", secs)
    }
}
