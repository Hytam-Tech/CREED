use super::*;

pub struct ScanArgs {
    pub inventory: Option<PathBuf>,
    pub target: Option<String>,
    pub engagement_dir: PathBuf,
    pub client: Option<String>,
    pub profile: Profile,
    pub concurrency: Option<usize>,
    pub timeout: Duration,
    pub max_body: usize,
    pub verify: bool,
    pub resume: bool,
    pub checks: bool,
    pub verbose: bool,
    pub depth: usize,
    pub max_pages: usize,
    pub replay_cookies: bool,
    pub auth_marker: Option<String>,
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    pub cookies_b: Vec<String>,
    pub bearer: Option<String>,
    pub origin_ip: Option<String>,
    pub origin_insecure: bool,
    pub intrusive: bool,
    pub deep: bool,
    pub cloud: bool,
    pub headless: bool,
    pub impersonate: bool,
    pub seed: Option<u64>,
    pub delay: Duration,
}

pub fn parse_scan_args(args: &[String]) -> Result<ScanArgs, String> {
    let mut parsed = ScanArgs {
        inventory: None,
        target: None,
        engagement_dir: PathBuf::from("./creed-web"),
        client: None,
        profile: Profile::Client,
        concurrency: None,
        timeout: Duration::from_secs(45),
        max_body: 2 * 1024 * 1024,
        verify: false,
        resume: false,
        checks: true,
        verbose: false,
        depth: 3,
        max_pages: 500,
        replay_cookies: false,
        auth_marker: None,
        headers: Vec::new(),
        cookies: Vec::new(),
        cookies_b: Vec::new(),
        bearer: None,
        origin_ip: None,
        origin_insecure: false,
        intrusive: false,
        deep: false,
        cloud: false,
        headless: false,
        impersonate: false,
        seed: None,
        delay: Duration::ZERO,
    };

    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };

        match name {
            "--inventory" => {
                parsed.inventory = Some(PathBuf::from(take_value(args, &mut index, inline)?));
            }
            "--target" => parsed.target = Some(take_value(args, &mut index, inline)?),
            "--engagement" => {
                parsed.engagement_dir = PathBuf::from(take_value(args, &mut index, inline)?);
            }
            "--client" => parsed.client = Some(take_value(args, &mut index, inline)?),
            "--profile" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.profile =
                    Profile::parse(&value).ok_or_else(|| format!("unknown profile '{}'", value))?;
            }
            "--concurrency" => {
                let value = take_value(args, &mut index, inline)?;
                let n = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid concurrency '{}'", value))?;
                parsed.concurrency = Some(n.clamp(1, 512));
            }
            "--timeout" => {
                let value = take_value(args, &mut index, inline)?;
                let secs = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid timeout '{}'", value))?;
                parsed.timeout = Duration::from_secs(secs.max(1));
            }
            "--max-body" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_body = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid max-body '{}'", value))?
                    .max(1024);
            }
            "--verify" => parsed.verify = true,
            "--no-verify" => parsed.verify = false,
            "--no-checks" => parsed.checks = false,
            "--depth" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.depth = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid depth '{}'", value))?
                    .min(10);
            }
            "--max-pages" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_pages = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid max-pages '{}'", value))?;
            }
            "--resume" => parsed.resume = true,
            "--verbose" => parsed.verbose = true,
            "--replay-cookies" => parsed.replay_cookies = true,
            "--auth-marker" => parsed.auth_marker = Some(take_value(args, &mut index, inline)?),
            "--header" => parsed.headers.push(take_value(args, &mut index, inline)?),
            "--cookie" => parsed.cookies.push(take_value(args, &mut index, inline)?),
            "--cookie-b" => parsed.cookies_b.push(take_value(args, &mut index, inline)?),
            "--bearer" => parsed.bearer = Some(take_value(args, &mut index, inline)?),
            "--origin-ip" => parsed.origin_ip = Some(take_value(args, &mut index, inline)?),
            "--origin-insecure" => parsed.origin_insecure = true,
            "--intrusive" => parsed.intrusive = true,
            "--deep" => parsed.deep = true,
            "--cloud" => parsed.cloud = true,
            "--headless" => parsed.headless = true,
            "--impersonate" => parsed.impersonate = true,
            "--seed" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.seed =
                    Some(value.parse().map_err(|_| {
                        format!("--seed must be a positive integer, got '{value}'")
                    })?);
            }
            "--delay" => {
                let value = take_value(args, &mut index, inline)?;
                let millis = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid delay '{}'", value))?;
                parsed.delay = Duration::from_millis(millis.min(60_000));
            }
            "--help" | "-h" => return Err("usage requested".to_string()),
            other => return Err(format!("unknown flag '{}'", other)),
        }
        index += 1;
    }

    if parsed.inventory.is_some() && parsed.target.is_some() {
        return Err("use --inventory or --target, not both".to_string());
    }
    if parsed.inventory.is_none() && parsed.target.is_none() {
        return Err("one of --inventory or --target is required".to_string());
    }
    if parsed.replay_cookies && parsed.auth_marker.is_none() {
        return Err("--replay-cookies requires --auth-marker <string>".to_string());
    }
    if !parsed.cookies_b.is_empty() && parsed.auth_marker.is_none() {
        return Err("--cookie-b requires --auth-marker <string>".to_string());
    }
    if parsed.origin_ip.is_some() && parsed.target.is_none() {
        return Err("--origin-ip requires --target".to_string());
    }
    if parsed.origin_insecure && parsed.origin_ip.is_none() {
        return Err("--origin-insecure requires --origin-ip".to_string());
    }
    if parsed.impersonate && parsed.origin_ip.is_some() {
        return Err("--impersonate cannot combine with --origin-ip".to_string());
    }
    Ok(parsed)
}

pub fn take_value(
    args: &[String],
    index: &mut usize,
    inline: Option<String>,
) -> Result<String, String> {
    if let Some(value) = inline {
        return Ok(value);
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("flag '{}' requires a value", args[*index - 1]))
}

pub fn parse_origin_addr(value: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let ip: IpAddr = value
        .parse()
        .map_err(|_| format!("invalid origin ip '{}'", value))?;
    Ok(SocketAddr::new(ip, default_port))
}

pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    let (number, unit) = if let Some(rest) = raw.strip_suffix("ms") {
        (rest, "ms")
    } else if let Some(rest) = raw.strip_suffix('s') {
        (rest, "s")
    } else if let Some(rest) = raw.strip_suffix('m') {
        (rest, "m")
    } else if let Some(rest) = raw.strip_suffix('h') {
        (rest, "h")
    } else if let Some(rest) = raw.strip_suffix('d') {
        (rest, "d")
    } else {
        (raw, "s")
    };
    let amount: u64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration '{}'", raw))?;
    Ok(match unit {
        "ms" => Duration::from_millis(amount),
        "s" => Duration::from_secs(amount),
        "m" => Duration::from_secs(amount.saturating_mul(60)),
        "h" => Duration::from_secs(amount.saturating_mul(3600)),
        "d" => Duration::from_secs(amount.saturating_mul(86_400)),
        _ => Duration::from_secs(amount),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    Direct,
    Tor,
}

#[derive(Clone)]
pub struct HuntArgs {
    pub engagement_dir: PathBuf,
    pub client: Option<String>,
    pub concurrency: Option<usize>,
    pub timeout: Duration,
    pub max_body: usize,
    pub verify: bool,
    pub checks: bool,
    pub verbose: bool,
    pub egress: Egress,
    pub tor_proxy: String,
    pub limit: Option<usize>,
    pub duration: Option<Duration>,
    pub max_requests: Option<usize>,
    pub dry_cycles: usize,
    pub requeue_after: Duration,
    pub max_attempts: u32,
    pub batch: usize,
    pub exhaustive: bool,
    pub depth: usize,
    pub max_pages: usize,
    pub loop_mode: bool,
    pub interval: Duration,
    pub notify_webhook: Option<String>,
    pub telegram_token: Option<String>,
    pub telegram_chat: Option<String>,
    pub notify_interval: Duration,
    pub seed: Option<u64>,
}

pub fn parse_hunt_args(args: &[String]) -> Result<HuntArgs, String> {
    let mut parsed = HuntArgs {
        engagement_dir: PathBuf::from("./creed-hunt"),
        client: None,
        concurrency: None,
        timeout: Duration::from_secs(45),
        max_body: 2 * 1024 * 1024,
        verify: false,
        checks: true,
        verbose: false,
        egress: Egress::Direct,
        tor_proxy: crate::infra::web::egress::tor::DEFAULT_PROXY.to_string(),
        limit: None,
        duration: None,
        max_requests: None,
        dry_cycles: 3,
        requeue_after: Duration::from_secs(6 * 3600),
        max_attempts: 3,
        batch: 25,
        exhaustive: false,
        depth: 3,
        max_pages: 500,
        loop_mode: false,
        interval: Duration::from_secs(6 * 3600),
        notify_webhook: None,
        telegram_token: None,
        telegram_chat: None,
        notify_interval: Duration::from_secs(60),
        seed: None,
    };

    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        match name {
            "loop" => parsed.loop_mode = true,
            "--engagement" => {
                parsed.engagement_dir = PathBuf::from(take_value(args, &mut index, inline)?);
            }
            "--client" => parsed.client = Some(take_value(args, &mut index, inline)?),
            "--concurrency" => {
                let value = take_value(args, &mut index, inline)?;
                let n = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid concurrency '{}'", value))?;
                parsed.concurrency = Some(n.clamp(1, 512));
            }
            "--timeout" => {
                let value = take_value(args, &mut index, inline)?;
                let secs = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid timeout '{}'", value))?;
                parsed.timeout = Duration::from_secs(secs.max(1));
            }
            "--max-body" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_body = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid max-body '{}'", value))?
                    .max(1024);
            }
            "--egress" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.egress = match value.as_str() {
                    "direct" => Egress::Direct,
                    "tor" => Egress::Tor,
                    other => return Err(format!("unknown egress '{}'", other)),
                };
            }
            "--tor-proxy" => parsed.tor_proxy = take_value(args, &mut index, inline)?,
            "--limit" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.limit = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| format!("invalid limit '{}'", value))?,
                );
            }
            "--duration" => {
                parsed.duration = Some(parse_duration(&take_value(args, &mut index, inline)?)?)
            }
            "--max-requests" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_requests = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| format!("invalid max-requests '{}'", value))?,
                );
            }
            "--dry-cycles" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.dry_cycles = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid dry-cycles '{}'", value))?
                    .max(1);
            }
            "--requeue-after" => {
                parsed.requeue_after = parse_duration(&take_value(args, &mut index, inline)?)?
            }
            "--max-attempts" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_attempts = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid max-attempts '{}'", value))?
                    .max(1);
            }
            "--batch" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.batch = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid batch '{}'", value))?
                    .clamp(1, 500);
            }
            "--exhaustive" => parsed.exhaustive = true,
            "--depth" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.depth = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid depth '{}'", value))?
                    .min(10);
            }
            "--max-pages" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.max_pages = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid max-pages '{}'", value))?;
            }
            "--notify-webhook" => {
                parsed.notify_webhook = Some(take_value(args, &mut index, inline)?)
            }
            "--telegram-token" => {
                parsed.telegram_token = Some(take_value(args, &mut index, inline)?)
            }
            "--telegram-chat" => parsed.telegram_chat = Some(take_value(args, &mut index, inline)?),
            "--notify-interval" => {
                parsed.notify_interval = parse_duration(&take_value(args, &mut index, inline)?)?
            }
            "--interval" => {
                parsed.interval = parse_duration(&take_value(args, &mut index, inline)?)?
            }
            "--verify" => parsed.verify = true,
            "--no-verify" => parsed.verify = false,
            "--no-checks" => parsed.checks = false,
            "--verbose" => parsed.verbose = true,
            "--seed" => {
                let value = take_value(args, &mut index, inline)?;
                parsed.seed =
                    Some(value.parse().map_err(|_| {
                        format!("--seed must be a positive integer, got '{value}'")
                    })?);
            }
            "--help" | "-h" => return Err("usage requested".to_string()),
            other => return Err(format!("unknown flag '{}'", other)),
        }
        index += 1;
    }

    if parsed.exhaustive {
        parsed.batch = parsed.batch.max(100);
        parsed.depth = 5;
        parsed.max_pages = parsed.max_pages.max(2000);
    }
    Ok(parsed)
}
