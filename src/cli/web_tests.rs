use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|item| item.to_string()).collect()
}

#[test]
fn find_by_fingerprint_selects_the_match() {
    let finding = crate::domain::web::finding::Finding {
        engagement_id: "eng".to_string(),
        hostname: "h".to_string(),
        url: "https://h/".to_string(),
        kind: crate::domain::web::finding::FindingKind::Exposure,
        severity: crate::domain::web::finding::Severity::Low,
        confidence: crate::domain::web::finding::Confidence::Confirmed,
        fingerprint: "abc".to_string(),
        title: "t".to_string(),
        detail: serde_json::json!({}),
        validation: None,
        first_seen: "x".to_string(),
        last_seen: "x".to_string(),
    };
    let findings = vec![finding];
    assert_eq!(
        find_by_fingerprint(&findings, "abc").map(|f| f.title.as_str()),
        Some("t")
    );
    assert!(find_by_fingerprint(&findings, "nope").is_none());
}

#[test]
fn scan_defaults_are_safe() {
    let parsed = parse_scan_args(&args(&["--target", "app.example.com"])).expect("parse");
    assert_eq!(parsed.profile, Profile::Client);
    assert_eq!(parsed.timeout, Duration::from_secs(45));
    assert_eq!(parsed.max_body, 2 * 1024 * 1024);
    assert!(
        parsed.checks && !parsed.verify,
        "live credential verification must be opt-in"
    );
    assert!(!parsed.resume && !parsed.intrusive && !parsed.deep && !parsed.cloud);
    assert!(!parsed.impersonate && !parsed.headless);
    assert_eq!(parsed.depth, 3);
    assert_eq!(parsed.max_pages, 500);
}

#[test]
fn scan_accepts_inline_values_and_clamps_bounds() {
    let parsed = parse_scan_args(&args(&[
        "--inventory=hosts.txt",
        "--concurrency=0",
        "--timeout=0",
        "--max-body=1",
        "--depth=99",
        "--profile=hunt",
    ]))
    .expect("parse");
    assert_eq!(parsed.concurrency, Some(1));
    assert_eq!(parsed.timeout, Duration::from_secs(1));
    assert_eq!(parsed.max_body, 1024);
    assert_eq!(parsed.depth, 10);
    assert_eq!(parsed.profile, Profile::Hunt);

    let capped = parse_scan_args(&args(&["--target", "x", "--concurrency", "9999"])).unwrap();
    assert_eq!(capped.concurrency, Some(512));
}

#[test]
fn scan_rejects_ambiguous_or_incomplete_flags() {
    let both = parse_scan_args(&args(&["--inventory", "a", "--target", "b"]));
    assert!(both.err().expect("expected an error").contains("not both"));

    let neither = parse_scan_args(&args(&[]));
    assert!(
        neither
            .err()
            .expect("expected an error")
            .contains("required")
    );

    let replay = parse_scan_args(&args(&["--target", "x", "--replay-cookies"]));
    assert!(
        replay
            .err()
            .expect("expected an error")
            .contains("--auth-marker")
    );

    let origin = parse_scan_args(&args(&["--inventory", "a", "--origin-ip", "1.2.3.4"]));
    assert!(
        origin
            .err()
            .expect("expected an error")
            .contains("--target")
    );

    let insecure = parse_scan_args(&args(&["--target", "x", "--origin-insecure"]));
    assert!(
        insecure
            .err()
            .expect("expected an error")
            .contains("--origin-ip")
    );

    let unknown = parse_scan_args(&args(&["--target", "x", "--nope"]));
    assert!(
        unknown
            .err()
            .expect("expected an error")
            .contains("unknown flag")
    );

    let missing = parse_scan_args(&args(&["--target"]));
    assert!(
        missing
            .err()
            .expect("expected an error")
            .contains("requires a value")
    );
}

#[test]
fn scan_parses_auth_and_egress_related_flags() {
    let parsed = parse_scan_args(&args(&[
        "--target",
        "x",
        "--header",
        "X-Tenant: acme",
        "--cookie",
        "sid=1",
        "--bearer",
        "tok",
        "--auth-marker",
        "welcome",
        "--replay-cookies",
        "--origin-ip",
        "203.0.113.10:8443",
        "--origin-insecure",
        "--intrusive",
        "--deep",
        "--cloud",
        "--headless",
    ]))
    .expect("parse");
    assert_eq!(parsed.headers, vec!["X-Tenant: acme".to_string()]);
    assert_eq!(parsed.cookies, vec!["sid=1".to_string()]);
    assert_eq!(parsed.bearer.as_deref(), Some("tok"));
    assert_eq!(parsed.auth_marker.as_deref(), Some("welcome"));
    assert!(parsed.replay_cookies && parsed.origin_insecure);
    assert!(parsed.intrusive && parsed.deep && parsed.cloud && parsed.headless);

    assert_eq!(parsed.origin_ip.as_deref(), Some("203.0.113.10:8443"));

    let impersonate = parse_scan_args(&args(&["--target", "x", "--impersonate"])).expect("parse");
    assert!(impersonate.impersonate);
}

#[test]
fn hunt_defaults_to_direct_egress() {
    let parsed = parse_hunt_args(&args(&[])).expect("parse");
    assert_eq!(parsed.egress, Egress::Direct);
    assert_eq!(parsed.dry_cycles, 3);
    assert_eq!(parsed.max_attempts, 3);
    assert_eq!(parsed.batch, 25);
    assert!(!parsed.loop_mode);
    assert_eq!(parsed.interval, Duration::from_secs(6 * 3600));
    assert_eq!(parsed.notify_interval, Duration::from_secs(60));
}

#[test]
fn hunt_tor_is_explicit_only() {
    let tor = parse_hunt_args(&args(&["--egress", "tor"])).expect("parse");
    assert_eq!(tor.egress, Egress::Tor);

    let bad = parse_hunt_args(&args(&["--egress", "onion"]));
    assert!(
        bad.err()
            .expect("expected an error")
            .contains("unknown egress")
    );
}

#[test]
fn hunt_parses_budgets_and_clamps_them() {
    let parsed = parse_hunt_args(&args(&[
        "--limit=500",
        "--duration=2h",
        "--max-requests=20000",
        "--dry-cycles=0",
        "--max-attempts=0",
        "--batch=9999",
        "--requeue-after=90m",
        "loop",
        "--interval=6h",
    ]))
    .expect("parse");
    assert_eq!(parsed.limit, Some(500));
    assert_eq!(parsed.duration, Some(Duration::from_secs(7200)));
    assert_eq!(parsed.max_requests, Some(20_000));
    assert_eq!(parsed.dry_cycles, 1);
    assert_eq!(parsed.max_attempts, 1);
    assert_eq!(parsed.batch, 500);
    assert_eq!(parsed.requeue_after, Duration::from_secs(5400));
    assert!(parsed.loop_mode);
    assert_eq!(parsed.interval, Duration::from_secs(21_600));
}

#[test]
fn durations_use_their_unit_and_default_to_seconds() {
    assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
    assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(45));
    assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
    assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
    assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
    assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));
    assert_eq!(parse_duration(" 10 s ").unwrap(), Duration::from_secs(10));
    assert!(parse_duration("soon").is_err());
    assert!(parse_duration("").is_err());
}

/// Flags that reach past the origin or change the request fingerprint must
/// fail fast at parse time, before any engagement directory or socket is
/// touched — not deep inside `scan()` after side effects.
#[test]
fn conflicting_flag_combinations_are_rejected_at_parse() {
    let clash = parse_scan_args(&args(&[
        "--target",
        "x",
        "--impersonate",
        "--origin-ip",
        "203.0.113.10",
    ]));
    assert!(clash.err().expect("rejected").contains("--origin-ip"));
}

/// Optional phases are independent of the header checks: turning checks off
/// must not silently disable `--deep`, `--cloud`, or `--intrusive`.
#[test]
fn optional_phases_survive_disabling_checks() {
    let parsed = parse_scan_args(&args(&[
        "--target",
        "x",
        "--no-checks",
        "--deep",
        "--cloud",
        "--intrusive",
        "--resume",
    ]))
    .expect("parse");
    assert!(!parsed.checks);
    assert!(parsed.deep && parsed.cloud && parsed.intrusive && parsed.resume);
}

#[test]
fn help_is_scoped_per_subcommand() {
    let scan = help_text(HelpScope::Scan);
    let hunt = help_text(HelpScope::Hunt);
    let verify = help_text(HelpScope::Verify);

    assert!(scan.contains("--inventory"));
    assert!(
        !scan.contains("--egress"),
        "scan must not advertise hunt-only --egress"
    );
    assert!(hunt.contains("--egress"));
    assert!(
        !hunt.contains("--inventory"),
        "hunt must not advertise scan-only --inventory"
    );
    assert!(verify.contains("VERIFY FLAGS"));
    assert!(!verify.contains("SCAN FLAGS"));
}

#[test]
fn delay_flag_paces_and_clamps() {
    assert_eq!(
        parse_scan_args(&args(&["--target", "x"]))
            .expect("parse")
            .delay,
        Duration::ZERO
    );
    assert_eq!(
        parse_scan_args(&args(&["--target", "x", "--delay", "250"]))
            .expect("parse")
            .delay,
        Duration::from_millis(250)
    );
    assert_eq!(
        parse_scan_args(&args(&["--target", "x", "--delay", "9999999"]))
            .expect("parse")
            .delay,
        Duration::from_millis(60_000)
    );
    let bad = parse_scan_args(&args(&["--target", "x", "--delay", "fast"]));
    assert!(bad.err().expect("rejected").contains("delay"));
}

#[test]
fn seed_is_optional_and_must_be_an_integer() {
    assert_eq!(
        parse_scan_args(&args(&["--target", "x"]))
            .expect("parse")
            .seed,
        None
    );
    assert_eq!(
        parse_scan_args(&args(&["--target", "x", "--seed", "12345"]))
            .expect("parse")
            .seed,
        Some(12345)
    );
    assert_eq!(
        parse_hunt_args(&args(&["--seed=777"])).expect("parse").seed,
        Some(777)
    );

    let bad = parse_scan_args(&args(&["--target", "x", "--seed", "soon"]));
    assert!(bad.err().expect("rejected").contains("--seed"));
    let negative = parse_hunt_args(&args(&["--seed=-1"]));
    assert!(negative.err().expect("rejected").contains("--seed"));
}

#[test]
fn origin_ip_takes_an_optional_port() {
    let bare = parse_origin_addr("203.0.113.10", 443).expect("ip");
    assert_eq!(bare.to_string(), "203.0.113.10:443");
    let full = parse_origin_addr("203.0.113.10:8443", 443).expect("ip:port");
    assert_eq!(full.to_string(), "203.0.113.10:8443");
    assert!(parse_origin_addr("not-an-ip", 443).is_err());
}

#[test]
fn scan_parses_v1_flexibility_flags_and_config_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("creed.toml");
    std::fs::write(
        &cfg,
        r#"
target = "from-config.example"
profile = "stealth"
deep = true
ports = [80, 443, 3000]
exclude_hosts = ["cdn.example"]
exclude_paths = ["/admin/delete"]
checks = ["path", "headers"]
"#,
    )
    .expect("write config");

    let parsed = parse_scan_args(&args(&[
        "--config",
        cfg.to_str().unwrap(),
        "--target",
        "override.example",
        "--proxy",
        "http://127.0.0.1:8080",
        "--exclude-checks",
        "headers",
        "--exclude-path",
        "/billing/cancel",
    ]))
    .expect("parse");

    assert_eq!(parsed.target.as_deref(), Some("override.example"));
    assert_eq!(parsed.profile, Profile::Stealth);
    assert!(parsed.deep);
    assert_eq!(parsed.ports, Some(vec![80, 443, 3000]));
    assert_eq!(parsed.proxy.as_deref(), Some("http://127.0.0.1:8080"));
    assert_eq!(parsed.exclude_hosts, vec!["cdn.example".to_string()]);
    assert_eq!(
        parsed.exclude_paths,
        vec!["/admin/delete".to_string(), "/billing/cancel".to_string()]
    );
    assert_eq!(
        parsed.only_checks,
        vec!["path".to_string(), "headers".to_string()]
    );
    assert_eq!(parsed.exclude_checks, vec!["headers".to_string()]);

    let clash = parse_scan_args(&args(&[
        "--target",
        "x",
        "--impersonate",
        "--proxy",
        "http://127.0.0.1:8080",
    ]));
    assert!(clash.err().expect("clash").contains("--proxy"));
}
