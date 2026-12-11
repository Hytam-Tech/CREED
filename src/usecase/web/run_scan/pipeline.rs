use super::*;

pub(super) async fn scan_target(
    deps: &ScanDeps,
    config: &ScanConfig,
    target: Target,
    phase: &PhaseReporter,
) -> TargetOutcome {
    let mut stats = ScanStats::default();
    stats.targets += 1;
    phase.set("resolve");

    if config.resume {
        match deps
            .store
            .target_status(&config.engagement.id, &target.host)
            .await
        {
            Ok(Some(status)) if status == "done" => {
                stats.skipped += 1;
                return TargetOutcome { stats };
            }
            Ok(_) => {}
            Err(error) => stats.record_error(format!("resume {}: {}", target.host, error)),
        }
    }

    let resolved = match deps.resolver.resolve(&target.host).await {
        Ok(resolved) => resolved,
        Err(error) => {
            stats.failed += 1;
            stats.record_error(format!("{}: {}", target.host, error));
            record_status(deps, config, &target.host, "failed", &mut stats).await;
            return TargetOutcome { stats };
        }
    };
    stats.resolved += 1;

    if config.checks
        && is_wildcard(deps.resolver.as_ref(), &target.host, resolved.ip.as_deref()).await
    {
        stats.skipped += 1;
        record_status(deps, config, &target.host, "wildcard", &mut stats).await;
        return TargetOutcome { stats };
    }

    let host = Host {
        hostname: target.host.clone(),
        ip: resolved.ip.clone(),
        cname: resolved.cname.clone(),
        waf: None,
        scheme: target.scheme,
    };
    if let Err(error) = deps.store.save_host(&config.engagement.id, &host).await {
        stats.failed += 1;
        stats.record_error(format!("store host {}: {}", target.host, error));
        record_status(deps, config, &target.host, "failed", &mut stats).await;
        return TargetOutcome { stats };
    }

    let url = target.root_url();
    let request = FetchRequest {
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
        url: url.clone(),
        timeout: config.timeout,
        max_body: config.max_body,
        headers: config.auth.headers().to_vec(),
    };

    phase.set("fetch");
    let mut response = match deps.transport.fetch(&request).await {
        Ok(response) => response,
        Err(error) => {
            stats.failed += 1;
            stats.record_error(format!("{}: {}", url, describe_fetch_error(&error)));
            // A bad certificate fails the fetch before any check runs. Re-probe
            // with verification on to name the cause and record it, rather than
            // reporting an anonymous network error.
            if target.scheme == Scheme::Https
                && let Some((severity, reason)) = crate::usecase::web::tls::probe_problem(
                    &target.host,
                    target.port,
                    config.timeout,
                )
                .await
            {
                let finding =
                    cert_finding(&config.engagement.id, &target.host, &url, severity, reason);
                match deps.store.save_finding(&finding).await {
                    Ok(()) => stats.count_saved(&finding),
                    Err(error) => {
                        stats.record_error(format!("store cert {}: {}", target.host, error))
                    }
                }
                record_status(deps, config, &target.host, "blocked", &mut stats).await;
                return TargetOutcome { stats };
            }
            record_status(deps, config, &target.host, "failed", &mut stats).await;
            return TargetOutcome { stats };
        }
    };

    // A CDN/bot challenge is a JS gate, not content. When `--headless` is on,
    // render the page through a browser so the challenge runs and the real DOM
    // is what gets scanned. Best effort: a missing browser leaves the challenge
    // response untouched.
    if config.headless
        && looks_like_block(&response)
        && let Some(dom) =
            crate::infra::web::fetch::headless::dump_dom(&response.final_url, config.timeout).await
    {
        if config.verbose {
            println!(
                "  [web] {} rendered through headless browser ({} bytes)",
                target.host,
                dom.len()
            );
        }
        response.status = 200;
        response.body = dom.into_bytes();
        response.truncated = false;
    }

    stats.fetched += 1;
    let body_hash = hex::encode(Sha256::digest(&response.body));
    let record = UrlRecord {
        hostname: target.host.clone(),
        url: response.final_url.clone(),
        status: response.status,
        content_type: header_value(&response.headers, "content-type"),
        body_hash,
        fetched_at: now_iso(),
    };
    if let Err(error) = deps.store.save_url(&config.engagement.id, &record).await {
        stats.failed += 1;
        stats.record_error(format!("store url {}: {}", url, error));
        record_status(deps, config, &target.host, "failed", &mut stats).await;
        return TargetOutcome { stats };
    }

    let text = String::from_utf8_lossy(&response.body).into_owned();

    // A CDN/WAF challenge is the edge answering, not the origin. Scanning it
    // would report the challenge page's own headers as the site's
    // misconfigurations, and any "path" behind it is still fiction. `--headless`
    // has already had its chance above to render past a JS gate; if the DOM is
    // still a challenge page, the block stands, so the host is recorded and the
    // pipeline stops.
    if config.checks && (looks_like_block(&response) || looks_like_challenge_page(&text)) {
        stats.skipped += 1;
        record_status(deps, config, &target.host, "blocked", &mut stats).await;
        return TargetOutcome { stats };
    }

    if config.checks && looks_parked(&text) {
        record_status(deps, config, &target.host, "parked", &mut stats).await;
        return TargetOutcome { stats };
    }

    // A credential wall or a throttle page is not the app. A 401/403 carries a
    // `WWW-Authenticate`/wall body and a 429 is the limiter talking; reporting
    // their own headers as the site's misconfigurations is the false positive
    // this tool exists to avoid. Any other non-2xx root (404, 500, ...) is still
    // a real server with real headers and a crawlable body, so it is tested.
    if config.checks && matches!(response.status, 401 | 403 | 429) {
        let status = if response.status == 429 {
            "throttled"
        } else {
            "auth_wall"
        };
        stats.skipped += 1;
        record_status(deps, config, &target.host, status, &mut stats).await;
        return TargetOutcome { stats };
    }
    record_status(deps, config, &target.host, "done", &mut stats).await;

    phase.set("probe");
    record_secrets(
        deps,
        config,
        &target.host,
        &record.url,
        "html",
        &text,
        &response,
        &mut stats,
    )
    .await;

    let mut js_points: Vec<crate::domain::web::checks::InjectionPoint> = Vec::new();
    if config.checks {
        for script_url in crate::usecase::web::js::script_urls(&text, &record.url) {
            let request = FetchRequest {
                method: crate::domain::web::ports::HttpMethod::Get,
                body: None,
                url: script_url.clone(),
                timeout: config.timeout,
                max_body: config.max_body,
                headers: config.auth.headers().to_vec(),
            };
            let Ok(script) = deps.transport.fetch(&request).await else {
                continue;
            };
            if script.status != 200 {
                continue;
            }
            let javascript = String::from_utf8_lossy(&script.body).into_owned();
            if !javascript.trim().is_empty() {
                record_secrets(
                    deps,
                    config,
                    &target.host,
                    &script_url,
                    "javascript",
                    &javascript,
                    &script,
                    &mut stats,
                )
                .await;
            }
            if script_url.ends_with(".js") {
                probe_source_map(deps, config, &target.host, &script_url, &mut stats).await;
            }
            probe_api_endpoints(
                deps,
                config,
                &target.host,
                &record.url,
                &javascript,
                &mut stats,
            )
            .await;
            for point in crate::usecase::web::js::api_injection_points(&javascript, &record.url) {
                if js_points.len() >= 48 {
                    break;
                }
                if !js_points
                    .iter()
                    .any(|seen| seen.url == point.url && seen.param == point.param)
                {
                    js_points.push(point);
                }
            }
        }
    }

    let mut injection_points = crate::usecase::web::js::injection_points(&text, &record.url);
    if config.headless
        && crate::infra::web::fetch::headless::available()
        && let Some(rendered) =
            crate::infra::web::fetch::headless::dump_dom(&record.url, config.timeout).await
    {
        for point in crate::usecase::web::js::injection_points(&rendered, &record.url) {
            if injection_points.len() >= 64 {
                break;
            }
            if !injection_points
                .iter()
                .any(|seen| seen.url == point.url && seen.param == point.param)
            {
                injection_points.push(point);
            }
        }
    }
    let pages = crawl(
        deps,
        config,
        &target.host,
        &record.url,
        &text,
        &mut injection_points,
        &mut stats,
    )
    .await;

    // API routes from bundles come last: page-derived form/link parameters are
    // the surer signal, so they claim the shared cap first.
    for point in js_points {
        if injection_points.len() >= 96 {
            break;
        }
        if !injection_points
            .iter()
            .any(|seen| seen.url == point.url && seen.param == point.param)
        {
            injection_points.push(point);
        }
    }

    if config.checks || config.deep || config.cloud {
        let calibration = match deps
            .store
            .load_calibration(&config.engagement.id, &target.host)
            .await
        {
            Ok(Some(existing)) if existing.is_current(&now_iso()) => existing,
            Ok(_) => {
                let fresh = calibrate(
                    deps.transport.as_ref(),
                    &target.host,
                    &response,
                    config.timeout,
                    config.max_body,
                    config.auth.headers(),
                    config.seed,
                )
                .await;
                if let Err(error) = deps
                    .store
                    .save_calibration(&config.engagement.id, &fresh)
                    .await
                {
                    stats.record_error(format!("store calibration {}: {}", target.host, error));
                }
                fresh
            }
            Err(error) => {
                stats.record_error(format!("load calibration {}: {}", target.host, error));
                calibrate(
                    deps.transport.as_ref(),
                    &target.host,
                    &response,
                    config.timeout,
                    config.max_body,
                    config.auth.headers(),
                    config.seed,
                )
                .await
            }
        };

        if calibration.waf != host.waf {
            let mut updated = host.clone();
            updated.waf = calibration.waf.clone();
            if let Err(error) = deps.store.save_host(&config.engagement.id, &updated).await {
                stats.record_error(format!("store waf {}: {}", target.host, error));
            }
        }

        // Every unknown path answers the same shell as the root: a client-side
        // router. Path probes cannot distinguish "exists" from "not found" here,
        // so the host is untestable by path, not clean.
        if calibration.soft404_status == 200
            && response.status == 200
            && calibration.soft404_hash == record.body_hash
        {
            record_status(deps, config, &target.host, "spa", &mut stats).await;
        }

        let secondary = (!config.auth_b.is_empty()).then(|| config.auth_b.headers());
        let probe_points = probeable_points(injection_points, config.intrusive);
        let profile = HostProfile {
            fronted: calibration.waf.clone(),
            shell: calibration.soft404_status == 200
                && response.status == 200
                && calibration.soft404_hash == record.body_hash,
            cname: host.cname.clone(),
        };
        let context = CheckContext {
            base_url: record.url.as_str(),
            root: &response,
            calibration: &calibration,
            profile,
            timeout: config.timeout,
            max_body: config.max_body,
            headers: config.auth.headers(),
            replay: config.replay_cookies,
            auth_marker: config.auth_marker.as_deref(),
            injection_points: &probe_points,
            headless: config.headless && crate::infra::web::fetch::headless::available(),
            secondary,
            pages: &pages,
        };

        // URLs already proven are kept so a weaker later check cannot restate
        // them as a second, fuzzier finding (deep's "path exists" on an admin
        // panel that the admin check already confirmed).
        let mut confirmed_urls: HashSet<String> = HashSet::new();

        if config.checks {
            let active_injection = config.intrusive || config.auth.is_empty();
            let mut checks: Vec<Box<dyn ExposureCheck>> = vec![
                Box::new(PathCheck::default_checks()),
                Box::new(HeaderCheck),
                Box::new(CookieCheck),
                Box::new(CookieSignatureCheck),
                Box::new(OpenRedirectCheck),
                Box::new(AdminExposeCheck),
                Box::new(DebugExposeCheck),
                Box::new(AuthDiffCheck),
                Box::new(JwtAlgNoneCheck),
                Box::new(crate::usecase::web::takeover::TakeoverCheck),
            ];
            if active_injection {
                checks.push(Box::new(ReflectedXssCheck));
                checks.push(Box::new(SqlInjectionCheck));
                checks.push(Box::new(SsrfCheck));
                checks.push(Box::new(SstiCheck));
                checks.push(Box::new(XxeCheck));
            }
            for check in checks {
                for candidate in check.run(&context, deps.transport.as_ref()).await {
                    if weaker_duplicate(&confirmed_urls, &candidate) {
                        continue;
                    }
                    let finding =
                        finding_from_check(&config.engagement.id, &target.host, &candidate);
                    match deps.store.save_finding(&finding).await {
                        Ok(()) => {
                            if candidate.confidence == Confidence::Confirmed {
                                confirmed_urls.insert(dedupe_key(&candidate.url));
                            }
                            stats.count_saved(&finding);
                        }
                        Err(error) => stats.record_error(format!(
                            "store check {}: {}",
                            finding.fingerprint, error
                        )),
                    }
                }
            }

            for finding in crate::usecase::web::email::email_posture(
                deps.resolver.as_ref(),
                &config.engagement.id,
                &target.host,
            )
            .await
            {
                match deps.store.save_finding(&finding).await {
                    Ok(()) => {
                        stats.count_saved(&finding);
                    }
                    Err(error) => stats
                        .record_error(format!("store email {}: {}", finding.fingerprint, error)),
                }
            }
        }

        if config.deep {
            for candidate in crate::usecase::web::deep::brute(
                deps.transport.as_ref(),
                &context,
                &crate::usecase::web::deep::deep_paths(),
            )
            .await
            {
                if weaker_duplicate(&confirmed_urls, &candidate) {
                    continue;
                }
                let finding = finding_from_check(&config.engagement.id, &target.host, &candidate);
                match deps.store.save_finding(&finding).await {
                    Ok(()) => {
                        if candidate.confidence == Confidence::Confirmed {
                            confirmed_urls.insert(dedupe_key(&candidate.url));
                        }
                        stats.count_saved(&finding);
                    }
                    Err(error) => {
                        stats.record_error(format!("store deep {}: {}", finding.fingerprint, error))
                    }
                }
            }

            let open = deps
                .port_scan
                .open_ports(
                    &target.host,
                    &crate::usecase::web::deep::deep_ports(),
                    config.timeout,
                )
                .await;
            if !open.is_empty() {
                let now = now_iso();
                let exploit = crate::domain::web::checks::Exploit::new(
                    "A service on this port answers the open internet, widening the attack surface beyond the web app",
                    crate::domain::web::checks::Proof::PortsOpen { ports: open.clone() },
                )
                .curl(format!(
                    "for p in {}; do nc -z {} $p && echo \"$p open\"; done",
                    open.iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    target.host
                ))
                .steps(&[
                    "Connect to the host on the reported port",
                    "A banner or service response confirms it is listening",
                ]);
                let mut detail = serde_json::json!({
                    "check": "deep-ports",
                    "host": target.host,
                    "ports": open,
                });
                if let Some(object) = detail.as_object_mut() {
                    object.insert(
                        "exploit".to_string(),
                        serde_json::to_value(&exploit).unwrap_or(serde_json::Value::Null),
                    );
                }
                if calibration.waf.is_some()
                    && let Some(object) = detail.as_object_mut()
                {
                    object.insert("class".to_string(), serde_json::json!("note"));
                    object.remove("exploit");
                }
                let finding = Finding {
                    engagement_id: config.engagement.id.clone(),
                    hostname: target.host.clone(),
                    url: format!("{}/", record.url.trim_end_matches('/')),
                    kind: FindingKind::Exposure,
                    severity: Severity::Info,
                    confidence: Confidence::Likely,
                    fingerprint: fingerprint(&["deep-ports", &target.host]),
                    title: format!("Open TCP ports: {}", open.len()),
                    detail,
                    validation: None,
                    first_seen: now.clone(),
                    last_seen: now,
                };
                match deps.store.save_finding(&finding).await {
                    Ok(()) => {
                        stats.count_saved(&finding);
                    }
                    Err(error) => stats.record_error(format!(
                        "store deep-ports {}: {}",
                        finding.fingerprint, error
                    )),
                }
            }
        }

        if config.cloud {
            for candidate in
                crate::usecase::web::cloud::service_checks(&context, deps.transport.as_ref()).await
            {
                let finding = finding_from_check(&config.engagement.id, &target.host, &candidate);
                match deps.store.save_finding(&finding).await {
                    Ok(()) => {
                        stats.count_saved(&finding);
                    }
                    Err(error) => stats
                        .record_error(format!("store cloud {}: {}", finding.fingerprint, error)),
                }
            }

            for candidate in crate::usecase::web::cloud::bucket_checks(
                deps.cloud_transport.as_ref(),
                &target.host,
                config.timeout,
                config.max_body,
            )
            .await
            {
                let finding = finding_from_check(&config.engagement.id, &target.host, &candidate);
                match deps.store.save_finding(&finding).await {
                    Ok(()) => {
                        stats.count_saved(&finding);
                    }
                    Err(error) => stats
                        .record_error(format!("store cloud {}: {}", finding.fingerprint, error)),
                }
            }
        }
    }

    if config.intrusive {
        for panel in crate::usecase::web::intrusive::panels() {
            match crate::usecase::web::intrusive::attempt(
                deps.transport.as_ref(),
                &record.url,
                &panel,
                config.timeout,
                config.max_body,
            )
            .await
            {
                Some(crate::usecase::web::intrusive::PanelResult::Authenticated) => {
                    let now = now_iso();
                    let finding = Finding {
                        engagement_id: config.engagement.id.clone(),
                        hostname: target.host.clone(),
                        url: format!("{}{}", record.url.trim_end_matches('/'), panel.login_path),
                        kind: FindingKind::Exposure,
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        fingerprint: fingerprint(&[
                            "intrusive-default-creds",
                            &target.host,
                            panel.name,
                        ]),
                        title: format!("Default credentials accepted: {}", panel.name),
                        detail: serde_json::json!({
                            "check": "intrusive",
                            "panel": panel.name,
                            "path": panel.login_path,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::LiveApi,
                            "panel returned its authenticated response to the default credential",
                        )),
                        first_seen: now.clone(),
                        last_seen: now,
                    };
                    match deps.store.save_finding(&finding).await {
                        Ok(()) => {
                            stats.count_saved(&finding);
                        }
                        Err(error) => stats.record_error(format!(
                            "store intrusive {}: {}",
                            finding.fingerprint, error
                        )),
                    }
                }
                Some(crate::usecase::web::intrusive::PanelResult::LockedOut) => {
                    stats.record_error(format!("intrusive {}: locked out", panel.name));
                }
                None => {}
            }
        }
    }

    if config.throttled.was_throttled(&target.host) {
        stats.record_error(format!(
            "{}: throttled mid-scan; rerun with --delay to lower the request rate",
            target.host
        ));
        record_status(deps, config, &target.host, "throttled", &mut stats).await;
    }

    phase.set("report");
    if config.verbose {
        println!(
            "  [web] {} -> {} ({} bytes{}, secrets={}, exposures={})",
            target.host,
            response.status,
            response.body.len(),
            if response.truncated {
                ", truncated"
            } else {
                ""
            },
            stats.secrets,
            stats.exposures
        );
    }

    TargetOutcome { stats }
}

async fn crawl(
    deps: &ScanDeps,
    config: &ScanConfig,
    host: &str,
    root_url: &str,
    root_html: &str,
    injection_points: &mut Vec<crate::domain::web::checks::InjectionPoint>,
    stats: &mut ScanStats,
) -> Vec<String> {
    let mut pages = vec![root_url.to_string()];
    if config.depth == 0 || config.max_pages == 0 {
        return pages;
    }

    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(normalize_crawl_url(root_url));
    let mut queue: VecDeque<(String, usize)> =
        crate::usecase::web::js::link_urls(root_html, root_url)
            .into_iter()
            .map(|url| (url, 1))
            .collect();

    while let Some((url, depth)) = queue.pop_front() {
        if stats.crawled >= config.max_pages {
            break;
        }
        let key = normalize_crawl_url(&url);
        if !visited.insert(key) {
            continue;
        }
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: url.clone(),
            timeout: config.timeout,
            max_body: config.max_body,
            headers: config.auth.headers().to_vec(),
        };
        let Ok(response) = deps.transport.fetch(&request).await else {
            continue;
        };
        stats.fetched += 1;
        stats.crawled += 1;

        let body_hash = hex::encode(Sha256::digest(&response.body));
        let record = UrlRecord {
            hostname: host.to_string(),
            url: response.final_url.clone(),
            status: response.status,
            content_type: header_value(&response.headers, "content-type"),
            body_hash,
            fetched_at: now_iso(),
        };
        if let Err(error) = deps.store.save_url(&config.engagement.id, &record).await {
            stats.record_error(format!("store url {}: {}", url, error));
            continue;
        }
        if pages.len() < 32 && !pages.contains(&record.url) {
            pages.push(record.url.clone());
        }
        let text = String::from_utf8_lossy(&response.body).into_owned();
        record_secrets(
            deps,
            config,
            host,
            &record.url,
            "html",
            &text,
            &response,
            stats,
        )
        .await;

        for point in crate::usecase::web::js::injection_points(&text, &record.url) {
            if injection_points.len() >= 64 {
                break;
            }
            if !injection_points.iter().any(|seen| {
                seen.url == point.url && seen.param == point.param && seen.method == point.method
            }) {
                injection_points.push(point);
            }
        }

        if depth < config.depth {
            for link in crate::usecase::web::js::link_urls(&text, &record.url) {
                if !visited.contains(&normalize_crawl_url(&link)) {
                    queue.push_back((link, depth + 1));
                }
            }
        }
    }
    pages
}
