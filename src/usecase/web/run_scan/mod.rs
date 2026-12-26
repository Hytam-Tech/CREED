use futures::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use crate::domain::web::auth::AuthContext;
use crate::domain::web::checks::{CheckContext, HostProfile};
use crate::domain::web::checks::{ExposureCheck, looks_like_block, looks_like_challenge_page};
use crate::domain::web::engagement::Engagement;
use crate::domain::web::finding::{
    Confidence, Finding, FindingClass, FindingKind, Severity, fingerprint, mask_secret,
};
use crate::domain::web::now_iso;
use crate::domain::web::ports::{
    DetectedSecret, FetchError, FetchRequest, FindingsStore, PortScanner, Resolver, SecretDetector,
    SecretVerdict, SecretVerifier, SourceError, StoreError, TargetSource, Transport,
};
use crate::domain::web::target::{Host, Scheme, Target, UrlRecord};
use crate::domain::web::validation::{ValidationMethod, ValidationOutcome, ValidationResult};
use crate::usecase::web::checks::{
    AdminExposeCheck, AuthDiffCheck, CookieCheck, CookieSignatureCheck, DebugExposeCheck,
    HeaderCheck, JwtAlgNoneCheck, LfiCheck, OpenRedirectCheck, PathCheck, ReflectedXssCheck,
    SqlInjectionCheck, SsrfCheck, SstiCheck, XxeCheck, calibrate, finding_from_check,
};

const MAX_RECORDED_ERRORS: usize = 20;

pub struct ScanDeps {
    pub source: Arc<dyn TargetSource>,
    pub resolver: Arc<dyn Resolver>,
    pub transport: Arc<dyn Transport>,
    pub store: Arc<dyn FindingsStore>,
    pub detector: Arc<dyn SecretDetector>,
    pub verifier: Arc<dyn SecretVerifier>,
    pub port_scan: Arc<dyn PortScanner>,
    /// Unrestricted transport for off-host checks (cloud object stores), whose
    /// hosts are not part of the engagement scope.
    pub cloud_transport: Arc<dyn Transport>,
}

pub struct ScanConfig {
    pub engagement: Engagement,
    pub concurrency: usize,
    pub timeout: Duration,
    pub max_body: usize,
    pub verify_secrets: bool,
    pub resume: bool,
    pub checks: bool,
    pub verbose: bool,
    pub depth: usize,
    pub max_pages: usize,
    /// Wall-clock cap for one host's crawl. When it expires the run stops
    /// crawling and still writes a partial report instead of hanging.
    pub max_time: Option<Duration>,
    pub replay_cookies: bool,
    pub auth_marker: Option<String>,
    /// Client auth headers attached to in-scope requests (never through Tor).
    pub auth: AuthContext,
    pub auth_b: AuthContext,
    pub intrusive: bool,
    pub deep: bool,
    pub cloud: bool,
    pub headless: bool,
    pub seed: Option<u64>,
    pub throttled: Arc<crate::infra::web::fetch::pace::ThrottleTracker>,
    pub only_checks: Vec<String>,
    pub exclude_checks: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub wordlist: Option<Vec<String>>,
    pub ports: Option<Vec<u16>>,
}

impl ScanConfig {
    pub fn check_enabled(&self, name: &str) -> bool {
        let needle = name.to_ascii_lowercase();
        if self
            .exclude_checks
            .iter()
            .any(|item| item.eq_ignore_ascii_case(&needle))
        {
            return false;
        }
        if self.only_checks.is_empty() {
            return true;
        }
        self.only_checks
            .iter()
            .any(|item| item.eq_ignore_ascii_case(&needle))
    }

    /// True when a crawl URL matches an operator `--exclude-path` prefix, or
    /// hits a session-destroying logout route while scanning authenticated.
    pub fn is_excluded_path(&self, url: &str) -> bool {
        let path = url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|idx| &rest[idx..]))
            .unwrap_or("/")
            .split(['?', '#'])
            .next()
            .unwrap_or("/")
            .to_ascii_lowercase();
        if !self.auth.is_empty() {
            const LOGOUT_PATHS: &[&str] = &["/logout", "/signout", "/sign-out", "/log-out"];
            if LOGOUT_PATHS
                .iter()
                .any(|guard| path == *guard || path.starts_with(&format!("{guard}/")))
            {
                return true;
            }
        }
        self.exclude_paths.iter().any(|prefix| {
            let norm = prefix.trim().to_ascii_lowercase();
            !norm.is_empty() && path.starts_with(&norm)
        })
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanStats {
    pub targets: usize,
    pub resolved: usize,
    pub fetched: usize,
    pub crawled: usize,
    pub failed: usize,
    pub skipped: usize,
    pub secrets: usize,
    pub valid_secrets: usize,
    pub exposures: usize,
    pub findings: usize,
    pub notes: usize,
    pub errors: Vec<String>,
}

impl ScanStats {
    /// Count a saved finding. Notes (recon context and program-excluded rows)
    /// stay out of the finding and exposure counts so a run summary never
    /// overstates what surfaced.
    pub fn count_saved(&mut self, finding: &Finding) {
        if finding.class() == FindingClass::Note {
            self.notes += 1;
            return;
        }
        self.findings += 1;
        if finding.kind == FindingKind::Exposure {
            self.exposures += 1;
        }
    }

    fn record_error(&mut self, error: String) {
        if self.errors.len() < MAX_RECORDED_ERRORS {
            self.errors.push(error);
        }
    }

    pub fn merge(&mut self, other: ScanStats) {
        self.targets += other.targets;
        self.resolved += other.resolved;
        self.fetched += other.fetched;
        self.crawled += other.crawled;
        self.failed += other.failed;
        self.skipped += other.skipped;
        self.secrets += other.secrets;
        self.valid_secrets += other.valid_secrets;
        self.exposures += other.exposures;
        self.findings += other.findings;
        self.notes += other.notes;
        for error in other.errors {
            self.record_error(error);
        }
    }
}

#[derive(Debug)]
pub enum ScanError {
    Source(SourceError),
    Store(StoreError),
    Empty,
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => write!(f, "{}", e),
            Self::Store(e) => write!(f, "{}", e),
            Self::Empty => write!(f, "no targets to scan"),
        }
    }
}

impl std::error::Error for ScanError {}

pub async fn execute(deps: &ScanDeps, config: &ScanConfig) -> Result<ScanStats, ScanError> {
    deps.store
        .ensure_engagement(&config.engagement)
        .await
        .map_err(ScanError::Store)?;

    let run_id = deps
        .store
        .start_run(&config.engagement.id)
        .await
        .map_err(ScanError::Store)?;

    let targets = deps.source.targets().await.map_err(ScanError::Source)?;
    if targets.is_empty() {
        return Err(ScanError::Empty);
    }

    let mut stats = ScanStats::default();

    let progress = scan_progress(targets.len() as u64, config.verbose);
    let outcomes = futures::stream::iter(targets)
        .map(|target| {
            let progress = progress.clone();
            let phase = PhaseReporter::new(progress, target.host.clone());
            async move { scan_target(deps, config, target, &phase).await }
        })
        .buffer_unordered(config.concurrency.max(1))
        .map(|outcome| {
            progress.inc(1);
            outcome
        })
        .collect::<Vec<TargetOutcome>>()
        .await;
    progress.finish_and_clear();

    for outcome in outcomes {
        stats.merge(outcome.stats);
    }

    let stats_json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".to_string());
    deps.store
        .finish_run(run_id, &stats_json)
        .await
        .map_err(ScanError::Store)?;

    Ok(stats)
}

/// A live spinner so a long scan is never mistaken for a hang. Hidden when the
/// bar cannot be drawn (piped output, tests) or when `--verbose` already prints
/// a line per host.
pub(crate) fn scan_progress(total: u64, verbose: bool) -> ProgressBar {
    if verbose {
        return ProgressBar::hidden();
    }
    let progress = ProgressBar::new(total);
    progress.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} scanning {msg} [{bar:28.cyan/blue}] {pos}/{len} {elapsed_precise}")
            .expect("valid progress bar template")
            .progress_chars("=> "),
    );
    progress.enable_steady_tick(Duration::from_millis(120));
    progress
}

struct TargetOutcome {
    stats: ScanStats,
}

/// Drives the progress bar's message through a host's phases
/// (`resolve` → `fetch` → `probe` → `report`) so a single slow host still shows
/// movement instead of a bar parked at `0/1`. A no-op when there is no bar to
/// draw (tests, `scan_one`, or a piped run).
#[derive(Clone, Default)]
pub(crate) struct PhaseReporter {
    progress: Option<ProgressBar>,
    host: String,
}

impl PhaseReporter {
    pub(crate) fn new(progress: ProgressBar, host: String) -> Self {
        Self {
            progress: Some(progress),
            host,
        }
    }

    pub(crate) fn none() -> Self {
        Self::default()
    }

    pub(crate) fn set(&self, phase: &str) {
        if let Some(progress) = &self.progress {
            progress.set_message(format!("{} · {}", self.host, phase));
        }
    }
}

pub async fn scan_one(deps: &ScanDeps, config: &ScanConfig, target: Target) -> ScanStats {
    scan_target(deps, config, target, &PhaseReporter::none())
        .await
        .stats
}

pub struct EmptySource;

#[async_trait::async_trait]
impl TargetSource for EmptySource {
    async fn targets(&self) -> Result<Vec<Target>, SourceError> {
        Ok(Vec::new())
    }
}

fn normalize_crawl_url(url: &str) -> String {
    let without_fragment = url.split('#').next().unwrap_or(url);
    without_fragment.trim_end_matches('/').to_string()
}

fn cert_finding(
    engagement_id: &str,
    host: &str,
    url: &str,
    severity: Severity,
    reason: &str,
) -> Finding {
    let now = now_iso();
    Finding {
        engagement_id: engagement_id.to_string(),
        hostname: host.to_string(),
        url: url.to_string(),
        kind: FindingKind::Misconfig,
        severity,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["cert", reason, host]),
        title: reason.to_string(),
        detail: serde_json::json!({
            "check": "cert",
            "error": reason,
            "class": "note",
            "out_of_scope": "TLS configuration (program-excluded)",
        }),
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            reason,
        )),
        first_seen: now.clone(),
        last_seen: now,
    }
}

async fn probe_source_map(
    deps: &ScanDeps,
    config: &ScanConfig,
    host: &str,
    script_url: &str,
    stats: &mut ScanStats,
) {
    let map_url = format!("{}.map", script_url);
    let request = FetchRequest {
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
        url: map_url.clone(),
        timeout: config.timeout,
        max_body: config.max_body,
        headers: config.auth.headers().to_vec(),
    };
    let Ok(map) = deps.transport.fetch(&request).await else {
        return;
    };
    if map.status != 200 || !crate::usecase::web::js::is_source_map(&map.body) {
        return;
    }

    let now = now_iso();
    let mut detail = serde_json::json!({
        "check": "source-map",
        "url": map_url,
        "bundle": script_url,
        "exploit": {
            "impact": "Original unminified source (and any secrets in it) is downloadable, giving an attacker the full client logic and API map",
            "proof": {"kind": "body_contains", "marker": "\"mappings\""},
            "curl": format!("curl -s '{}' | head", map_url),
            "steps": [
                "Download the .map file",
                "Rebuild the original source tree from sourcesContent",
                "Read internal endpoints, feature flags, and hardcoded keys"
            ]
        }
    });
    if !crate::usecase::web::js::source_map_has_app_sources(&map.body)
        && let Some(object) = detail.as_object_mut()
    {
        object.insert("class".to_string(), serde_json::json!("note"));
        object.remove("exploit");
    }
    if crate::usecase::web::js::is_vendor_bundle(script_url)
        && let Some(object) = detail.as_object_mut()
    {
        object.insert("class".to_string(), serde_json::json!("note"));
        object.insert(
            "out_of_scope".to_string(),
            serde_json::json!("Third-party vendor source map"),
        );
        object.remove("exploit");
    }
    let finding = Finding {
        engagement_id: config.engagement.id.clone(),
        hostname: host.to_string(),
        url: map_url.clone(),
        kind: FindingKind::Exposure,
        severity: Severity::Low,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["source-map", &map_url]),
        title: "JavaScript source map exposed".to_string(),
        detail,
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            "source map JSON with mappings",
        )),
        first_seen: now.clone(),
        last_seen: now,
    };
    match deps.store.save_finding(&finding).await {
        Ok(()) => {
            stats.count_saved(&finding);
        }
        Err(error) => stats.record_error(format!(
            "store source-map {}: {}",
            finding.fingerprint, error
        )),
    }

    if crate::usecase::web::js::is_vendor_bundle(script_url) {
        return;
    }
    let map_text = String::from_utf8_lossy(&map.body).into_owned();
    record_secrets(
        deps,
        config,
        host,
        &map_url,
        "source-map",
        &map_text,
        &map,
        stats,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn record_secrets(
    deps: &ScanDeps,
    config: &ScanConfig,
    host: &str,
    url: &str,
    source: &str,
    text: &str,
    response: &crate::domain::web::ports::FetchResponse,
    stats: &mut ScanStats,
) {
    let secrets = deps.detector.detect(text);

    for secret in secrets {
        let verdict = if config.verify_secrets {
            deps.verifier.verify(&secret, text).await
        } else {
            SecretVerdict::Unverified("verification disabled".to_string())
        };

        if matches!(verdict, SecretVerdict::Invalid(_)) {
            continue;
        }

        let (confidence, validation) = match &verdict {
            SecretVerdict::Valid(detail) => (
                Confidence::Confirmed,
                ValidationResult::confirmed(ValidationMethod::LiveApi, detail.clone()),
            ),
            SecretVerdict::Unverified(detail) => (
                Confidence::Likely,
                ValidationResult::unverified(ValidationMethod::Structural, detail.clone()),
            ),
            SecretVerdict::Retry(detail) => (
                Confidence::Candidate,
                ValidationResult::unverified(ValidationMethod::LiveApi, detail.clone()),
            ),
            SecretVerdict::Invalid(_) => unreachable!(),
        };

        if matches!(validation.outcome, ValidationOutcome::Confirmed) {
            stats.valid_secrets += 1;
        }

        let finding = build_secret_finding(
            &config.engagement.id,
            host,
            url,
            source,
            &secret,
            response,
            confidence,
            validation,
        );
        match deps.store.save_finding(&finding).await {
            Ok(()) => {
                stats.secrets += 1;
                stats.count_saved(&finding);
            }
            Err(error) => {
                stats.record_error(format!("store finding {}: {}", finding.fingerprint, error))
            }
        }
    }
}

/// True when a JSON payload carries a field a triager would treat as data
/// exposure (credential, identifier, or personal data) rather than a public,
/// intentionally-open read endpoint. Matches JSON object *keys* only: substring
/// scanning of values trips on ordinary prose ("unik", "teknik" contain "nik").
fn json_has_sensitive_data(body: &[u8]) -> bool {
    const SENSITIVE: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "access_key",
        "nik",
        "ktp",
        "npwp",
        "credit_card",
        "ssn",
        "balance",
        "salary",
        "phone",
        "email",
        "address",
        "latitude",
        "longitude",
    ];
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    fn key_is_sensitive(key: &str, sensitive: &[&str]) -> bool {
        let lower = key.to_ascii_lowercase();
        sensitive.iter().any(|token| {
            lower == *token
                || lower.starts_with(&format!("{}_", token))
                || lower.ends_with(&format!("_{}", token))
        })
    }
    fn walk(value: &serde_json::Value, sensitive: &[&str]) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                (key_is_sensitive(key, sensitive) && has_value(value)) || walk(value, sensitive)
            }),
            serde_json::Value::Array(items) => items.iter().any(|value| walk(value, sensitive)),
            _ => false,
        }
    }
    // A schema field that is null or empty is not a leak.
    fn has_value(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Null => false,
            serde_json::Value::String(text) => !text.trim().is_empty(),
            serde_json::Value::Array(items) => !items.is_empty(),
            serde_json::Value::Object(map) => !map.is_empty(),
            _ => true,
        }
    }
    walk(&value, SENSITIVE)
}

/// Probe every API route recovered from a bundle. Only a 200 whose body parses
/// as JSON is reported: an HTML 200 is a soft-404 / SPA shell and would be a
/// false positive. Bounded to the endpoint cap in `js::api_endpoints`.
async fn probe_api_endpoints(
    deps: &ScanDeps,
    config: &ScanConfig,
    host: &str,
    page_url: &str,
    javascript: &str,
    stats: &mut ScanStats,
) {
    for endpoint in crate::usecase::web::js::api_endpoints(javascript, page_url) {
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: endpoint.clone(),
            timeout: config.timeout,
            max_body: config.max_body,
            headers: config.auth.headers().to_vec(),
        };
        let Ok(response) = deps.transport.fetch(&request).await else {
            continue;
        };
        if response.status != 200
            || serde_json::from_slice::<serde_json::Value>(&response.body).is_err()
        {
            continue;
        }

        let now = now_iso();
        // A public API answering JSON is normal; it is only a finding when the
        // payload carries something a program would call sensitive. Otherwise
        // it stays visible as a note so a genuinely open data route still shows.
        let mut detail = serde_json::json!({
            "check": "api-endpoint",
            "url": endpoint,
            "source": page_url,
            "size": response.body.len(),
        });
        if json_has_sensitive_data(&response.body) {
            detail["exploit"] = serde_json::json!({
                "impact": "A backend API route discovered in the client bundle answers without auth, exposing data and business logic to anyone",
                "proof": {"kind": "json_body"},
                "curl": format!("curl -s '{}' | head", endpoint),
                "steps": [
                    "Request the route directly with no cookies or Authorization header",
                    "Read the JSON payload; enumerate IDs or parameters to widen the pull"
                ]
            });
        } else if let Some(object) = detail.as_object_mut() {
            object.insert("class".to_string(), serde_json::json!("note"));
            object.insert(
                "out_of_scope".to_string(),
                serde_json::json!("Public JSON with no sensitive field"),
            );
        }
        let finding = Finding {
            engagement_id: config.engagement.id.clone(),
            hostname: host.to_string(),
            url: endpoint.clone(),
            kind: FindingKind::Exposure,
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint(&["api-endpoint", host, &endpoint]),
            title: "Unauthenticated API endpoint returns JSON".to_string(),
            detail,
            validation: Some(ValidationResult::confirmed(
                ValidationMethod::Structural,
                "200 with a JSON body and no auth challenge",
            )),
            first_seen: now.clone(),
            last_seen: now,
        };
        match deps.store.save_finding(&finding).await {
            Ok(()) => {
                stats.count_saved(&finding);
            }
            Err(error) => stats.record_error(format!(
                "store api-endpoint {}: {}",
                finding.fingerprint, error
            )),
        }
    }
}

const MAX_DISCOVERED_ORIGINS: usize = 8;
const INVALID_ORIGIN: &str = "https://creed-cors.invalid";

fn origin_host(origin: &str) -> Option<String> {
    let (_, rest) = origin.split_once("://")?;
    let host = rest.split('/').next().unwrap_or(rest);
    let host = host.split(':').next().unwrap_or(host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split('/').next().unwrap_or(rest);
    Some(format!("{scheme}://{host}"))
}

/// Probe origins advertised by CSP `connect-src` or embedded in client
/// JavaScript. Only same-registrable-domain, in-scope hosts are touched, and
/// only with read-only GET/OPTIONS requests; a hidden API origin is recorded as
/// a surface note, and a wildcard/reflected CORS policy becomes a finding.
async fn probe_discovered_origins(
    deps: &ScanDeps,
    config: &ScanConfig,
    page_url: &str,
    base_ip: Option<&str>,
    candidates: &[(String, &'static str)],
    stats: &mut ScanStats,
) {
    let Some(base_origin) = url_origin(page_url) else {
        return;
    };
    let Some(root_host) = origin_host(&base_origin) else {
        return;
    };
    let root_domain = crate::domain::web::hunt::registrable_domain(&root_host);
    let mut selected: Vec<(String, Vec<&'static str>)> = Vec::new();
    for (origin, source) in candidates {
        let Some(host) = origin_host(origin) else {
            continue;
        };
        if host == root_host
            || !config.engagement.scope.permits(&host)
            || !(host == root_domain || host.ends_with(&format!(".{root_domain}")))
        {
            continue;
        }
        if let Some(entry) = selected.iter_mut().find(|(seen, _)| seen == origin) {
            if !entry.1.contains(source) {
                entry.1.push(source);
            }
            continue;
        }
        if selected.len() >= MAX_DISCOVERED_ORIGINS {
            break;
        }
        selected.push((origin.clone(), vec![source]));
    }

    for (origin, sources) in selected {
        let Some(host) = origin_host(&origin) else {
            continue;
        };
        let Ok(resolved) = deps.resolver.resolve(&host).await else {
            continue;
        };
        let scheme = if origin.starts_with("http://") {
            Scheme::Http
        } else {
            Scheme::Https
        };
        let host_record = Host {
            hostname: host.clone(),
            ip: resolved.ip.clone(),
            cname: resolved.cname.clone(),
            waf: None,
            scheme,
        };
        if let Err(error) = deps
            .store
            .save_host(&config.engagement.id, &host_record)
            .await
        {
            stats.record_error(format!("store origin host {}: {}", host, error));
        }
        let url = format!("{origin}/");
        let plain = deps
            .transport
            .fetch(&FetchRequest {
                method: crate::domain::web::ports::HttpMethod::Get,
                body: None,
                url: url.clone(),
                timeout: config.timeout,
                max_body: config.max_body,
                headers: Vec::new(),
            })
            .await
            .ok();
        let bad_get = deps
            .transport
            .fetch(&FetchRequest {
                method: crate::domain::web::ports::HttpMethod::Get,
                body: None,
                url: url.clone(),
                timeout: config.timeout,
                max_body: config.max_body,
                headers: vec![("Origin".to_string(), INVALID_ORIGIN.to_string())],
            })
            .await
            .ok();
        let preflight = deps
            .transport
            .fetch(&FetchRequest {
                method: crate::domain::web::ports::HttpMethod::Options,
                body: None,
                url: url.clone(),
                timeout: config.timeout,
                max_body: config.max_body,
                headers: vec![
                    ("Origin".to_string(), base_origin.clone()),
                    (
                        "Access-Control-Request-Method".to_string(),
                        "POST".to_string(),
                    ),
                    (
                        "Access-Control-Request-Headers".to_string(),
                        "content-type".to_string(),
                    ),
                ],
            })
            .await
            .ok();

        let allow_origin = preflight
            .as_ref()
            .and_then(|response| header_value(&response.headers, "access-control-allow-origin"));
        let allow_methods = preflight
            .as_ref()
            .and_then(|response| header_value(&response.headers, "access-control-allow-methods"));
        let server = plain
            .as_ref()
            .and_then(|response| header_value(&response.headers, "server"));
        let status = plain.as_ref().map(|response| response.status);
        let divergent = base_ip.is_some_and(|base| resolved.ip.as_deref() != Some(base));

        let now = now_iso();
        let note = Finding {
            engagement_id: config.engagement.id.clone(),
            hostname: host.clone(),
            url: url.clone(),
            kind: FindingKind::Exposure,
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint(&["asset-origin", &host, &origin]),
            title: format!("Client-referenced origin {}", host),
            detail: serde_json::json!({
                "check": "asset-origin",
                "url": url,
                "page": page_url,
                "sources": sources,
                "status": status,
                "server": server,
                "base_ip": base_ip,
                "resolved_ip": resolved.ip,
                "ip_divergence": divergent,
                "cors_allow_origin": allow_origin,
                "cors_allow_methods": allow_methods,
                "class": "note",
                "note_reason": "Origin referenced by client CSP or JavaScript and probed read-only",
            }),
            validation: Some(ValidationResult::confirmed(
                ValidationMethod::Structural,
                "origin advertised in client CSP or JavaScript; live probe recorded",
            )),
            first_seen: now.clone(),
            last_seen: now,
        };
        match deps.store.save_finding(&note).await {
            Ok(()) => stats.count_saved(&note),
            Err(error) => stats.record_error(format!(
                "store asset-origin {}: {}",
                note.fingerprint, error
            )),
        }

        let Some(response) = bad_get else {
            continue;
        };
        let Some(allow_origin) = header_value(&response.headers, "access-control-allow-origin")
        else {
            continue;
        };
        let credentials = header_value(&response.headers, "access-control-allow-credentials")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let (severity, title) =
            if credentials && (allow_origin == "*" || allow_origin == INVALID_ORIGIN) {
                (
                    Severity::High,
                    format!("CORS allows credentialed cross-origin reads on {host}"),
                )
            } else if allow_origin == INVALID_ORIGIN {
                (
                    Severity::Medium,
                    format!("CORS reflects arbitrary origins on {host}"),
                )
            } else {
                continue;
            };
        let now = now_iso();
        let finding = Finding {
            engagement_id: config.engagement.id.clone(),
            hostname: host.clone(),
            url: url.clone(),
            kind: FindingKind::Misconfig,
            severity,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint(&["cors-origin", &host, &url]),
            title,
            detail: serde_json::json!({
                "check": "cors",
                "allow_origin": allow_origin,
                "allow_credentials": credentials,
                "method": "GET",
                "exploit": {
                    "impact": if credentials {
                        "Any website can read authenticated responses from this API; a victim visiting an attacker page leaks their session data"
                    } else {
                        "Any website can read this API response cross-origin; useful for enumeration and data scraping"
                    },
                    "proof": {"kind": "cors_reflected"},
                    "curl": format!("curl -s -D- -H 'Origin: {INVALID_ORIGIN}' '{url}'"),
                    "steps": [
                        "Host a page on an origin the policy reflects",
                        "Fetch this API with credentials and read the response",
                    ]
                },
            }),
            validation: Some(ValidationResult::confirmed(
                ValidationMethod::Structural,
                "probe origin reflected in CORS response",
            )),
            first_seen: now.clone(),
            last_seen: now,
        };
        match deps.store.save_finding(&finding).await {
            Ok(()) => stats.count_saved(&finding),
            Err(error) => stats.record_error(format!(
                "store cors-origin {}: {}",
                finding.fingerprint, error
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_secret_finding(
    engagement_id: &str,
    host: &str,
    url: &str,
    source: &str,
    secret: &DetectedSecret,
    response: &crate::domain::web::ports::FetchResponse,
    confidence: Confidence,
    validation: ValidationResult,
) -> Finding {
    let value_hash = hex::encode(Sha256::digest(secret.value.as_bytes()));
    let now = now_iso();
    let detail = serde_json::json!({
        "credential_type": secret.kind,
        "source": source,
        "url": url,
        "value_masked": mask_secret(&secret.value),
        "value_sha256": value_hash,
        "http_status": response.status,
        "response_bytes": response.body.len(),
        "response_truncated": response.truncated,
        "validation": {
            "method": validation.method,
            "outcome": validation.outcome,
            "detail": validation.detail,
        },
    });

    // A critical credential class is only headline-critical once a live check
    // proved it works; an unverified match is still notable but must not sit at
    // the top of the report as if it were a live secret.
    let severity = match severity_for(&secret.kind) {
        Severity::Critical if !matches!(validation.outcome, ValidationOutcome::Confirmed) => {
            Severity::High
        }
        other => other,
    };
    Finding {
        engagement_id: engagement_id.to_string(),
        hostname: host.to_string(),
        url: url.to_string(),
        kind: FindingKind::Secret,
        severity,
        confidence,
        fingerprint: fingerprint(&["secret", &secret.kind, &secret.value]),
        title: format!("{} exposed in {}", secret.kind, source_label(source)),
        detail,
        validation: Some(validation),
        first_seen: now.clone(),
        last_seen: now,
    }
}

fn source_label(source: &str) -> &'static str {
    match source {
        "javascript" => "JavaScript",
        _ => "response body",
    }
}

fn severity_for(kind: &str) -> Severity {
    let critical_markers = [
        "Private Key",
        "AWS Access Key",
        "Azure Storage Key",
        "Supabase Service Key",
        "HashiCorp Vault Token",
        "Database",
        "URI",
    ];
    if critical_markers.iter().any(|marker| kind.contains(marker)) {
        return Severity::Critical;
    }
    Severity::High
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// Markers that appear on registrar parking pages and for-sale landers. A match
/// means the response is not the real application, so probes are skipped.
const PARKING_MARKERS: &[&str] = &[
    "this domain is for sale",
    "this domain may be for sale",
    "buy this domain",
    "domain for sale",
    "domain is parked",
    "sedoparking",
    "afternic",
];

fn looks_parked(text: &str) -> bool {
    // `get` not slicing: byte 4096 can land inside a multibyte char and panic.
    let head = text.get(..4096).unwrap_or(text);
    let lower = head.to_ascii_lowercase();
    PARKING_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Returns a random probe hostname when wildcard DNS resolves to the same IP
/// as `host`. Caller verifies over HTTP whether the random host serves the
/// same page (true wildcard) vs a distinct response (virtual-hosted PaaS/CDN).
async fn wildcard_probe_host(
    resolver: &dyn Resolver,
    host: &str,
    ip: Option<&str>,
) -> Option<String> {
    let ip = ip?;
    let probe = format!("{:08x}.{}", rand::random::<u32>(), host);
    match resolver.resolve(&probe).await {
        Ok(resolved) if resolved.ip.as_deref() == Some(ip) => Some(probe),
        _ => None,
    }
}

/// Confirms a DNS wildcard over HTTP: only a true wildcard when the random
/// sibling serves the same status and similar body size as the target root.
/// Virtual-hosted SaaS/CDN targets route by `Host` header and answer
/// differently for an unknown sibling, so they are NOT skipped.
async fn confirms_wildcard_http(
    transport: &dyn Transport,
    scheme: Scheme,
    port: u16,
    probe_host: &str,
    root: &crate::domain::web::ports::FetchResponse,
    timeout: Duration,
    max_body: usize,
) -> bool {
    let probe_url = Target::new(probe_host, scheme, Some(port)).root_url();
    let request = FetchRequest {
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
        url: probe_url,
        timeout,
        max_body,
        headers: Vec::new(),
    };
    let Ok(other) = transport.fetch(&request).await else {
        return false;
    };
    if other.status != root.status {
        return false;
    }
    let tolerance = (root.body.len() / 20).max(64);
    other.body.len().abs_diff(root.body.len()) <= tolerance
}

async fn record_status(
    deps: &ScanDeps,
    config: &ScanConfig,
    host: &str,
    status: &str,
    stats: &mut ScanStats,
) {
    if let Err(error) = deps
        .store
        .mark_target(&config.engagement.id, host, status)
        .await
    {
        stats.record_error(format!("target status {}: {}", host, error));
    }
}

/// A weaker restatement of something already confirmed on the same URL adds no
/// information to a client report: deep's "path exists" (likely) on an admin
/// panel that the admin check already proved (confirmed) is exactly that.
fn weaker_duplicate(
    confirmed: &HashSet<String>,
    candidate: &crate::domain::web::checks::CheckFinding,
) -> bool {
    candidate.confidence != Confidence::Confirmed
        && confirmed.contains(dedupe_key(&candidate.url).as_str())
        && candidate.kind == FindingKind::Exposure
}

/// `/admin` and `/admin/` are the same surface; a slash must not turn one
/// confirmed finding into a second weaker one.
fn dedupe_key(url: &str) -> String {
    if url.ends_with('/') && !url.ends_with("//") {
        url.trim_end_matches('/').to_string()
    } else {
        url.to_string()
    }
}

/// Drop POST injection points unless intrusive testing is enabled: a POST
/// payload can create server-side state (a comment, a feedback email, a login
/// attempt), so an unauthenticated scan never sends one by default.
fn probeable_points(
    points: Vec<crate::domain::web::checks::InjectionPoint>,
    intrusive: bool,
) -> Vec<crate::domain::web::checks::InjectionPoint> {
    if intrusive {
        return points;
    }
    points
        .into_iter()
        .filter(|point| point.method == crate::domain::web::ports::HttpMethod::Get)
        .collect()
}

fn describe_fetch_error(error: &FetchError) -> String {
    match error {
        FetchError::Timeout(detail) => format!("timeout ({})", detail),
        FetchError::OutOfScope(url) => format!("redirected out of scope ({})", url),
        other => other.to_string(),
    }
}

mod pipeline;

use pipeline::scan_target;

#[cfg(test)]
#[path = "../run_scan_tests.rs"]
mod tests;
