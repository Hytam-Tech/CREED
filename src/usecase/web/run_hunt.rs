use futures::StreamExt;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::domain::web::auth::AuthContext;
use crate::domain::web::engagement::Engagement;
use crate::domain::web::hunt::{RequestMeter, normalize_host};
use crate::domain::web::ports::{
    FetchError, FetchRequest, FetchResponse, FindingsStore, HuntSource, Notification, Notifier,
    Resolver, SecretDetector, SecretVerifier, SkipList, StoreError, Transport, TransportFactory,
};
use crate::domain::web::target::{Scheme, Target};
use crate::usecase::web::run_scan::{
    EmptySource, ScanConfig, ScanDeps, ScanStats, scan_one, scan_progress,
};

/// Upper bound on one source's `next_batch`. A network source that ignores its
/// own timeouts must never freeze a whole hunt cycle.
const SOURCE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct HuntDeps {
    pub sources: Vec<Arc<dyn HuntSource>>,
    pub transports: Arc<dyn TransportFactory>,
    pub resolver: Arc<dyn Resolver>,
    pub store: Arc<dyn FindingsStore>,
    pub detector: Arc<dyn SecretDetector>,
    pub verifier: Arc<dyn SecretVerifier>,
    pub skip: Arc<dyn SkipList>,
    pub meter: Arc<RequestMeter>,
    pub notifier: Option<Arc<dyn Notifier>>,
}

pub struct HuntConfig {
    pub engagement: Engagement,
    pub concurrency: usize,
    pub timeout: Duration,
    pub max_body: usize,
    pub verify_secrets: bool,
    pub checks: bool,
    pub verbose: bool,
    pub limit: Option<usize>,
    pub max_requests: Option<usize>,
    pub duration: Option<Duration>,
    pub dry_cycles: usize,
    pub requeue_after: Duration,
    pub max_attempts: u32,
    pub batch: usize,
    pub depth: usize,
    pub max_pages: usize,
    pub seed: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct HuntCycle {
    pub cycle: usize,
    pub new_hosts: usize,
    pub scanned: usize,
    pub findings: usize,
    pub secrets: usize,
    pub exposures: usize,
    pub sources_empty: bool,
    pub dry_streak: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct HuntSummary {
    pub cycles: usize,
    pub scanned: usize,
    pub findings: usize,
    pub secrets: usize,
    pub exposures: usize,
    pub dry_cycles: usize,
    pub stopped_by: String,
    pub notify_errors: Vec<String>,
    pub per_cycle: Vec<HuntCycle>,
}

#[derive(Debug)]
pub enum HuntError {
    Store(StoreError),
}

impl std::fmt::Display for HuntError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for HuntError {}

pub async fn execute(deps: &HuntDeps, config: &HuntConfig) -> Result<HuntSummary, HuntError> {
    deps.store
        .ensure_engagement(&config.engagement)
        .await
        .map_err(HuntError::Store)?;

    let started = Instant::now();
    let mut summary = HuntSummary {
        cycles: 0,
        scanned: 0,
        findings: 0,
        secrets: 0,
        exposures: 0,
        dry_cycles: config.dry_cycles,
        stopped_by: "unknown".to_string(),
        notify_errors: Vec::new(),
        per_cycle: Vec::new(),
    };
    let mut dry_streak = 0usize;
    let mut backoff = SourceBackoff::default();
    let mut warned_wildcard = false;

    loop {
        if let Some(duration) = config.duration
            && started.elapsed() >= duration
        {
            summary.stopped_by = "duration".to_string();
            break;
        }
        if let Some(limit) = config.limit
            && summary.scanned >= limit
        {
            summary.stopped_by = "limit".to_string();
            break;
        }
        if let Some(max) = config.max_requests
            && deps.meter.count() >= max
        {
            summary.stopped_by = "max-requests".to_string();
            break;
        }

        summary.cycles += 1;
        let run_id = deps
            .store
            .start_run(&config.engagement.id)
            .await
            .map_err(HuntError::Store)?;

        let discovery = discover(
            deps,
            config,
            &mut backoff,
            &mut warned_wildcard,
            summary.cycles,
        )
        .await;
        let requeued = deps
            .store
            .requeue_candidates(
                &config.engagement.id,
                config.requeue_after.as_secs() as i64,
                config.max_attempts,
            )
            .await
            .unwrap_or_default();

        let mut seen = HashSet::new();
        let mut candidates: Vec<Target> = Vec::new();
        for host in discovery.hosts.into_iter().chain(requeued) {
            if seen.insert(host.clone()) {
                candidates.push(Target::new(host, Scheme::Https, None));
            }
        }
        if let Some(limit) = config.limit {
            let remaining = limit.saturating_sub(summary.scanned);
            candidates.truncate(remaining);
        }

        let new_hosts = candidates.len();
        let stats = scan_cycle(deps, config, candidates).await;
        summary.scanned += stats.targets;
        summary.findings += stats.findings;
        summary.secrets += stats.secrets;
        summary.exposures += stats.exposures;

        let mut errors = discovery.errors;
        errors.extend(stats.errors.iter().cloned());
        if errors.len() > 20 {
            errors.truncate(20);
        }

        let dry = new_hosts == 0 && stats.findings == 0 && discovery.sources_empty;
        dry_streak = if dry { dry_streak + 1 } else { 0 };

        let cycle = HuntCycle {
            cycle: summary.cycles,
            new_hosts,
            scanned: stats.targets,
            findings: stats.findings,
            secrets: stats.secrets,
            exposures: stats.exposures,
            sources_empty: discovery.sources_empty,
            dry_streak,
            errors,
        };
        let stats_json = serde_json::to_string(&cycle).unwrap_or_else(|_| "{}".to_string());
        deps.store
            .finish_run(run_id, &stats_json)
            .await
            .map_err(HuntError::Store)?;
        summary.per_cycle.push(cycle);

        if let Some(notifier) = &deps.notifier {
            let notification = Notification {
                engagement: config.engagement.id.clone(),
                kind: "hunt-cycle".to_string(),
                body: serde_json::to_value(summary.per_cycle.last())
                    .unwrap_or(serde_json::Value::Null),
            };
            if let Err(error) = notifier.notify(&notification).await {
                summary.notify_errors.push(error);
            }
        }

        if dry_streak >= config.dry_cycles.max(1) {
            summary.stopped_by = "dry".to_string();
            break;
        }
    }

    Ok(summary)
}

struct Discovery {
    hosts: Vec<String>,
    sources_empty: bool,
    errors: Vec<String>,
}

#[derive(Default)]
struct SourceBackoff {
    state: std::collections::HashMap<&'static str, (u32, usize)>,
}

impl SourceBackoff {
    fn skip_until(&self, name: &'static str, cycle: usize) -> bool {
        self.state
            .get(name)
            .map(|(_, resume)| cycle < *resume)
            .unwrap_or(false)
    }

    fn record_failure(&mut self, name: &'static str, cycle: usize) {
        let entry = self.state.entry(name).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        // 1, 2, 4, 8 … cycles, capped so a flaky source always returns.
        let cooldown = (1usize << entry.0.min(4)).min(16);
        entry.1 = cycle + cooldown;
    }

    fn record_success(&mut self, name: &'static str) {
        self.state.remove(name);
    }
}

async fn discover(
    deps: &HuntDeps,
    config: &HuntConfig,
    backoff: &mut SourceBackoff,
    warned_wildcard: &mut bool,
    cycle: usize,
) -> Discovery {
    let mut hosts = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut sources_empty = true;
    let mut errors = Vec::new();

    for source in &deps.sources {
        let name = source.name();
        if backoff.skip_until(name, cycle) {
            continue;
        }
        let batch =
            match tokio::time::timeout(SOURCE_TIMEOUT, source.next_batch(config.batch)).await {
                Err(_) => {
                    errors.push(format!("{}: source timed out", name));
                    backoff.record_failure(name, cycle);
                    continue;
                }
                Ok(Ok(batch)) => batch,
                Ok(Err(error)) => {
                    errors.push(format!("{}: {}", name, error));
                    backoff.record_failure(name, cycle);
                    continue;
                }
            };
        backoff.record_success(name);
        let empty = batch.is_empty();
        if !empty {
            sources_empty = false;
        }
        for target in batch {
            let Some(host) = normalize_host(&target.host) else {
                continue;
            };
            if !*warned_wildcard {
                let base = crate::domain::web::hunt::registrable_domain(&host);
                if let Some(ip) =
                    crate::usecase::web::discover::wildcard_address(deps.resolver.as_ref(), &base)
                        .await
                {
                    errors.push(format!(
                        "wildcard DNS: *.{base} resolves to {ip}; feed hosts may be wildcard records"
                    ));
                    *warned_wildcard = true;
                }
            }
            if deps.skip.contains(&host) {
                continue;
            }
            if !seen.insert(host.clone()) {
                continue;
            }
            match deps.store.target_status(&config.engagement.id, &host).await {
                Ok(Some(_)) => continue,
                Ok(None) => hosts.push(host),
                Err(error) => {
                    errors.push(format!("seen {}: {}", host, error));
                }
            }
        }
    }

    Discovery {
        hosts,
        sources_empty,
        errors,
    }
}

async fn scan_cycle(deps: &HuntDeps, config: &HuntConfig, targets: Vec<Target>) -> ScanStats {
    let progress = scan_progress(targets.len() as u64, config.verbose);
    let outcomes = futures::stream::iter(targets)
        .map(|target| {
            let progress = progress.clone();
            let transport: Arc<dyn Transport> = Arc::new(MeteredTransport {
                inner: deps.transports.scoped(&target.host),
                meter: deps.meter.clone(),
            });
            let scan_deps = ScanDeps {
                source: Arc::new(EmptySource),
                resolver: deps.resolver.clone(),
                transport: transport.clone(),
                store: deps.store.clone(),
                detector: deps.detector.clone(),
                verifier: deps.verifier.clone(),
                port_scan: Arc::new(crate::infra::web::portscan::TcpPortScanner),
                cloud_transport: transport.clone(),
            };
            let scan_config = ScanConfig {
                engagement: config.engagement.clone(),
                concurrency: 1,
                timeout: config.timeout,
                max_body: config.max_body,
                verify_secrets: config.verify_secrets,
                resume: false,
                checks: config.checks,
                verbose: config.verbose,
                depth: config.depth,
                max_pages: config.max_pages,
                max_time: None,
                replay_cookies: false,
                auth_marker: None,
                auth: AuthContext::empty(),
                auth_b: AuthContext::empty(),
                intrusive: false,
                deep: false,
                cloud: false,
                headless: false,
                seed: config.seed,
                throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
                only_checks: Vec::new(),
                exclude_checks: Vec::new(),
                exclude_paths: Vec::new(),
                wordlist: None,
                ports: None,
            };
            async move {
                progress.set_message(target.host.clone());
                let stats = scan_one(&scan_deps, &scan_config, target).await;
                progress.inc(1);
                stats
            }
        })
        .buffer_unordered(config.concurrency.max(1))
        .collect::<Vec<ScanStats>>()
        .await;
    progress.finish_and_clear();

    let mut merged = ScanStats::default();
    for stats in outcomes {
        merged.merge(stats);
    }
    merged
}

/// Counts every HTTP request the scan pipeline makes (root fetch, calibration,
/// probes, JS) so `--max-requests` reflects real outbound traffic, not just the
/// first request per host.
struct MeteredTransport {
    inner: Arc<dyn Transport>,
    meter: Arc<RequestMeter>,
}

#[async_trait::async_trait]
impl Transport for MeteredTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        self.meter.add(1);
        self.inner.fetch(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::engagement::Profile;
    use crate::domain::web::ports::{
        DetectedSecret, ResolveError, ResolvedHost, SecretVerdict, SourceError,
    };
    use crate::domain::web::scope::Scope;
    use crate::infra::web::store::sqlite::SqliteStore;
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[test]
    fn merge_folds_all_counters() {
        let mut base = ScanStats::default();
        base.merge(ScanStats {
            targets: 2,
            fetched: 3,
            findings: 4,
            errors: vec!["e".to_string()],
            ..ScanStats::default()
        });
        assert_eq!(base.targets, 2);
        assert_eq!(base.fetched, 3);
        assert_eq!(base.findings, 4);
        assert_eq!(base.errors.len(), 1);
    }

    struct ScriptedSource {
        batches: Mutex<VecDeque<Vec<Target>>>,
    }

    impl ScriptedSource {
        fn new(batches: Vec<Vec<&str>>) -> Self {
            let batches = batches
                .into_iter()
                .map(|hosts| {
                    hosts
                        .into_iter()
                        .map(|host| Target::new(host.to_string(), Scheme::Https, None))
                        .collect()
                })
                .collect();
            Self {
                batches: Mutex::new(batches),
            }
        }
    }

    #[async_trait]
    impl HuntSource for ScriptedSource {
        fn name(&self) -> &'static str {
            "scripted"
        }

        async fn next_batch(&self, _limit: usize) -> Result<Vec<Target>, SourceError> {
            Ok(self.batches.lock().unwrap().pop_front().unwrap_or_default())
        }
    }

    struct NoSkip;

    impl SkipList for NoSkip {
        fn contains(&self, _host: &str) -> bool {
            false
        }
    }

    struct FakeResolver;

    #[async_trait]
    impl Resolver for FakeResolver {
        async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError> {
            Ok(ResolvedHost {
                host: host.to_string(),
                ip: Some("203.0.113.10".to_string()),
                cname: None,
            })
        }

        async fn txt(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
            Ok(Vec::new())
        }

        async fn cname(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
            Ok(Vec::new())
        }
    }

    struct FakeTransport;

    #[async_trait]
    impl Transport for FakeTransport {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            Ok(FetchResponse {
                status: 200,
                final_url: request.url.clone(),
                headers: Vec::new(),
                body: b"<html><body>ok</body></html>".to_vec(),
                truncated: false,
                out_of_scope_redirect: None,
                elapsed_ms: 1,
            })
        }
    }

    struct FakeFactory;

    impl TransportFactory for FakeFactory {
        fn scoped(&self, _host: &str) -> Arc<dyn Transport> {
            Arc::new(FakeTransport)
        }
    }

    struct NoDetector;

    impl SecretDetector for NoDetector {
        fn detect(&self, _text: &str) -> Vec<DetectedSecret> {
            Vec::new()
        }
    }

    struct NoVerifier;

    #[async_trait]
    impl SecretVerifier for NoVerifier {
        async fn verify(&self, secret: &DetectedSecret, _context: &str) -> SecretVerdict {
            SecretVerdict::Unverified(secret.value.clone())
        }
    }

    fn fixture(
        batches: Vec<Vec<&str>>,
        dry_cycles: usize,
    ) -> (HuntDeps, HuntConfig, Arc<RequestMeter>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("creed.db")).expect("store");
        let engagement = Engagement {
            id: "hunt-test".to_string(),
            client: "test".to_string(),
            profile: Profile::Hunt,
            scope: Scope::allow_all(),
        };
        let meter = Arc::new(RequestMeter::new());
        let deps = HuntDeps {
            sources: vec![Arc::new(ScriptedSource::new(batches))],
            transports: Arc::new(FakeFactory),
            resolver: Arc::new(FakeResolver),
            store: Arc::new(store),
            detector: Arc::new(NoDetector),
            verifier: Arc::new(NoVerifier),
            skip: Arc::new(NoSkip),
            meter: meter.clone(),
            notifier: None,
        };
        let config = HuntConfig {
            engagement,
            concurrency: 4,
            timeout: Duration::from_secs(5),
            max_body: 4096,
            verify_secrets: false,
            checks: false,
            verbose: false,
            limit: None,
            max_requests: None,
            duration: None,
            dry_cycles,
            requeue_after: Duration::from_secs(3600),
            max_attempts: 3,
            batch: 10,
            depth: 0,
            max_pages: 0,
            seed: None,
        };
        (deps, config, meter, dir)
    }

    #[tokio::test]
    async fn scans_batches_then_stops_on_dry_streak() {
        let (deps, config, _meter, _dir) = fixture(
            vec![
                vec!["a.example.com", "b.example.com"],
                vec!["c.example.com"],
            ],
            1,
        );
        let summary = execute(&deps, &config).await.expect("hunt");

        assert_eq!(summary.stopped_by, "dry");
        assert_eq!(summary.cycles, 3);
        assert_eq!(summary.scanned, 3);
        assert_eq!(summary.per_cycle[0].new_hosts, 2);
        assert_eq!(summary.per_cycle[1].new_hosts, 1);
        assert_eq!(summary.per_cycle[2].dry_streak, 1);
    }

    #[tokio::test]
    async fn stops_at_limit_without_finishing_the_batch() {
        let (deps, mut config, _meter, _dir) = fixture(
            vec![vec![
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com",
                "e.example.com",
            ]],
            5,
        );
        config.limit = Some(2);
        let summary = execute(&deps, &config).await.expect("hunt");

        assert_eq!(summary.stopped_by, "limit");
        assert_eq!(summary.scanned, 2);
    }

    #[tokio::test]
    async fn stops_when_the_request_budget_is_spent() {
        let (deps, mut config, meter, _dir) = fixture(
            vec![
                vec!["a.example.com", "b.example.com"],
                vec!["c.example.com", "d.example.com"],
            ],
            5,
        );
        config.max_requests = Some(4);
        let summary = execute(&deps, &config).await.expect("hunt");

        assert_eq!(summary.stopped_by, "max-requests");
        assert_eq!(meter.count(), 4);
        assert_eq!(summary.scanned, 4);
    }

    #[tokio::test]
    async fn never_marks_a_host_twice_across_cycles() {
        let (deps, config, _meter, _dir) = fixture(
            vec![
                vec!["a.example.com"],
                vec!["a.example.com", "b.example.com"],
            ],
            1,
        );
        let summary = execute(&deps, &config).await.expect("hunt");

        assert_eq!(summary.per_cycle[0].new_hosts, 1);
        assert_eq!(summary.per_cycle[1].new_hosts, 1);
        assert_eq!(summary.scanned, 2);
    }

    #[test]
    fn source_backoff_doubles_to_a_cap() {
        let mut backoff = SourceBackoff::default();
        backoff.record_failure("flaky", 1);
        assert!(backoff.skip_until("flaky", 2));
        assert!(!backoff.skip_until("flaky", 3));

        backoff.record_failure("flaky", 3);
        assert!(backoff.skip_until("flaky", 6));
        assert!(!backoff.skip_until("flaky", 7));

        for cycle in 7..12 {
            backoff.record_failure("flaky", cycle);
        }
        let (_, resume) = backoff.state["flaky"];
        assert!(resume <= 12 + 16);

        backoff.record_success("flaky");
        assert!(!backoff.skip_until("flaky", 100));
    }
}
