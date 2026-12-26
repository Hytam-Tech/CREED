use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::domain::web::ports::{FetchError, FetchRequest, FetchResponse, Transport};

/// Hosts the edge answered with a rate-limit signal during the run. A host that
/// was throttled mid-scan was not fully tested, so it must never be reported
/// clean.
#[derive(Default)]
pub struct ThrottleTracker {
    hosts: Mutex<HashSet<String>>,
}

impl ThrottleTracker {
    fn record(&self, url: &str) {
        if let Some(host) = host_of(url)
            && let Ok(mut hosts) = self.hosts.lock()
        {
            hosts.insert(host);
        }
    }

    pub fn was_throttled(&self, host: &str) -> bool {
        self.hosts
            .lock()
            .map(|hosts| hosts.contains(&host.to_ascii_lowercase()))
            .unwrap_or(false)
    }
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = rest.split('/').next()?;
    Some(
        authority
            .split(':')
            .next()
            .unwrap_or(authority)
            .to_ascii_lowercase(),
    )
}

fn is_throttle_response(response: &FetchResponse) -> bool {
    response.status == 429
        || (response.status == 503
            && response
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("retry-after")))
}

/// A throttled host was given a second chance before it is written off. The
/// scan must not silently under-cover a host the edge merely rate-limited.
const MAX_THROTTLE_RETRIES: u32 = 2;
const BACKOFF_CAP: Duration = Duration::from_secs(10);

/// Honour a server-advertised Retry-After when present; otherwise fall back to
/// the pacing delay so a test or a light scan stays quick.
fn retry_after(response: &FetchResponse) -> Option<Duration> {
    response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| value.trim().parse::<u64>().ok())
        .map(|seconds| Duration::from_secs(seconds).min(BACKOFF_CAP))
}

struct HostPace {
    current_delay: Duration,
    next_allowed: Instant,
    clean_streak: u32,
}

pub struct PacedTransport {
    inner: Arc<dyn Transport>,
    delay: Duration,
    tracker: Arc<ThrottleTracker>,
    hosts: Mutex<HashMap<String, HostPace>>,
}

impl PacedTransport {
    pub fn new(inner: Arc<dyn Transport>, delay: Duration) -> (Self, Arc<ThrottleTracker>) {
        let tracker = Arc::new(ThrottleTracker::default());
        (
            Self {
                inner,
                delay,
                tracker: tracker.clone(),
                hosts: Mutex::new(HashMap::new()),
            },
            tracker,
        )
    }

    fn reserve_wait(&self, host: &str) -> Duration {
        let now = Instant::now();
        let Ok(mut map) = self.hosts.lock() else {
            return self.delay;
        };
        let entry = map.entry(host.to_string()).or_insert_with(|| HostPace {
            current_delay: self.delay,
            next_allowed: now,
            clean_streak: 0,
        });
        let delay = entry.current_delay;
        if delay.is_zero() && entry.next_allowed <= now {
            return Duration::ZERO;
        }
        let target = if entry.next_allowed > now {
            entry.next_allowed
        } else {
            now + delay
        };
        entry.next_allowed = target + delay;
        target.saturating_duration_since(now)
    }

    fn on_throttled(&self, host: &str, hint: Option<Duration>) -> Duration {
        let now = Instant::now();
        let Ok(mut map) = self.hosts.lock() else {
            return hint.unwrap_or(Duration::from_millis(500)).min(BACKOFF_CAP);
        };
        let entry = map.entry(host.to_string()).or_insert_with(|| HostPace {
            current_delay: self.delay,
            next_allowed: now,
            clean_streak: 0,
        });
        entry.clean_streak = 0;
        let base = if entry.current_delay.is_zero() {
            Duration::from_millis(500)
        } else {
            entry.current_delay.saturating_mul(2)
        };
        let next_delay = hint.map_or(base, |h| base.max(h)).min(BACKOFF_CAP);
        entry.current_delay = next_delay;
        entry.next_allowed = now + next_delay;
        next_delay
    }

    fn on_clean(&self, host: &str) {
        let Ok(mut map) = self.hosts.lock() else {
            return;
        };
        if let Some(entry) = map.get_mut(host) {
            entry.clean_streak = entry.clean_streak.saturating_add(1);
            if entry.clean_streak >= 4 && entry.current_delay > self.delay {
                entry.current_delay = (entry.current_delay / 2).max(self.delay);
                entry.clean_streak = 0;
            }
        }
    }

    #[cfg(test)]
    fn host_delay(&self, host: &str) -> Duration {
        self.hosts
            .lock()
            .ok()
            .and_then(|map| map.get(host).map(|entry| entry.current_delay))
            .unwrap_or(self.delay)
    }
}

#[async_trait]
impl Transport for PacedTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let host = host_of(&request.url).unwrap_or_default();
        let initial_wait = self.reserve_wait(&host);
        if !initial_wait.is_zero() {
            tokio::time::sleep(initial_wait).await;
        }
        let mut response = self.inner.fetch(request).await?;
        let mut attempt = 0;
        while is_throttle_response(&response) && attempt < MAX_THROTTLE_RETRIES {
            attempt += 1;
            let wait = self.on_throttled(&host, retry_after(&response));
            tokio::time::sleep(wait).await;
            response = self.inner.fetch(request).await?;
        }
        if is_throttle_response(&response) {
            let _ = self.on_throttled(&host, retry_after(&response));
            self.tracker.record(&request.url);
        } else {
            self.on_clean(&host);
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::ports::HttpMethod;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingTransport {
        calls: AtomicUsize,
        statuses: Vec<u16>,
        headers: Vec<(String, String)>,
    }

    #[async_trait]
    impl Transport for CountingTransport {
        async fn fetch(&self, _request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let status = self
                .statuses
                .get(call)
                .copied()
                .unwrap_or_else(|| *self.statuses.last().unwrap_or(&200));
            Ok(FetchResponse {
                status,
                final_url: String::new(),
                headers: self.headers.clone(),
                body: Vec::new(),
                truncated: false,
                out_of_scope_redirect: None,
                elapsed_ms: 1,
            })
        }
    }

    fn request(url: &str) -> FetchRequest {
        FetchRequest {
            method: HttpMethod::Get,
            body: None,
            url: url.to_string(),
            timeout: Duration::from_secs(1),
            max_body: 1024,
            headers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn paces_and_records_a_throttled_host() {
        let inner = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            statuses: vec![429],
            headers: Vec::new(),
        });
        let (paced, tracker) = PacedTransport::new(inner.clone(), Duration::from_millis(20));
        let start = std::time::Instant::now();
        paced
            .fetch(&request("https://a.example/x"))
            .await
            .expect("fetch");
        let elapsed = start.elapsed();
        // One initial call plus the two bounded retries.
        assert_eq!(inner.calls.load(Ordering::SeqCst), 3);
        assert!(elapsed >= Duration::from_millis(60), "elapsed {elapsed:?}");
        assert!(tracker.was_throttled("a.example"));
    }

    #[tokio::test]
    async fn a_throttle_then_recovery_is_not_recorded() {
        let inner = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            statuses: vec![429, 200],
            headers: Vec::new(),
        });
        let (paced, tracker) = PacedTransport::new(inner.clone(), Duration::from_millis(10));
        let response = paced
            .fetch(&request("https://recover.example/"))
            .await
            .expect("fetch");
        assert_eq!(response.status, 200);
        assert!(!tracker.was_throttled("recover.example"));
    }

    #[tokio::test]
    async fn a_clean_host_is_not_marked_throttled() {
        let inner = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            statuses: vec![200],
            headers: Vec::new(),
        });
        let (paced, tracker) = PacedTransport::new(inner, Duration::ZERO);
        paced
            .fetch(&request("https://ok.example/"))
            .await
            .expect("fetch");
        assert!(!tracker.was_throttled("ok.example"));
    }

    #[tokio::test]
    async fn a_503_with_retry_after_counts_as_throttled() {
        let inner = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            statuses: vec![503],
            headers: vec![("Retry-After".to_string(), "1".to_string())],
        });
        let (paced, tracker) = PacedTransport::new(inner, Duration::ZERO);
        paced
            .fetch(&request("https://busy.example/"))
            .await
            .expect("fetch");
        assert!(tracker.was_throttled("busy.example"));
    }

    #[tokio::test]
    async fn adaptive_pacing_raises_host_delay_on_429_and_decays_after_clean_streak() {
        let inner = Arc::new(CountingTransport {
            calls: AtomicUsize::new(0),
            statuses: vec![429, 200, 200, 200, 200, 200],
            headers: Vec::new(),
        });
        let (paced, tracker) = PacedTransport::new(inner, Duration::from_millis(10));
        paced
            .fetch(&request("https://adapt.example/1"))
            .await
            .expect("first fetch");
        assert!(!tracker.was_throttled("adapt.example"));
        let raised = paced.host_delay("adapt.example");
        assert!(
            raised > Duration::from_millis(10),
            "expected raised delay, got {raised:?}"
        );
        // Three more clean fetches reach the clean streak (4 total) and halve the delay.
        for i in 2..=4 {
            paced
                .fetch(&request(&format!("https://adapt.example/{i}")))
                .await
                .expect("clean fetch");
        }
        assert!(
            paced.host_delay("adapt.example") < raised,
            "expected delay decay after clean streak"
        );
    }
}
