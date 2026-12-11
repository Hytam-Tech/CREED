use async_trait::async_trait;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

pub struct PacedTransport {
    inner: Arc<dyn Transport>,
    delay: Duration,
    tracker: Arc<ThrottleTracker>,
}

impl PacedTransport {
    pub fn new(inner: Arc<dyn Transport>, delay: Duration) -> (Self, Arc<ThrottleTracker>) {
        let tracker = Arc::new(ThrottleTracker::default());
        (
            Self {
                inner,
                delay,
                tracker: tracker.clone(),
            },
            tracker,
        )
    }
}

#[async_trait]
impl Transport for PacedTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let mut response = self.inner.fetch(request).await?;
        let mut attempt = 0;
        while is_throttle_response(&response) && attempt < MAX_THROTTLE_RETRIES {
            attempt += 1;
            let base = if self.delay.is_zero() {
                Duration::from_millis(500)
            } else {
                self.delay
            };
            let wait = retry_after(&response)
                .unwrap_or_else(|| base.saturating_mul(2u32.pow(attempt)))
                .min(BACKOFF_CAP);
            tokio::time::sleep(wait).await;
            response = self.inner.fetch(request).await?;
        }
        if is_throttle_response(&response) {
            self.tracker.record(&request.url);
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
}
