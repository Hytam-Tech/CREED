//! Bounded in-memory GET response cache for idempotent path fetches.
//!
//! Only caches pure path GET requests (no query string, no body) whose status
//! is `< 500` and `!= 429` and whose body fits under the entry size cap. Query
//! URLs and mutating methods always bypass the cache so injection, timing, and
//! control probes hit the live target every time.

use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::domain::web::ports::{FetchError, FetchRequest, FetchResponse, HttpMethod, Transport};

const MAX_CACHE_ENTRIES: usize = 512;
const MAX_CACHED_BODY_BYTES: usize = 512 * 1024;

type CacheKey = (String, Vec<(String, String)>);

pub struct CachingTransport {
    inner: Arc<dyn Transport>,
    entries: Mutex<HashMap<CacheKey, FetchResponse>>,
}

impl CachingTransport {
    pub fn new(inner: Arc<dyn Transport>) -> Self {
        Self {
            inner,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn cacheable_key(request: &FetchRequest) -> Option<CacheKey> {
        if request.method != HttpMethod::Get || request.body.is_some() || request.url.contains('?')
        {
            return None;
        }
        let mut headers: Vec<(String, String)> = request
            .headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        headers.sort();
        Some((request.url.clone(), headers))
    }
}

#[async_trait]
impl Transport for CachingTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let Some(key) = Self::cacheable_key(request) else {
            return self.inner.fetch(request).await;
        };
        if let Ok(map) = self.entries.lock()
            && let Some(hit) = map.get(&key)
        {
            return Ok(hit.clone());
        }
        let response = self.inner.fetch(request).await?;
        if response.status < 500
            && response.status != 429
            && response.body.len() <= MAX_CACHED_BODY_BYTES
            && let Ok(mut map) = self.entries.lock()
            && map.len() < MAX_CACHE_ENTRIES
        {
            map.insert(key, response.clone());
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct CountTransport(AtomicUsize);

    #[async_trait]
    impl Transport for CountTransport {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(FetchResponse {
                status: 200,
                final_url: request.url.clone(),
                headers: Vec::new(),
                body: b"ok".to_vec(),
                truncated: false,
                out_of_scope_redirect: None,
                elapsed_ms: 1,
            })
        }
    }

    fn req(url: &str, method: HttpMethod) -> FetchRequest {
        FetchRequest {
            method,
            body: None,
            url: url.to_string(),
            timeout: Duration::from_secs(1),
            max_body: 4096,
            headers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn caches_pure_path_gets_and_bypasses_query_or_post() {
        let counter = Arc::new(CountTransport(AtomicUsize::new(0)));
        let cached = CachingTransport::new(counter.clone());

        cached
            .fetch(&req("https://example.com/.env", HttpMethod::Get))
            .await
            .unwrap();
        cached
            .fetch(&req("https://example.com/.env", HttpMethod::Get))
            .await
            .unwrap();
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            1,
            "second GET must hit cache"
        );

        // Query-string URLs always go live (critical for timing/injection controls).
        cached
            .fetch(&req("https://example.com/search?q=1", HttpMethod::Get))
            .await
            .unwrap();
        cached
            .fetch(&req("https://example.com/search?q=1", HttpMethod::Get))
            .await
            .unwrap();
        assert_eq!(counter.0.load(Ordering::SeqCst), 3);

        // Mutating methods bypass cache.
        cached
            .fetch(&req("https://example.com/api", HttpMethod::Post))
            .await
            .unwrap();
        cached
            .fetch(&req("https://example.com/api", HttpMethod::Post))
            .await
            .unwrap();
        assert_eq!(counter.0.load(Ordering::SeqCst), 5);
    }
}
