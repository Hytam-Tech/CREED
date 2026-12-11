use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::domain::web::ports::{Notification, Notifier};

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(crate::infra::web::source::USER_AGENT)
        .timeout(Duration::from_secs(20))
        .build()
        .expect("notify http client")
}

pub struct WebhookNotifier {
    client: reqwest::Client,
    url: String,
}

impl WebhookNotifier {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            client: client(),
            url: url.into(),
        }
    }
}

#[async_trait]
impl Notifier for WebhookNotifier {
    async fn notify(&self, notification: &Notification) -> Result<(), String> {
        let response = self
            .client
            .post(&self.url)
            .json(notification)
            .send()
            .await
            .map_err(|error| format!("webhook request: {}", error))?;
        if !response.status().is_success() {
            return Err(format!("webhook status {}", response.status()));
        }
        Ok(())
    }
}

pub struct TelegramNotifier {
    client: reqwest::Client,
    endpoint: String,
    chat_id: String,
}

impl TelegramNotifier {
    pub fn new(token: impl Into<String>, chat_id: impl Into<String>) -> Self {
        Self {
            client: client(),
            endpoint: format!("https://api.telegram.org/bot{}/sendMessage", token.into()),
            chat_id: chat_id.into(),
        }
    }
}

#[async_trait]
impl Notifier for TelegramNotifier {
    async fn notify(&self, notification: &Notification) -> Result<(), String> {
        let body = notification.body.to_string();
        let text = format!(
            "[{}] {}\n{}",
            notification.kind, notification.engagement, body
        );
        let response = self
            .client
            .post(&self.endpoint)
            .json(&serde_json::json!({ "chat_id": self.chat_id, "text": text }))
            .send()
            .await
            .map_err(|error| format!("telegram request: {}", error))?;
        if !response.status().is_success() {
            return Err(format!("telegram status {}", response.status()));
        }
        Ok(())
    }
}

pub struct MultiNotifier {
    inner: Vec<Arc<dyn Notifier>>,
}

impl MultiNotifier {
    pub fn new(inner: Vec<Arc<dyn Notifier>>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl Notifier for MultiNotifier {
    async fn notify(&self, notification: &Notification) -> Result<(), String> {
        let mut first_error = None;
        for notifier in &self.inner {
            if let Err(error) = notifier.notify(notification).await
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Drops notifications that arrive faster than `min_interval`, so a burst of
/// cycles cannot spam a channel or trip a provider's rate limit.
pub struct RateLimitedNotifier {
    inner: Arc<dyn Notifier>,
    min_interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl RateLimitedNotifier {
    pub fn new(inner: Arc<dyn Notifier>, min_interval: Duration) -> Self {
        Self {
            inner,
            min_interval,
            last: Mutex::new(None),
        }
    }
}

#[async_trait]
impl Notifier for RateLimitedNotifier {
    async fn notify(&self, notification: &Notification) -> Result<(), String> {
        {
            let mut last = self.last.lock().unwrap();
            let now = Instant::now();
            if let Some(previous) = *last
                && now.duration_since(previous) < self.min_interval
            {
                return Ok(());
            }
            *last = Some(now);
        }
        self.inner.notify(notification).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl Notifier for Counter {
        async fn notify(&self, _notification: &Notification) -> Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    fn notification() -> Notification {
        Notification {
            engagement: "eng".to_string(),
            kind: "cycle".to_string(),
            body: serde_json::json!({"findings": 0}),
        }
    }

    #[tokio::test]
    async fn rate_limit_drops_back_to_back_sends() {
        let counter = Arc::new(Counter(std::sync::atomic::AtomicUsize::new(0)));
        let notifier = RateLimitedNotifier::new(counter.clone(), Duration::from_secs(3600));
        notifier.notify(&notification()).await.expect("first");
        notifier.notify(&notification()).await.expect("second");
        assert_eq!(counter.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn multi_fans_out_to_every_channel() {
        let a = Arc::new(Counter(std::sync::atomic::AtomicUsize::new(0)));
        let b = Arc::new(Counter(std::sync::atomic::AtomicUsize::new(0)));
        let multi = MultiNotifier::new(vec![a.clone(), b.clone()]);
        multi.notify(&notification()).await.expect("notify");
        assert_eq!(a.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(b.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
