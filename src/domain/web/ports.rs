use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

use super::engagement::Engagement;
use super::finding::Finding;
use super::target::{Host, Target, UrlRecord};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    Io(String),
    Empty,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "source io error: {}", e),
            Self::Empty => write!(f, "source produced no targets"),
        }
    }
}

impl std::error::Error for SourceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    Lookup(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lookup(e) => write!(f, "dns lookup failed: {}", e),
        }
    }
}

impl std::error::Error for ResolveError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    pub host: String,
    pub ip: Option<String>,
    pub cname: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Trace,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "PATCH" => Some(Self::Patch),
            "DELETE" => Some(Self::Delete),
            "OPTIONS" => Some(Self::Options),
            "TRACE" => Some(Self::Trace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub method: HttpMethod,
    pub body: Option<String>,
    pub url: String,
    pub timeout: Duration,
    pub max_body: usize,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub out_of_scope_redirect: Option<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    InvalidUrl(String),
    OutOfScope(String),
    TooManyRedirects,
    Network(String),
    Timeout(String),
    BodyRead(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(e) => write!(f, "invalid url: {}", e),
            Self::OutOfScope(url) => write!(f, "out of scope: {}", url),
            Self::TooManyRedirects => write!(f, "too many redirects"),
            Self::Network(e) => write!(f, "network error: {}", e),
            Self::Timeout(e) => write!(f, "timeout: {}", e),
            Self::BodyRead(e) => write!(f, "body read error: {}", e),
        }
    }
}

impl std::error::Error for FetchError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Sqlite(String),
    Join(String),
    NotFound(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "sqlite error: {}", e),
            Self::Join(e) => write!(f, "store task error: {}", e),
            Self::NotFound(e) => write!(f, "not found: {}", e),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedSecret {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretVerdict {
    Valid(String),
    Invalid(String),
    Unverified(String),
    Retry(String),
}

#[async_trait]
pub trait TargetSource: Send + Sync {
    async fn targets(&self) -> Result<Vec<Target>, SourceError>;
}

#[async_trait]
pub trait HostDiscovery: Send + Sync {
    fn name(&self) -> &'static str;
    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError>;
}

#[async_trait]
pub trait HuntSource: Send + Sync {
    fn name(&self) -> &'static str;
    async fn next_batch(&self, limit: usize) -> Result<Vec<Target>, SourceError>;
}

/// Builds a [`Transport`] scoped to a single discovery host. Hunt scans arbitrary
/// hosts, so each target needs its own scope boundary.
pub trait TransportFactory: Send + Sync {
    fn scoped(&self, host: &str) -> Arc<dyn Transport>;
}

pub trait SkipList: Send + Sync {
    fn contains(&self, host: &str) -> bool;
}

/// A cycle summary pushed to a configured channel (webhook, Telegram). Carries
/// counts only — never a secret value or a full finding body.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Notification {
    pub engagement: String,
    pub kind: String,
    pub body: serde_json::Value,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn notify(&self, notification: &Notification) -> Result<(), String>;
}

#[async_trait]
pub trait PortScanner: Send + Sync {
    async fn open_ports(&self, host: &str, ports: &[u16], timeout: Duration) -> Vec<u16>;
}

#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError>;
    async fn txt(&self, name: &str) -> Result<Vec<String>, ResolveError>;
    /// CNAME chain for `name`. Best effort: empty when absent or unroutable.
    async fn cname(&self, name: &str) -> Result<Vec<String>, ResolveError>;
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError>;
}

#[async_trait]
pub trait FindingsStore: Send + Sync {
    async fn ensure_engagement(&self, engagement: &Engagement) -> Result<(), StoreError>;
    async fn save_host(&self, engagement_id: &str, host: &Host) -> Result<(), StoreError>;
    async fn save_url(&self, engagement_id: &str, url: &UrlRecord) -> Result<(), StoreError>;
    async fn save_finding(&self, finding: &Finding) -> Result<(), StoreError>;
    async fn start_run(&self, engagement_id: &str) -> Result<i64, StoreError>;
    async fn finish_run(&self, run_id: i64, stats_json: &str) -> Result<(), StoreError>;
    async fn load_hosts(&self, engagement_id: &str) -> Result<Vec<Host>, StoreError>;
    async fn load_findings(&self, engagement_id: &str) -> Result<Vec<Finding>, StoreError>;
    async fn load_instances(
        &self,
        engagement_id: &str,
    ) -> Result<Vec<super::finding::FindingInstance>, StoreError>;
    async fn latest_stats(&self, engagement_id: &str) -> Result<Option<String>, StoreError>;
    async fn load_calibration(
        &self,
        engagement_id: &str,
        hostname: &str,
    ) -> Result<Option<super::checks::Calibration>, StoreError>;
    async fn save_calibration(
        &self,
        engagement_id: &str,
        calibration: &super::checks::Calibration,
    ) -> Result<(), StoreError>;
    async fn target_status(
        &self,
        engagement_id: &str,
        hostname: &str,
    ) -> Result<Option<String>, StoreError>;
    /// Every recorded target status for the engagement, so the report can state
    /// per-host coverage (clean/partial/blocked/error) instead of implying that
    /// a blocked host is clean.
    async fn load_target_statuses(
        &self,
        engagement_id: &str,
    ) -> Result<Vec<(String, String)>, StoreError>;
    async fn mark_target(
        &self,
        engagement_id: &str,
        hostname: &str,
        status: &str,
    ) -> Result<(), StoreError>;
    async fn requeue_candidates(
        &self,
        engagement_id: &str,
        cooldown_seconds: i64,
        max_attempts: u32,
    ) -> Result<Vec<String>, StoreError>;
}

pub trait SecretDetector: Send + Sync {
    fn detect(&self, text: &str) -> Vec<DetectedSecret>;
}

#[async_trait]
pub trait SecretVerifier: Send + Sync {
    async fn verify(&self, secret: &DetectedSecret, context: &str) -> SecretVerdict;
}
