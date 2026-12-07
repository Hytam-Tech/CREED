use async_trait::async_trait;
use std::fmt;

#[derive(Debug, Clone)]
pub struct CodeMatch {
    pub repo_full_name: String,
    pub file_path: String,
    pub file_sha: String,
    pub api_url: String,
    pub html_url: String,
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub repo_full_name: String,
    pub sha: String,
    pub html_url: String,
}

#[derive(Debug, Clone)]
pub struct RepoTree {
    pub entries: Vec<CodeMatch>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SearchOutcome {
    pub items: Vec<CodeMatch>,
    pub pages_requested: usize,
    pub pages_completed: usize,
    pub total_count: usize,
    pub incomplete_results: bool,
    pub errors: Vec<FetchError>,
}

impl SearchOutcome {
    pub fn is_partial(&self) -> bool {
        !self.errors.is_empty() || self.incomplete_results
    }
    pub fn is_truncated(&self) -> bool {
        self.total_count > self.items.len() && self.pages_completed == self.pages_requested
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    NoTokens,
    Unauthorized,
    Network(String),
    RateLimited {
        retry_after: Option<u64>,
        detail: String,
    },
    Http {
        status: u16,
        body: String,
    },
    Parse(String),
    Oversized {
        kind: &'static str,
        bytes: u64,
    },
    Binary,
    NonUtf8,
    HtmlResponse,
}

impl FetchError {
    pub fn is_permanent_skip(&self) -> bool {
        match self {
            FetchError::Oversized { .. } | FetchError::Binary | FetchError::NonUtf8 => true,
            FetchError::Http { status, .. } => matches!(status, 404 | 422),
            _ => false,
        }
    }

    pub fn category(&self) -> String {
        match self {
            FetchError::NoTokens | FetchError::Unauthorized => "Auth".to_string(),
            FetchError::Network(_) => "Network/Timeout".to_string(),
            FetchError::RateLimited { .. } => "RateLimit(403/429)".to_string(),
            FetchError::Http { status: 422, .. } => "DiffTooLarge(422)".to_string(),
            FetchError::Http { status: 404, .. } => "NotFound(404)".to_string(),
            FetchError::Http { status: 401, .. } => "Unauthorized(401)".to_string(),
            FetchError::Http { status: 403, .. } => "Forbidden(403)".to_string(),
            FetchError::Http { status, .. } => format!("Http({})", status),
            FetchError::Parse(_) => "ParseError".to_string(),
            FetchError::Oversized { .. } => "Oversized".to_string(),
            FetchError::Binary | FetchError::NonUtf8 => "Binary/NonUTF8".to_string(),
            FetchError::HtmlResponse => "HtmlResponse".to_string(),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::NoTokens => write!(f, "No GitHub tokens configured"),
            FetchError::Unauthorized => write!(f, "All GitHub tokens are invalid/disabled"),
            FetchError::Network(e) => write!(f, "Network error: {}", e),
            FetchError::RateLimited { detail, .. } => write!(f, "Rate limit hit ({})", detail),
            FetchError::Http { status, body } => write!(f, "GitHub HTTP {}: {}", status, body),
            FetchError::Parse(e) => write!(f, "Parse error: {}", e),
            FetchError::Oversized { kind, bytes } => {
                write!(f, "Skipped oversized {} ({} bytes)", kind, bytes)
            }
            FetchError::Binary => write!(f, "Skipped binary content"),
            FetchError::NonUtf8 => write!(f, "Skipped non-UTF8 content"),
            FetchError::HtmlResponse => write!(f, "Rejected HTML response body"),
        }
    }
}

impl std::error::Error for FetchError {}

#[async_trait]
pub trait ScanRepository {
    async fn search_github(
        &self,
        query: &str,
        max_pages: usize,
    ) -> Result<SearchOutcome, FetchError>;
    async fn fetch_org_repos(&self, org_or_user: &str) -> Result<Vec<String>, FetchError>;
    async fn fetch_repo_tree(&self, repo_full_name: &str) -> Result<RepoTree, FetchError>;
    async fn fetch_file_content(&self, api_url: &str) -> Result<String, FetchError>;
    async fn fetch_recent_commits(
        &self,
        repo_full_name: &str,
        limit: usize,
    ) -> Result<Vec<CommitInfo>, FetchError>;
    async fn fetch_commit_diff(
        &self,
        repo_full_name: &str,
        sha: &str,
    ) -> Result<String, FetchError>;

    fn concurrency_hint(&self) -> usize {
        6
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_permanent_and_retryable_errors() {
        assert!(
            FetchError::Oversized {
                kind: "diff",
                bytes: 3_000_000
            }
            .is_permanent_skip()
        );
        assert!(
            FetchError::Http {
                status: 422,
                body: "too large".into()
            }
            .is_permanent_skip()
        );
        assert!(!FetchError::Network("timeout".into()).is_permanent_skip());
        assert!(
            !FetchError::RateLimited {
                retry_after: Some(30),
                detail: "secondary".into()
            }
            .is_permanent_skip()
        );
    }

    #[test]
    fn flags_partial_search_when_pages_fail_or_github_reports_incomplete() {
        let clean = SearchOutcome {
            pages_requested: 2,
            pages_completed: 2,
            total_count: 1,
            items: vec![sample_match()],
            ..Default::default()
        };
        assert!(!clean.is_partial());
        assert!(!clean.is_truncated());

        let failed_page = SearchOutcome {
            errors: vec![FetchError::Network("timeout".into())],
            ..clean.clone()
        };
        assert!(failed_page.is_partial());

        let incomplete = SearchOutcome {
            incomplete_results: true,
            ..clean.clone()
        };
        assert!(incomplete.is_partial());
    }

    #[test]
    fn flags_truncation_only_when_the_page_cap_was_reached() {
        let capped = SearchOutcome {
            pages_requested: 1,
            pages_completed: 1,
            total_count: 250,
            items: vec![sample_match()],
            ..Default::default()
        };
        assert!(capped.is_truncated());

        let fully_paged = SearchOutcome {
            pages_requested: 3,
            pages_completed: 3,
            total_count: 250,
            items: vec![sample_match(); 250],
            ..Default::default()
        };
        assert!(!fully_paged.is_truncated());

        let interrupted = SearchOutcome {
            pages_requested: 3,
            pages_completed: 1,
            total_count: 250,
            items: vec![sample_match()],
            errors: vec![FetchError::Network("reset".into())],
            ..Default::default()
        };
        assert!(!interrupted.is_truncated());
        assert!(interrupted.is_partial());
    }

    fn sample_match() -> CodeMatch {
        CodeMatch {
            repo_full_name: "acme/app".into(),
            file_path: ".env".into(),
            file_sha: "abc".into(),
            api_url: "https://api.github.com/repos/acme/app/contents/.env".into(),
            html_url: "https://github.com/acme/app/blob/HEAD/.env".into(),
        }
    }

    #[test]
    fn categorizes_http_and_rate_limit_errors() {
        assert_eq!(
            FetchError::Http {
                status: 422,
                body: String::new()
            }
            .category(),
            "DiffTooLarge(422)"
        );
        assert_eq!(
            FetchError::RateLimited {
                retry_after: None,
                detail: String::new()
            }
            .category(),
            "RateLimit(403/429)"
        );
        assert_eq!(FetchError::Binary.category(), "Binary/NonUTF8");
    }
}
