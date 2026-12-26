use crate::domain::repository::{
    CodeMatch, CommitInfo, FetchError, RepoTree, ScanRepository, SearchOutcome,
};
use async_trait::async_trait;
use rand::prelude::*;
use reqwest::header::HeaderMap;
use reqwest::{Client, StatusCode};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const PER_PAGE: usize = 100;
const MAX_SEARCH_PAGES: usize = 10;
const MAX_ORG_PAGES: usize = 10;
const MAX_FETCH_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RATE_LIMIT_SLEEP_SECS: u64 = 60;
const CORE_REQUESTS_PER_SEC_PER_TOKEN: f64 = 1.2;
/// GitHub Code Search allows 10 req/min/token (~0.166 req/s). Pace at 0.15
/// req/s/token so sweeps do not trip secondary rate limits on every query.
const SEARCH_REQUESTS_PER_SEC_PER_TOKEN: f64 = 0.15;
struct Pacer {
    min_interval: Duration,
    next_allowed: Mutex<Instant>,
}

impl Pacer {
    fn new(tokens: usize, rps_per_token: f64) -> Self {
        let rate = rps_per_token * tokens.max(1) as f64;
        let min_interval = Duration::from_secs_f64(1.0 / rate);
        Self {
            min_interval,
            next_allowed: Mutex::new(Instant::now()),
        }
    }

    async fn acquire(&self) {
        let mut next = self.next_allowed.lock().await;
        let now = Instant::now();
        if *next > now {
            tokio::time::sleep(*next - now).await;
        }
        *next = Instant::now() + self.min_interval;
    }
}

pub struct GithubApi {
    client: Client,
    tokens: Vec<String>,
    dead_tokens: Vec<AtomicBool>,
    user_agents: Vec<String>,
    token_cursor: AtomicUsize,
    pacer: Pacer,
    search_pacer: Pacer,
}

impl GithubApi {
    pub fn new(tokens: Vec<String>) -> Self {
        let uas = vec![
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        ];

        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("failed to build HTTP client");

        let dead_tokens = (0..tokens.len()).map(|_| AtomicBool::new(false)).collect();

        let pacer = Pacer::new(tokens.len(), CORE_REQUESTS_PER_SEC_PER_TOKEN);
        let search_pacer = Pacer::new(tokens.len(), SEARCH_REQUESTS_PER_SEC_PER_TOKEN);

        Self {
            client,
            tokens,
            dead_tokens,
            user_agents: uas.into_iter().map(String::from).collect(),
            token_cursor: AtomicUsize::new(0),
            pacer,
            search_pacer,
        }
    }

    fn random_ua(&self) -> &str {
        self.user_agents
            .choose(&mut rand::rng())
            .map(|s| s.as_str())
            .unwrap_or("creed/0.1")
    }

    async fn get_with_rotation(
        &self,
        url: &str,
        accept: &str,
    ) -> Result<reqwest::Response, FetchError> {
        self.get_with_pacer(url, accept, &self.pacer).await
    }

    async fn get_search_with_rotation(
        &self,
        url: &str,
        accept: &str,
    ) -> Result<reqwest::Response, FetchError> {
        self.get_with_pacer(url, accept, &self.search_pacer).await
    }

    async fn get_with_pacer(
        &self,
        url: &str,
        accept: &str,
        pacer: &Pacer,
    ) -> Result<reqwest::Response, FetchError> {
        let total = self.tokens.len();
        if total == 0 {
            return Err(FetchError::NoTokens);
        }

        pacer.acquire().await;
        let start_idx = self.token_cursor.fetch_add(1, Ordering::Relaxed) % total;
        let mut last_err: Option<FetchError> = None;
        let mut saw_alive = false;

        for offset in 0..total {
            let idx = (start_idx + offset) % total;
            if self.dead_tokens[idx].load(Ordering::Relaxed) {
                continue;
            }
            saw_alive = true;

            let ua = self.random_ua();
            let token = self.tokens[idx].as_str();

            let res = match self
                .client
                .get(url)
                .header("User-Agent", ua)
                .header("Accept", accept)
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("Authorization", format!("Bearer {}", token))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(FetchError::Network(e.to_string()));
                    continue;
                }
            };

            let status = res.status();
            if status == StatusCode::UNAUTHORIZED {
                if !self.dead_tokens[idx].swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "[!] GitHub token #{} returned HTTP 401 (invalid/expired) — disabled for this session.",
                        idx + 1
                    );
                }
                last_err = Some(FetchError::Unauthorized);
                continue;
            }

            if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
                let retry_after = parse_retry_after(res.headers());
                let remaining = res
                    .headers()
                    .get("x-ratelimit-remaining")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let reset = res
                    .headers()
                    .get("x-ratelimit-reset")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());

                let mut is_rate_limit =
                    status == StatusCode::TOO_MANY_REQUESTS || remaining.as_deref() == Some("0");

                if !is_rate_limit {
                    let body = res.text().await.unwrap_or_default();
                    let lower = body.to_lowercase();
                    is_rate_limit = lower.contains("rate limit") || lower.contains("abuse");
                    if !is_rate_limit {
                        return Err(FetchError::Http {
                            status: 403,
                            body: body_snippet(&body),
                        });
                    }
                }

                let now = unix_now();
                let true_wait = retry_after.or_else(|| reset.and_then(|r| r.checked_sub(now)));
                let wait = match true_wait {
                    Some(w) if w <= MAX_RATE_LIMIT_SLEEP_SECS => w,
                    _ => 0,
                };
                if wait > 0 {
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                last_err = Some(FetchError::RateLimited {
                    retry_after,
                    detail: format!(
                        "HTTP {} on token #{}, retry-after: {}",
                        status.as_u16(),
                        idx + 1,
                        retry_after
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "unknown".to_string())
                    ),
                });
                continue;
            }

            if !status.is_success() {
                let body = res.text().await.unwrap_or_default();
                return Err(FetchError::Http {
                    status: status.as_u16(),
                    body: body_snippet(&body),
                });
            }

            return Ok(res);
        }

        if !saw_alive {
            Err(FetchError::Unauthorized)
        } else {
            Err(last_err.unwrap_or(FetchError::Unauthorized))
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
}

fn body_snippet(body: &str) -> String {
    body.replace(['\r', '\n'], " ").chars().take(200).collect()
}

struct SearchPageMeta {
    count: usize,
    total_count: usize,
    incomplete: bool,
}

fn collect_search_page(
    json: &serde_json::Value,
    seen: &mut HashSet<String>,
    results: &mut Vec<CodeMatch>,
) -> SearchPageMeta {
    let items = json["items"].as_array().cloned().unwrap_or_default();
    let count = items.len();
    let total_count = json["total_count"].as_u64().unwrap_or(0) as usize;
    let incomplete = json["incomplete_results"].as_bool().unwrap_or(false);

    for item in items {
        let repo_full_name = item["repository"]["full_name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let file_path = item["path"].as_str().unwrap_or_default().to_string();
        let file_sha = item["sha"].as_str().unwrap_or_default().to_string();
        let api_url = item["url"].as_str().unwrap_or_default().to_string();
        let html_url = item["html_url"].as_str().unwrap_or_default().to_string();

        if repo_full_name.is_empty() || api_url.is_empty() {
            continue;
        }
        let dedup_key = if file_path.is_empty() {
            api_url.clone()
        } else {
            format!("{}:{}", repo_full_name, file_path)
        };

        if seen.insert(dedup_key) {
            results.push(CodeMatch {
                repo_full_name,
                file_path,
                file_sha,
                api_url,
                html_url,
            });
        }
    }

    SearchPageMeta {
        count,
        total_count,
        incomplete,
    }
}

#[async_trait]
impl ScanRepository for GithubApi {
    fn concurrency_hint(&self) -> usize {
        (2 * self.tokens.len().max(1)).clamp(2, 16)
    }

    async fn search_github(
        &self,
        query: &str,
        max_pages: usize,
    ) -> Result<SearchOutcome, FetchError> {
        let encoded_query = urlencoding::encode(query);
        let pages_requested = max_pages.clamp(1, MAX_SEARCH_PAGES);
        let mut outcome = SearchOutcome {
            pages_requested,
            ..Default::default()
        };
        let mut seen = HashSet::new();

        for page in 1..=pages_requested {
            let url = format!(
                "https://api.github.com/search/code?q={}&per_page={}&page={}",
                encoded_query, PER_PAGE, page
            );

            let res = match self
                .get_search_with_rotation(&url, "application/vnd.github+json")
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if page == 1 && outcome.items.is_empty() {
                        return Err(e);
                    }
                    outcome.errors.push(e);
                    break;
                }
            };

            let json: serde_json::Value = match res.json().await {
                Ok(json) => json,
                Err(e) => {
                    let err = FetchError::Parse(e.to_string());
                    if page == 1 && outcome.items.is_empty() {
                        return Err(err);
                    }
                    outcome.errors.push(err);
                    break;
                }
            };

            let meta = collect_search_page(&json, &mut seen, &mut outcome.items);
            outcome.pages_completed += 1;
            outcome.total_count = outcome.total_count.max(meta.total_count);
            outcome.incomplete_results |= meta.incomplete;

            if meta.count < PER_PAGE {
                break;
            }

            if page < pages_requested {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }

        Ok(outcome)
    }

    async fn fetch_org_repos(&self, org_or_user: &str) -> Result<Vec<String>, FetchError> {
        let encoded = urlencoding::encode(org_or_user.trim());
        let mut is_user = false;
        let mut repos = Vec::new();
        let mut seen = HashSet::new();

        for page in 1..=MAX_ORG_PAGES {
            let url = if is_user {
                format!(
                    "https://api.github.com/users/{}/repos?per_page=100&sort=updated&type=owner&page={}",
                    encoded, page
                )
            } else {
                format!(
                    "https://api.github.com/orgs/{}/repos?per_page=100&sort=updated&type=public&page={}",
                    encoded, page
                )
            };

            let res = match self
                .get_with_rotation(&url, "application/vnd.github+json")
                .await
            {
                Ok(r) => r,
                Err(FetchError::Http { status: 404, .. }) if page == 1 && !is_user => {
                    is_user = true;
                    let user_url = format!(
                        "https://api.github.com/users/{}/repos?per_page=100&sort=updated&type=owner&page=1",
                        encoded
                    );
                    self.get_with_rotation(&user_url, "application/vnd.github+json")
                        .await?
                }
                Err(_e) if page > 1 && !repos.is_empty() => break,
                Err(e) => return Err(e),
            };

            let json: serde_json::Value = res
                .json()
                .await
                .map_err(|e| FetchError::Parse(e.to_string()))?;
            let items = json.as_array().cloned().unwrap_or_default();
            let count = items.len();
            for r in items {
                if r["archived"].as_bool().unwrap_or(false) {
                    continue;
                }
                if let Some(name) = r["full_name"].as_str()
                    && seen.insert(name.to_string())
                {
                    repos.push(name.to_string());
                }
            }
            if count < PER_PAGE {
                break;
            }
        }

        Ok(repos)
    }

    async fn fetch_repo_tree(&self, repo_full_name: &str) -> Result<RepoTree, FetchError> {
        let url = format!(
            "https://api.github.com/repos/{}/git/trees/HEAD?recursive=1",
            repo_full_name
        );

        let res = self
            .get_with_rotation(&url, "application/vnd.github+json")
            .await?;
        let json: serde_json::Value = res
            .json()
            .await
            .map_err(|e| FetchError::Parse(e.to_string()))?;
        let truncated = json["truncated"].as_bool().unwrap_or(false);
        let tree = json["tree"].as_array().cloned().unwrap_or_default();

        let mut results = Vec::new();
        for entry in tree {
            if entry["type"].as_str() != Some("blob") {
                continue;
            }
            if let Some(size) = entry["size"].as_u64()
                && size > MAX_FETCH_BYTES
            {
                continue;
            }
            let file_path = entry["path"].as_str().unwrap_or_default().to_string();
            let file_sha = entry["sha"].as_str().unwrap_or_default().to_string();
            let api_url = entry["url"].as_str().unwrap_or_default().to_string();

            if file_path.is_empty() || api_url.is_empty() {
                continue;
            }

            let html_url = format!(
                "https://github.com/{}/blob/HEAD/{}",
                repo_full_name, file_path
            );
            results.push(CodeMatch {
                repo_full_name: repo_full_name.to_string(),
                file_path,
                file_sha,
                api_url,
                html_url,
            });
        }

        Ok(RepoTree {
            entries: results,
            truncated,
        })
    }

    async fn fetch_file_content(&self, api_url: &str) -> Result<String, FetchError> {
        // Never send GITHUB_TOKEN to an unexpected host.
        if !api_url.starts_with("https://api.github.com/") {
            return Err(FetchError::Network(format!(
                "refused non-GitHub API URL: {}",
                api_url
            )));
        }
        let res = self
            .get_with_rotation(api_url, "application/vnd.github.raw+json")
            .await?;

        if let Some(len) = res.content_length()
            && len > MAX_FETCH_BYTES
        {
            return Err(FetchError::Oversized {
                kind: "file",
                bytes: len,
            });
        }

        if let Some(ct) = res
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            && ct.to_lowercase().contains("text/html")
        {
            return Err(FetchError::HtmlResponse);
        }

        let bytes = res
            .bytes()
            .await
            .map_err(|e| FetchError::Network(e.to_string()))?;
        if bytes.len() as u64 > MAX_FETCH_BYTES {
            return Err(FetchError::Oversized {
                kind: "file",
                bytes: bytes.len() as u64,
            });
        }

        if bytes.iter().take(1024).any(|&b| b == 0) {
            return Err(FetchError::Binary);
        }

        String::from_utf8(bytes.to_vec()).map_err(|_| FetchError::NonUtf8)
    }

    async fn fetch_recent_commits(
        &self,
        repo_full_name: &str,
        limit: usize,
    ) -> Result<Vec<CommitInfo>, FetchError> {
        let per_page = limit.clamp(1, 100);
        let url = format!(
            "https://api.github.com/repos/{}/commits?per_page={}",
            repo_full_name, per_page
        );

        let res = self
            .get_with_rotation(&url, "application/vnd.github+json")
            .await?;
        let json: serde_json::Value = res
            .json()
            .await
            .map_err(|e| FetchError::Parse(e.to_string()))?;
        let items = json.as_array().cloned().unwrap_or_default();

        let mut commits = Vec::with_capacity(items.len());
        for item in items {
            let sha = item["sha"].as_str().unwrap_or_default().to_string();
            if sha.is_empty() {
                continue;
            }
            let html_url = item["html_url"]
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| format!("https://github.com/{}/commit/{}", repo_full_name, sha));
            commits.push(CommitInfo {
                repo_full_name: repo_full_name.to_string(),
                sha,
                html_url,
            });
        }

        Ok(commits)
    }

    async fn fetch_commit_diff(
        &self,
        repo_full_name: &str,
        sha: &str,
    ) -> Result<String, FetchError> {
        let url = format!(
            "https://api.github.com/repos/{}/commits/{}",
            repo_full_name, sha
        );

        let res = self
            .get_with_rotation(&url, "application/vnd.github.diff")
            .await?;

        if let Some(len) = res.content_length()
            && len > MAX_FETCH_BYTES
        {
            return Err(FetchError::Oversized {
                kind: "diff",
                bytes: len,
            });
        }

        let bytes = res
            .bytes()
            .await
            .map_err(|e| FetchError::Network(e.to_string()))?;
        if bytes.len() as u64 > MAX_FETCH_BYTES {
            return Err(FetchError::Oversized {
                kind: "diff",
                bytes: bytes.len() as u64,
            });
        }

        if bytes.iter().take(1024).any(|&b| b == 0) {
            return Err(FetchError::Binary);
        }

        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page_json(total: u64, incomplete: bool, items: &str) -> serde_json::Value {
        serde_json::from_str(&format!(
            r#"{{"total_count":{},"incomplete_results":{},"items":[{}]}}"#,
            total, incomplete, items
        ))
        .expect("valid fixture json")
    }

    fn item(repo: &str, path: &str, sha: &str) -> String {
        format!(
            r#"{{"repository":{{"full_name":"{}"}},"path":"{}","sha":"{}","url":"https://api.github.com/repos/{}/contents/{}","html_url":"https://github.com/{}/blob/HEAD/{}"}}"#,
            repo, path, sha, repo, path, repo, path
        )
    }

    #[test]
    fn search_page_reports_total_and_incomplete_flags() {
        let json = page_json(250, true, &item("acme/app", ".env", "sha1"));
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        let meta = collect_search_page(&json, &mut seen, &mut results);

        assert_eq!(meta.count, 1);
        assert_eq!(meta.total_count, 250);
        assert!(meta.incomplete);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].repo_full_name, "acme/app");
        assert_eq!(results[0].file_path, ".env");
    }

    #[test]
    fn search_page_dedupes_across_calls_by_repo_and_path() {
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        let first = page_json(2, false, &item("acme/app", ".env", "sha1"));
        let second = page_json(
            2,
            false,
            &format!(
                "{},{}",
                item("acme/app", ".env", "sha1"),
                item("acme/app", "config.json", "sha2")
            ),
        );

        collect_search_page(&first, &mut seen, &mut results);
        let meta = collect_search_page(&second, &mut seen, &mut results);

        assert_eq!(meta.count, 2);
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].file_path, "config.json");
    }

    #[test]
    fn search_page_skips_items_without_repo_or_api_url() {
        let json = page_json(
            2,
            false,
            r#"{"repository":{"full_name":""},"path":".env","sha":"a","url":"https://x","html_url":"https://x"}"#,
        );
        let mut seen = HashSet::new();
        let mut results = Vec::new();
        collect_search_page(&json, &mut seen, &mut results);
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn fetch_file_content_refuses_non_github_hosts() {
        let api = GithubApi::new(vec!["ghp_testtoken".to_string()]);
        let err = api
            .fetch_file_content("https://evil.invalid/steal-token")
            .await
            .expect_err("must reject off-host API URL");
        assert!(matches!(err, FetchError::Network(_)));
    }
}
