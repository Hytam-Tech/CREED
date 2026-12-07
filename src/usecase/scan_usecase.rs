use crate::domain::repository::{CodeMatch, CommitInfo, FetchError, RepoTree, ScanRepository};
use crate::infra::regex_parser::RegexParser;
use crate::infra::verifier::{CredentialVerifier, VerificationStatus, VerifyContext};
use colored::*;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};

const VERIFY_CONCURRENCY: usize = 8;
const MAX_SEARCH_PAGES: usize = 10;
const GITHUB_RESULT_CAP: usize = 1_000;
const MAX_REPO_FILES: usize = 300;
const MAX_EXPANDED_PER_REPO: usize = 15;
const MAX_CACHE_ENTRIES: usize = 50_000;
const MAX_SESSION_SET: usize = 100_000;
const CACHE_FILE: &str = ".creed_cache.txt";
const CACHE_HEADER: &str = "creed-cache-v2";
const FULL_HISTORY_CHUNK_BYTES: usize = 1024 * 1024;
const FULL_HISTORY_OVERLAP_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone)]
pub struct ValidFinding {
    pub cred_type: String,
    pub value: String,
    pub source: String,
    pub url: String,
    pub detail: String,
}

#[derive(Default, Debug, Clone)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub commits_scanned: usize,
    pub fetch_errors: usize,
    pub skipped_cached: usize,
    pub skipped_ignored: usize,
    pub expanded_files: usize,
    pub valid: usize,
    pub unverified: usize,
    pub invalid: usize,
    pub duplicates_skipped: usize,
    pub retried: usize,
    pub tree_truncated: usize,
    pub fatal_errors: usize,
    pub search_results_total: usize,
    pub search_results_returned: usize,
    pub search_pages: usize,
    pub search_partial: usize,
    pub coverage_violations: usize,
}

impl ScanStats {
    pub fn merge(&mut self, other: &ScanStats) {
        self.files_scanned += other.files_scanned;
        self.commits_scanned += other.commits_scanned;
        self.fetch_errors += other.fetch_errors;
        self.skipped_cached += other.skipped_cached;
        self.skipped_ignored += other.skipped_ignored;
        self.expanded_files += other.expanded_files;
        self.valid += other.valid;
        self.unverified += other.unverified;
        self.invalid += other.invalid;
        self.duplicates_skipped += other.duplicates_skipped;
        self.retried += other.retried;
        self.tree_truncated += other.tree_truncated;
        self.fatal_errors += other.fatal_errors;
        self.search_results_total += other.search_results_total;
        self.search_results_returned += other.search_results_returned;
        self.search_pages += other.search_pages;
        self.search_partial += other.search_partial;
        self.coverage_violations += other.coverage_violations;
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct CredOutcome {
    retry: bool,
    suppressed: bool,
}

impl CredOutcome {
    fn merge(&mut self, other: CredOutcome) {
        self.retry |= other.retry;
        self.suppressed |= other.suppressed;
    }

    fn cacheable(&self) -> bool {
        !self.retry && !self.suppressed
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct ProcCounts {
    valid: usize,
    unverified: usize,
    invalid: usize,
    retried: usize,
    duplicates_skipped: usize,
    write_errors: usize,
}

impl ProcCounts {
    fn merge(&mut self, other: ProcCounts) {
        self.valid += other.valid;
        self.unverified += other.unverified;
        self.invalid += other.invalid;
        self.retried += other.retried;
        self.duplicates_skipped += other.duplicates_skipped;
        self.write_errors += other.write_errors;
    }

    fn apply(&self, stats: &mut ScanStats) {
        stats.valid += self.valid;
        stats.unverified += self.unverified;
        stats.invalid += self.invalid;
        stats.retried += self.retried;
        stats.duplicates_skipped += self.duplicates_skipped;
        stats.fatal_errors += self.write_errors;
    }
}

type ProcessedFile = (CodeMatch, Result<(CredOutcome, ProcCounts), FetchError>);
type ProcessedCommit = (CommitInfo, Result<(CredOutcome, ProcCounts), FetchError>);

pub struct ScanUseCase {
    repo: Arc<dyn ScanRepository + Send + Sync>,
    parser: RegexParser,
    verifier: CredentialVerifier,
    sha_cache: Mutex<HashSet<String>>,
    seen_creds: Mutex<HashSet<(String, String)>>,
    valid_findings: Mutex<Vec<ValidFinding>>,
    expanded_repos: Mutex<HashSet<String>>,
    history_repos: Mutex<HashSet<String>>,
    output_lock: Mutex<()>,
    verify_gate: Semaphore,
    fetch_concurrency: usize,
}

impl ScanUseCase {
    pub fn new(repo: Arc<dyn ScanRepository + Send + Sync>) -> Self {
        let fetch_concurrency = repo.concurrency_hint();
        Self {
            repo,
            parser: RegexParser::new(),
            verifier: CredentialVerifier::new(),
            sha_cache: Mutex::new(load_sha_cache(CACHE_FILE)),
            seen_creds: Mutex::new(HashSet::new()),
            valid_findings: Mutex::new(Vec::new()),
            expanded_repos: Mutex::new(HashSet::new()),
            history_repos: Mutex::new(HashSet::new()),
            output_lock: Mutex::new(()),
            verify_gate: Semaphore::new(VERIFY_CONCURRENCY),
            fetch_concurrency,
        }
    }

    pub async fn print_valid_summary(&self) {
        let findings = self.valid_findings.lock().await;
        println!(
            "\n{}",
            "========================================".bright_green()
        );
        if findings.is_empty() {
            println!(
                "{}",
                "[*] VALID CREDENTIALS THIS SESSION: 0"
                    .bright_black()
                    .bold()
            );
        } else {
            println!(
                "{}",
                format!(
                    "[+] VALID CREDENTIALS THIS SESSION: {} (saved to valid_creds.txt)",
                    findings.len()
                )
                .bright_green()
                .bold()
            );
            for (i, f) in findings.iter().enumerate() {
                println!(
                    "  {}. [{}] {} | {} | {} ({})",
                    i + 1,
                    f.cred_type.bright_white().bold(),
                    f.value.bright_green(),
                    f.source.cyan(),
                    f.url.bright_black(),
                    f.detail
                );
            }
        }
        println!(
            "{}",
            "========================================".bright_green()
        );
    }

    pub async fn execute_org(
        &self,
        org_or_user: &str,
        strict: bool,
        history_limit: usize,
        full_history: bool,
    ) -> ScanStats {
        let started = Instant::now();
        let mut total = ScanStats::default();

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} {msg}")
                .expect("valid spinner template"),
        );
        pb.set_message(format!(
            "Listing public repositories for {}...",
            org_or_user
        ));
        pb.enable_steady_tick(std::time::Duration::from_millis(100));

        let repos = match self.repo.fetch_org_repos(org_or_user).await {
            Ok(list) => {
                pb.finish_and_clear();
                println!(
                    "{} Found {} active public repository(ies) for {}.",
                    "[OK]".green().bold(),
                    list.len(),
                    org_or_user
                );
                list
            }
            Err(e) => {
                pb.finish_and_clear();
                eprintln!(
                    "{} Failed to list repos for {}: {}",
                    "[FAIL]".red().bold(),
                    org_or_user,
                    e
                );
                total.fatal_errors += 1;
                print_summary(&total, started);
                return total;
            }
        };

        let count = repos.len();
        for (idx, repo_name) in repos.into_iter().enumerate() {
            println!(
                "\n{}",
                format!("[>] [{}/{}] Repo: {}", idx + 1, count, repo_name)
                    .bright_magenta()
                    .bold()
            );
            let stats = if full_history {
                self.execute_repo_full_history(&repo_name, strict).await
            } else {
                self.execute_repo(&repo_name, strict, history_limit).await
            };
            total.merge(&stats);
        }

        println!(
            "\n{}",
            format!(
                "[+] Org/User Audit Complete ({:.1}s) | {} repo(s) | scanned {} file(s), {} commit(s) | VALID: {} | UNVERIFIED: {} | INVALID: {} | RETRY: {}",
                started.elapsed().as_secs_f64(),
                count,
                total.files_scanned,
                total.commits_scanned,
                total.valid,
                total.unverified,
                total.invalid,
                total.retried
            )
            .bright_green()
            .bold()
        );
        total
    }

    pub async fn execute(
        &self,
        query: &str,
        max_pages: usize,
        strict: bool,
        strict_coverage: bool,
        history_limit: usize,
        expand_trees: bool,
    ) -> ScanStats {
        let started = Instant::now();
        let mut stats = ScanStats::default();

        if let Err(e) = fs::create_dir_all("loot") {
            eprintln!("{} Failed to create loot/: {}", "[!]".red().bold(), e);
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return stats;
        }

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} {msg}")
                .expect("valid spinner template"),
        );
        pb.set_message("Querying GitHub Code Search API...".to_string());
        pb.enable_steady_tick(std::time::Duration::from_millis(100));

        let outcome = match self.repo.search_github(query, max_pages).await {
            Ok(outcome) => {
                pb.finish_and_clear();
                outcome
            }
            Err(e) => {
                pb.finish_and_clear();
                eprintln!("{} GitHub Search failed: {}", "[FAIL]".red().bold(), e);
                stats.fatal_errors += 1;
                print_summary(&stats, started);
                return stats;
            }
        };

        stats.search_results_total += outcome.total_count;
        stats.search_results_returned += outcome.items.len();
        stats.search_pages += outcome.pages_completed;

        let mut search_errors: HashMap<String, usize> = HashMap::new();
        for err in &outcome.errors {
            record_fetch_error(&mut stats, &mut search_errors, err);
        }
        let partial = outcome.is_partial();
        let truncated = outcome.is_truncated();
        if partial {
            stats.search_partial += 1;
        }

        let broad_pool = outcome.total_count > GITHUB_RESULT_CAP;
        if broad_pool && (expand_trees || history_limit > 0) {
            eprintln!(
                "{} Broad result pool ({} matches, cap {}): skipping tree expansion and history deep-dive to protect quota. Target a repo/org or use a filename-scoped query for a full-coverage audit.",
                "[!]".yellow().bold(),
                outcome.total_count,
                GITHUB_RESULT_CAP
            );
        }
        let expand_trees = expand_trees && !broad_pool;
        let history_limit = if broad_pool { 0 } else { history_limit };

        println!(
            "{} Found {} matching file(s) — {} of {} result(s), {} page(s) completed.",
            "[OK]".green().bold(),
            outcome.items.len(),
            outcome.items.len(),
            outcome.total_count,
            outcome.pages_completed
        );
        if outcome.incomplete_results {
            eprintln!(
                "{} GitHub flagged incomplete_results=true for this query; the result set is partial.",
                "[!]".yellow().bold()
            );
        }
        print_error_breakdown("Search page error breakdown", &search_errors);
        if truncated {
            if outcome.pages_requested >= MAX_SEARCH_PAGES {
                eprintln!(
                    "{} GitHub result cap reached: {} of {} result(s) fetched. The API returns at most {} results per query; narrow the query for full coverage.",
                    "[!]".yellow().bold(),
                    outcome.items.len(),
                    outcome.total_count,
                    GITHUB_RESULT_CAP
                );
            } else {
                eprintln!(
                    "{} Page cap reached: {} of {} result(s) fetched. Raise the page argument (max {}) for full coverage.",
                    "[!]".yellow().bold(),
                    outcome.items.len(),
                    outcome.total_count,
                    MAX_SEARCH_PAGES
                );
            }
        }
        if strict_coverage && (partial || truncated) {
            stats.coverage_violations += 1;
            eprintln!(
                "{} --strict-coverage: query '{}' did not complete a full result set.",
                "[!]".red().bold(),
                query
            );
        }

        let mut matches = outcome.items;
        if matches.is_empty() {
            println!("{}", "[!] No matching files returned.".yellow());
            print_summary(&stats, started);
            return stats;
        }

        let unique_repos: Vec<String> = {
            let mut set = HashSet::new();
            matches
                .iter()
                .filter_map(|m| {
                    if set.insert(m.repo_full_name.clone()) {
                        Some(m.repo_full_name.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };

        let repos_to_expand: Vec<String> = if expand_trees {
            let expanded = self.expanded_repos.lock().await;
            unique_repos
                .iter()
                .filter(|repo_name| !expanded.contains(*repo_name))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        if !repos_to_expand.is_empty() {
            let total_repos = repos_to_expand.len() as u64;
            let pb = make_progress_bar(total_repos, "Expanding repo trees");
            let repo_ref = Arc::clone(&self.repo);
            let pb_ref = pb.clone();
            let trees: Vec<(String, Result<RepoTree, FetchError>)> = stream::iter(repos_to_expand)
                .map(|repo_name| {
                    let repo = Arc::clone(&repo_ref);
                    let bar = pb_ref.clone();
                    async move {
                        let res = repo.fetch_repo_tree(&repo_name).await;
                        bar.inc(1);
                        (repo_name, res)
                    }
                })
                .buffer_unordered(self.fetch_concurrency)
                .collect()
                .await;
            pb.finish_and_clear();

            let mut error_reasons: HashMap<String, usize> = HashMap::new();
            for (repo_name, result) in trees {
                match result {
                    Ok(tree) => {
                        {
                            let mut expanded = self.expanded_repos.lock().await;
                            if expanded.len() < MAX_SESSION_SET {
                                expanded.insert(repo_name.clone());
                            }
                        }
                        if tree.truncated {
                            stats.tree_truncated += 1;
                            eprintln!(
                                "{} Tree for {} was truncated by GitHub; scan is incomplete. Use --full-history for a complete audit.",
                                "[!]".yellow().bold(),
                                repo_name
                            );
                        }
                        let mut added_for_repo = 0usize;
                        for entry in tree.entries {
                            if added_for_repo >= MAX_EXPANDED_PER_REPO {
                                break;
                            }
                            let path = Path::new(&entry.file_path);
                            if !should_skip_path(path) && is_high_signal_file(path) {
                                matches.push(entry);
                                stats.expanded_files += 1;
                                added_for_repo += 1;
                            }
                        }
                    }
                    Err(err) => {
                        record_fetch_error(&mut stats, &mut error_reasons, &err);
                    }
                }
            }
            print_error_breakdown("Tree expansion error breakdown", &error_reasons);
        }

        self.scan_matches(matches, &mut stats, strict).await;

        if history_limit > 0 {
            let repos_for_history: Vec<String> = {
                let seen = self.history_repos.lock().await;
                unique_repos
                    .iter()
                    .filter(|repo_name| !seen.contains(*repo_name))
                    .cloned()
                    .collect()
            };
            if !repos_for_history.is_empty() {
                self.scan_repo_history(repos_for_history, history_limit, strict, &mut stats)
                    .await;
            }
        }

        print_summary(&stats, started);
        stats
    }

    pub async fn execute_repo(
        &self,
        repo_full_name: &str,
        strict: bool,
        history_limit: usize,
    ) -> ScanStats {
        let started = Instant::now();
        let mut stats = ScanStats::default();

        if let Err(e) = fs::create_dir_all("loot") {
            eprintln!("{} Failed to create loot/: {}", "[!]".red().bold(), e);
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return stats;
        }

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} {msg}")
                .expect("valid spinner template"),
        );
        pb.set_message(format!(
            "Fetching repository tree for {}...",
            repo_full_name
        ));
        pb.enable_steady_tick(std::time::Duration::from_millis(100));

        let tree = match self.repo.fetch_repo_tree(repo_full_name).await {
            Ok(tree) => {
                pb.finish_and_clear();
                println!(
                    "{} Found {} file(s) in repository tree.",
                    "[OK]".green().bold(),
                    tree.entries.len()
                );
                if tree.truncated {
                    stats.tree_truncated += 1;
                    eprintln!(
                        "{} Tree for {} was truncated by GitHub; scan is incomplete. Use --full-history for a complete audit.",
                        "[!]".yellow().bold(),
                        repo_full_name
                    );
                }
                tree
            }
            Err(e) => {
                pb.finish_and_clear();
                eprintln!("{} Failed to fetch repo tree: {}", "[FAIL]".red().bold(), e);
                stats.fatal_errors += 1;
                print_summary(&stats, started);
                return stats;
            }
        };
        let entries = tree.entries;

        let mut high_signal = Vec::new();
        let mut other_files = Vec::new();

        for item in entries {
            let path = Path::new(&item.file_path);
            if should_skip_path(path) {
                stats.skipped_ignored += 1;
                continue;
            }
            if is_high_signal_file(path) {
                high_signal.push(item);
            } else {
                other_files.push(item);
            }
        }

        high_signal.extend(other_files);
        if high_signal.len() > MAX_REPO_FILES {
            println!(
                "{}",
                format!(
                    "[*] Capping repo scan at {} prioritized file(s) (of {} eligible).",
                    MAX_REPO_FILES,
                    high_signal.len()
                )
                .yellow()
            );
            high_signal.truncate(MAX_REPO_FILES);
        }

        self.scan_matches(high_signal, &mut stats, strict).await;

        if history_limit > 0 {
            self.scan_repo_history(
                vec![repo_full_name.to_string()],
                history_limit,
                strict,
                &mut stats,
            )
            .await;
        }

        print_summary(&stats, started);
        stats
    }

    pub async fn execute_repo_full_history(&self, repo_full_name: &str, strict: bool) -> ScanStats {
        let started = Instant::now();
        let mut stats = ScanStats::default();

        if let Err(e) = fs::create_dir_all("loot") {
            eprintln!("{} Failed to create loot/: {}", "[!]".red().bold(), e);
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return stats;
        }

        let clone_url = format!("https://github.com/{}.git", repo_full_name);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let bare_dir = format!(
            "temp_bare_{}_{}_{}",
            repo_full_name.replace('/', "_"),
            std::process::id(),
            unique
        );
        let _ = fs::remove_dir_all(&bare_dir);

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} {msg}")
                .expect("valid spinner template"),
        );
        pb.set_message(format!(
            "Bare-cloning full git history for {}...",
            repo_full_name
        ));
        pb.enable_steady_tick(Duration::from_millis(100));

        let clone_status = Command::new("git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["clone", "--bare", "--quiet", &clone_url, &bare_dir])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .status()
            .await;

        let cloned = matches!(clone_status, Ok(s) if s.success());
        if !cloned {
            pb.finish_and_clear();
            eprintln!(
                "{} Failed to bare-clone {} (private, deleted, or unreachable).",
                "[FAIL]".red().bold(),
                repo_full_name
            );
            let _ = fs::remove_dir_all(&bare_dir);
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return stats;
        }

        pb.finish_and_clear();
        println!(
            "{} Bare clone ready. Streaming full commit history across all branches...",
            "[OK]".green().bold()
        );

        let mut child = match Command::new("git")
            .args([
                "--git-dir",
                &bare_dir,
                "log",
                "--all",
                "-p",
                "--no-color",
                "--format=CREED_COMMIT:%H",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{} Failed to run git log: {}", "[FAIL]".red().bold(), e);
                let _ = fs::remove_dir_all(&bare_dir);
                stats.fatal_errors += 1;
                print_summary(&stats, started);
                return stats;
            }
        };

        let mut new_cache_keys: Vec<String> = Vec::new();
        let mut skipped_cached_commits = 0usize;
        let mut stream_complete = true;
        let mut interrupted = false;

        let mut current_commit: Option<String> = None;
        let mut current_commit_cached = false;
        let mut current_file: Option<String> = None;
        let mut current_file_skip = false;
        let mut in_hunk = false;
        let mut chunk_buf = String::new();
        let mut file_outcome = CredOutcome::default();
        let mut commit_outcome = CredOutcome::default();

        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut raw_line = Vec::new();
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::pin!(ctrl_c);

            loop {
                raw_line.clear();
                let read = tokio::select! {
                    _ = &mut ctrl_c => {
                        interrupted = true;
                        None
                    }
                    res = reader.read_until(b'\n', &mut raw_line) => Some(res),
                };
                let Some(read) = read else {
                    break;
                };
                let n = match read {
                    Ok(n) => n,
                    Err(_) => {
                        stream_complete = false;
                        break;
                    }
                };
                if n == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&raw_line);
                let line = line.trim_end_matches(['\r', '\n']);

                if let Some(sha) = line.strip_prefix("CREED_COMMIT:") {
                    if let (Some(commit_sha), Some(file_path)) =
                        (current_commit.as_deref(), current_file.take())
                        && !current_commit_cached
                        && !current_file_skip
                        && !chunk_buf.is_empty()
                    {
                        let source = format!(
                            "{} (commit {} -> {})",
                            repo_full_name,
                            short_sha(commit_sha),
                            file_path
                        );
                        let url = commit_url(repo_full_name, commit_sha);
                        let (outcome, counts) =
                            self.process_creds(&chunk_buf, &source, &url, strict).await;
                        counts.apply(&mut stats);
                        file_outcome.merge(outcome);
                    }
                    commit_outcome.merge(file_outcome);
                    file_outcome = CredOutcome::default();
                    chunk_buf.clear();
                    current_file_skip = false;
                    in_hunk = false;

                    if let Some(previous) = current_commit.take() {
                        self.finalize_full_history_commit(
                            &previous,
                            current_commit_cached,
                            commit_outcome,
                            &mut new_cache_keys,
                        )
                        .await;
                    }
                    commit_outcome = CredOutcome::default();

                    let sha_str = sha.trim().to_string();
                    let already_cached = self.full_history_commit_cached(&sha_str, strict).await;
                    if already_cached {
                        current_commit_cached = true;
                        skipped_cached_commits += 1;
                    } else {
                        current_commit_cached = false;
                        stats.commits_scanned += 1;
                    }
                    current_commit = Some(sha_str);
                    continue;
                }

                if current_commit_cached {
                    continue;
                }

                if let Some(rest) = line.strip_prefix("diff --git ") {
                    if let (Some(commit_sha), Some(file_path)) =
                        (current_commit.as_deref(), current_file.take())
                        && !current_file_skip
                        && !chunk_buf.is_empty()
                    {
                        let source = format!(
                            "{} (commit {} -> {})",
                            repo_full_name,
                            short_sha(commit_sha),
                            file_path
                        );
                        let url = commit_url(repo_full_name, commit_sha);
                        let (outcome, counts) =
                            self.process_creds(&chunk_buf, &source, &url, strict).await;
                        counts.apply(&mut stats);
                        file_outcome.merge(outcome);
                    }
                    commit_outcome.merge(file_outcome);
                    file_outcome = CredOutcome::default();
                    chunk_buf.clear();

                    let file_path = parse_diff_path(rest);
                    current_file_skip =
                        file_path.is_empty() || should_skip_path(Path::new(&file_path));
                    current_file = Some(file_path);
                    in_hunk = false;
                    continue;
                }

                if current_file_skip || current_file.is_none() {
                    continue;
                }

                if line.starts_with("@@") {
                    in_hunk = true;
                    continue;
                }

                if !in_hunk {
                    continue;
                }

                if let Some(content_line) =
                    line.strip_prefix('+').or_else(|| line.strip_prefix('-'))
                {
                    chunk_buf.push_str(content_line);
                    chunk_buf.push('\n');

                    if chunk_buf.len() >= FULL_HISTORY_CHUNK_BYTES {
                        let (Some(commit_sha), Some(file_path)) =
                            (current_commit.as_deref(), current_file.as_deref())
                        else {
                            chunk_buf.clear();
                            continue;
                        };
                        let source = format!(
                            "{} (commit {} -> {})",
                            repo_full_name,
                            short_sha(commit_sha),
                            file_path
                        );
                        let url = commit_url(repo_full_name, commit_sha);
                        let (outcome, counts) =
                            self.process_creds(&chunk_buf, &source, &url, strict).await;
                        counts.apply(&mut stats);
                        file_outcome.merge(outcome);

                        let keep_from = floor_char_boundary(
                            &chunk_buf,
                            chunk_buf.len().saturating_sub(FULL_HISTORY_OVERLAP_BYTES),
                        );
                        chunk_buf.drain(..keep_from);
                    }
                }
            }
        }

        if interrupted {
            let _ = child.kill().await;
            stream_complete = false;
            println!(
                "{} Full-history stream interrupted; the current commit will not be cached.",
                "[!]".yellow().bold()
            );
        }
        let exit_status = child.wait().await;
        if !matches!(exit_status, Ok(status) if status.success()) {
            stream_complete = false;
        }
        let _ = fs::remove_dir_all(&bare_dir);

        if stream_complete {
            if let (Some(commit_sha), Some(file_path)) =
                (current_commit.as_deref(), current_file.take())
                && !current_commit_cached
                && !current_file_skip
                && !chunk_buf.is_empty()
            {
                let source = format!(
                    "{} (commit {} -> {})",
                    repo_full_name,
                    short_sha(commit_sha),
                    file_path
                );
                let url = commit_url(repo_full_name, commit_sha);
                let (outcome, counts) = self.process_creds(&chunk_buf, &source, &url, strict).await;
                counts.apply(&mut stats);
                file_outcome.merge(outcome);
            }
            commit_outcome.merge(file_outcome);
            if let Some(commit_sha) = current_commit.take() {
                self.finalize_full_history_commit(
                    &commit_sha,
                    current_commit_cached,
                    commit_outcome,
                    &mut new_cache_keys,
                )
                .await;
            }
        }

        if !new_cache_keys.is_empty() {
            append_sha_cache(CACHE_FILE, &new_cache_keys);
        }

        println!(
            "{}",
            format!(
                "[*] Full history complete: {} new commit(s) scanned ({} cached skipped).",
                stats.commits_scanned, skipped_cached_commits
            )
            .cyan()
        );
        print_summary(&stats, started);
        stats
    }

    async fn full_history_commit_cached(&self, sha: &str, strict: bool) -> bool {
        let base = format!("commit:{}", sha);
        let cache = self.sha_cache.lock().await;
        cache_contains(&cache, &base, strict)
    }

    async fn finalize_full_history_commit(
        &self,
        sha: &str,
        cached: bool,
        outcome: CredOutcome,
        new_cache_keys: &mut Vec<String>,
    ) {
        if cached || !outcome.cacheable() {
            return;
        }
        let base = format!("commit:{}", sha);
        let key = if outcome.suppressed {
            strict_cache_key(&base)
        } else {
            base
        };
        let mut cache = self.sha_cache.lock().await;
        if cache.insert(key.clone()) {
            new_cache_keys.push(key);
        }
    }

    async fn scan_matches(&self, matches: Vec<CodeMatch>, stats: &mut ScanStats, strict: bool) {
        let mut batch_seen = HashSet::new();
        let mut queue: Vec<CodeMatch> = Vec::new();

        {
            let cache = self.sha_cache.lock().await;
            for item in matches {
                if should_skip_path(Path::new(&item.file_path)) {
                    stats.skipped_ignored += 1;
                    continue;
                }
                let dedup_key = if item.file_sha.is_empty() {
                    item.api_url.clone()
                } else {
                    item.file_sha.clone()
                };
                if !batch_seen.insert(dedup_key) {
                    continue;
                }
                if !item.file_sha.is_empty() && cache_contains(&cache, &item.file_sha, strict) {
                    stats.skipped_cached += 1;
                    continue;
                }
                queue.push(item);
            }
        }

        println!(
            "{}",
            format!(
                "[*] Queued {} file(s) for concurrent fetch (expanded {}, skipped {} cached, {} ignored).",
                queue.len(),
                stats.expanded_files,
                stats.skipped_cached,
                stats.skipped_ignored
            )
            .cyan()
        );

        if queue.is_empty() {
            println!("{}", "[*] Nothing new to inspect.".bright_black());
            return;
        }

        let pb = make_progress_bar(queue.len() as u64, "Fetching and verifying files");
        let repo_ref = Arc::clone(&self.repo);
        let pb_ref = pb.clone();
        let processed: Vec<ProcessedFile> = stream::iter(queue)
            .map(|item| {
                let repo = Arc::clone(&repo_ref);
                let bar = pb_ref.clone();
                async move {
                    let result = match repo.fetch_file_content(&item.api_url).await {
                        Ok(content) => {
                            let source_info =
                                format!("{} ({})", item.repo_full_name, item.file_path);
                            Ok(self
                                .process_creds(&content, &source_info, &item.html_url, strict)
                                .await)
                        }
                        Err(err) => Err(err),
                    };
                    bar.inc(1);
                    (item, result)
                }
            })
            .buffer_unordered(self.fetch_concurrency)
            .collect()
            .await;
        pb.finish_and_clear();

        let mut new_cache_keys: Vec<String> = Vec::new();
        let mut error_reasons: HashMap<String, usize> = HashMap::new();

        for (item, result) in processed {
            match result {
                Ok((outcome, counts)) => {
                    stats.files_scanned += 1;
                    counts.apply(stats);
                    if !item.file_sha.is_empty() {
                        self.remember_file_outcome(&item.file_sha, outcome, &mut new_cache_keys)
                            .await;
                    }
                }
                Err(err) => {
                    record_fetch_error(stats, &mut error_reasons, &err);
                    if err.is_permanent_skip()
                        && !item.file_sha.is_empty()
                        && self.sha_cache.lock().await.insert(item.file_sha.clone())
                    {
                        new_cache_keys.push(item.file_sha.clone());
                    }
                }
            }
        }

        if !new_cache_keys.is_empty() {
            append_sha_cache(CACHE_FILE, &new_cache_keys);
        }
        print_error_breakdown("Fetch error breakdown", &error_reasons);
    }

    async fn remember_file_outcome(
        &self,
        file_sha: &str,
        outcome: CredOutcome,
        new_cache_keys: &mut Vec<String>,
    ) {
        if !outcome.cacheable() {
            return;
        }
        let key = if outcome.suppressed {
            strict_cache_key(file_sha)
        } else {
            file_sha.to_string()
        };
        if self.sha_cache.lock().await.insert(key.clone()) {
            new_cache_keys.push(key);
        }
    }

    async fn scan_repo_history(
        &self,
        repos: Vec<String>,
        commit_limit: usize,
        strict: bool,
        stats: &mut ScanStats,
    ) {
        let pb_list = make_progress_bar(repos.len() as u64, "Listing recent commits");
        let repo_ref = Arc::clone(&self.repo);
        let pb_list_ref = pb_list.clone();
        let commit_lists: Vec<(String, Result<Vec<CommitInfo>, FetchError>)> = stream::iter(repos)
            .map(|repo_name| {
                let repo = Arc::clone(&repo_ref);
                let bar = pb_list_ref.clone();
                async move {
                    let res = repo.fetch_recent_commits(&repo_name, commit_limit).await;
                    bar.inc(1);
                    (repo_name, res)
                }
            })
            .buffer_unordered(self.fetch_concurrency)
            .collect()
            .await;
        pb_list.finish_and_clear();

        let mut queued_commits: Vec<CommitInfo> = Vec::new();
        let mut skipped_cached_commits = 0usize;
        let mut error_reasons: HashMap<String, usize> = HashMap::new();

        {
            let cache = self.sha_cache.lock().await;
            for (repo_name, list) in commit_lists {
                match list {
                    Ok(commits) => {
                        let mut seen = self.history_repos.lock().await;
                        if seen.len() < MAX_SESSION_SET {
                            seen.insert(repo_name);
                        }
                        for commit in commits {
                            let base = format!("commit:{}", commit.sha);
                            if cache_contains(&cache, &base, strict) {
                                skipped_cached_commits += 1;
                                continue;
                            }
                            queued_commits.push(commit);
                        }
                    }
                    Err(err) => {
                        record_fetch_error(stats, &mut error_reasons, &err);
                    }
                }
            }
        }

        println!(
            "{}",
            format!(
                "[*] History scan: queued {} commit diff(s) (skipped {} cached).",
                queued_commits.len(),
                skipped_cached_commits
            )
            .cyan()
        );

        if queued_commits.is_empty() {
            print_error_breakdown("Commit listing error breakdown", &error_reasons);
            return;
        }

        let pb_diff = make_progress_bar(queued_commits.len() as u64, "Fetching commit diffs");
        let repo_ref = Arc::clone(&self.repo);
        let pb_diff_ref = pb_diff.clone();
        let diffs: Vec<(CommitInfo, Result<String, FetchError>)> = stream::iter(queued_commits)
            .map(|commit| {
                let repo = Arc::clone(&repo_ref);
                let bar = pb_diff_ref.clone();
                async move {
                    let diff = repo
                        .fetch_commit_diff(&commit.repo_full_name, &commit.sha)
                        .await;
                    bar.inc(1);
                    (commit, diff)
                }
            })
            .buffer_unordered(self.fetch_concurrency)
            .collect()
            .await;
        pb_diff.finish_and_clear();

        let pb_verify = make_progress_bar(diffs.len() as u64, "Verifying commit diffs");
        let pb_verify_ref = pb_verify.clone();
        let processed: Vec<ProcessedCommit> = stream::iter(diffs)
            .map(|(commit, diff_res)| {
                let bar = pb_verify_ref.clone();
                async move {
                    let result = match diff_res {
                        Ok(diff) => {
                            let mut outcome = CredOutcome::default();
                            let mut counts = ProcCounts::default();
                            let short = short_sha(&commit.sha);
                            for (file_path, cleaned_text) in filter_diff_by_path(&diff) {
                                let source_info = format!(
                                    "{} (commit {} -> {})",
                                    commit.repo_full_name, short, file_path
                                );
                                let (file_outcome, file_counts) = self
                                    .process_creds(
                                        &cleaned_text,
                                        &source_info,
                                        &commit.html_url,
                                        strict,
                                    )
                                    .await;
                                outcome.merge(file_outcome);
                                counts.merge(file_counts);
                            }
                            Ok((outcome, counts))
                        }
                        Err(err) => Err(err),
                    };
                    bar.inc(1);
                    (commit, result)
                }
            })
            .buffer_unordered(self.fetch_concurrency)
            .collect()
            .await;
        pb_verify.finish_and_clear();

        let mut new_cache_keys: Vec<String> = Vec::new();
        for (commit, result) in processed {
            match result {
                Ok((outcome, counts)) => {
                    stats.commits_scanned += 1;
                    counts.apply(stats);
                    if outcome.cacheable() {
                        let base = format!("commit:{}", commit.sha);
                        let key = if outcome.suppressed {
                            strict_cache_key(&base)
                        } else {
                            base
                        };
                        if self.sha_cache.lock().await.insert(key.clone()) {
                            new_cache_keys.push(key);
                        }
                    }
                }
                Err(err) => {
                    record_fetch_error(stats, &mut error_reasons, &err);
                    if err.is_permanent_skip() {
                        let key = format!("commit:{}", commit.sha);
                        if self.sha_cache.lock().await.insert(key.clone()) {
                            new_cache_keys.push(key);
                        }
                    }
                }
            }
        }

        if !new_cache_keys.is_empty() {
            append_sha_cache(CACHE_FILE, &new_cache_keys);
        }
        print_error_breakdown("History fetch error breakdown", &error_reasons);
    }

    async fn process_creds(
        &self,
        text: &str,
        source_info: &str,
        html_url: &str,
        strict: bool,
    ) -> (CredOutcome, ProcCounts) {
        let mut counts = ProcCounts::default();
        let mut pending: Vec<(String, String)> = Vec::new();

        for (cred_type, value) in self.parser.extract(text) {
            let key = (cred_type.clone(), value.clone());
            {
                let mut seen = self.seen_creds.lock().await;
                if seen.contains(&key) {
                    counts.duplicates_skipped += 1;
                    continue;
                }
                if seen.len() < MAX_SESSION_SET {
                    seen.insert(key);
                }
            }
            pending.push((cred_type, value));
        }

        let verified: Vec<((String, String), VerificationStatus)> = stream::iter(pending)
            .map(|(cred_type, value)| async move {
                let _permit = self
                    .verify_gate
                    .acquire()
                    .await
                    .expect("verification semaphore stays open");
                let status = self
                    .verifier
                    .verify(&cred_type, &value, &VerifyContext { text })
                    .await;
                ((cred_type, value), status)
            })
            .buffered(VERIFY_CONCURRENCY)
            .collect()
            .await;

        let mut outcome = CredOutcome::default();

        for ((cred_type, value), status) in verified {
            if matches!(status, VerificationStatus::Retry(_)) {
                self.seen_creds
                    .lock()
                    .await
                    .remove(&(cred_type.clone(), value.clone()));
            }

            match &status {
                VerificationStatus::Valid(detail) => {
                    counts.valid += 1;
                    let mut rendered = String::new();
                    render_finding_header(&mut rendered, &cred_type, &value, source_info, html_url);
                    let _ = writeln!(
                        rendered,
                        "STATUS : {} ({})",
                        "VALID!".bright_green().bold().on_black(),
                        detail
                    );
                    let _ = writeln!(
                        rendered,
                        "{}",
                        "========================================".bright_black()
                    );

                    {
                        let _guard = self.output_lock.lock().await;
                        print!("{}", rendered);
                        if let Err(e) =
                            append_loot(&cred_type, &value, source_info, html_url, "VALID")
                        {
                            eprintln!(
                                "{} Failed to write loot for {}: {}",
                                "[!]".red().bold(),
                                cred_type,
                                e
                            );
                            counts.write_errors += 1;
                        }
                        if let Err(e) = append_valid_cred(&cred_type, &value, source_info, detail) {
                            eprintln!(
                                "{} Failed to write valid_creds.txt: {}",
                                "[!]".red().bold(),
                                e
                            );
                            counts.write_errors += 1;
                        }
                    }
                    self.valid_findings.lock().await.push(ValidFinding {
                        cred_type: cred_type.clone(),
                        value: value.clone(),
                        source: source_info.to_string(),
                        url: html_url.to_string(),
                        detail: detail.clone(),
                    });
                }
                VerificationStatus::Unverified(detail) => {
                    counts.unverified += 1;
                    if strict {
                        outcome.suppressed = true;
                    } else {
                        let mut rendered = String::new();
                        render_finding_header(
                            &mut rendered,
                            &cred_type,
                            &value,
                            source_info,
                            html_url,
                        );
                        let _ = writeln!(
                            rendered,
                            "STATUS : {} ({})",
                            "UNVERIFIED".yellow().bold(),
                            detail
                        );
                        let _ = writeln!(
                            rendered,
                            "{}",
                            "========================================".bright_black()
                        );

                        let _guard = self.output_lock.lock().await;
                        print!("{}", rendered);
                        if let Err(e) =
                            append_loot(&cred_type, &value, source_info, html_url, "UNVERIFIED")
                        {
                            eprintln!(
                                "{} Failed to write loot for {}: {}",
                                "[!]".red().bold(),
                                cred_type,
                                e
                            );
                            counts.write_errors += 1;
                        }
                    }
                }
                VerificationStatus::Invalid(detail) => {
                    counts.invalid += 1;
                    if strict {
                        outcome.suppressed = true;
                    } else {
                        let mut rendered = String::new();
                        render_finding_header(
                            &mut rendered,
                            &cred_type,
                            &value,
                            source_info,
                            html_url,
                        );
                        let _ =
                            writeln!(rendered, "STATUS : {} ({})", "DEAD / INVALID".red(), detail);
                        let _ = writeln!(
                            rendered,
                            "{}",
                            "========================================".bright_black()
                        );

                        let _guard = self.output_lock.lock().await;
                        print!("{}", rendered);
                    }
                }
                VerificationStatus::Retry(detail) => {
                    counts.retried += 1;
                    outcome.retry = true;
                    if !strict {
                        let mut rendered = String::new();
                        render_finding_header(
                            &mut rendered,
                            &cred_type,
                            &value,
                            source_info,
                            html_url,
                        );
                        let _ = writeln!(
                            rendered,
                            "STATUS : {} ({})",
                            "RETRY".bright_yellow().bold(),
                            detail
                        );
                        let _ = writeln!(
                            rendered,
                            "{}",
                            "========================================".bright_black()
                        );

                        let _guard = self.output_lock.lock().await;
                        print!("{}", rendered);
                    }
                }
            }
        }

        (outcome, counts)
    }
}

fn make_progress_bar(total: u64, label: &str) -> ProgressBar {
    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} {msg} [{bar:28.cyan/blue}] {pos}/{len}")
            .expect("valid progress bar template")
            .progress_chars("=> "),
    );
    pb.set_message(label.to_string());
    pb.enable_steady_tick(std::time::Duration::from_millis(120));
    pb
}

fn print_summary(stats: &ScanStats, started: Instant) {
    let commits_part = if stats.commits_scanned > 0 {
        format!(", {} commit(s)", stats.commits_scanned)
    } else {
        String::new()
    };
    let mut extras = String::new();
    if stats.retried > 0 {
        let _ = write!(extras, " | retry: {}", stats.retried);
    }
    if stats.tree_truncated > 0 {
        let _ = write!(extras, " | tree truncated: {}", stats.tree_truncated);
    }
    if stats.search_results_total > 0 || stats.search_results_returned > 0 {
        let _ = write!(
            extras,
            " | search: {}/{} results",
            stats.search_results_returned, stats.search_results_total
        );
    }
    if stats.search_partial > 0 {
        let _ = write!(extras, " | partial queries: {}", stats.search_partial);
    }
    if stats.coverage_violations > 0 {
        let _ = write!(
            extras,
            " | coverage violations: {}",
            stats.coverage_violations
        );
    }
    if stats.fatal_errors > 0 {
        let _ = write!(extras, " | fatal: {}", stats.fatal_errors);
    }
    println!(
        "{}",
        format!(
            "[*] Summary ({:.2}s): scanned {} file(s){} | fetch errors: {} | VALID: {} | UNVERIFIED: {} | INVALID: {} | DUP SKIPPED: {}{}",
            started.elapsed().as_secs_f64(),
            stats.files_scanned,
            commits_part,
            stats.fetch_errors,
            stats.valid,
            stats.unverified,
            stats.invalid,
            stats.duplicates_skipped,
            extras
        )
        .bright_cyan()
    );
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(7).collect()
}

fn commit_url(repo_full_name: &str, sha: &str) -> String {
    format!("https://github.com/{}/commit/{}", repo_full_name, sha)
}

fn parse_diff_path(rest: &str) -> String {
    rest.split_whitespace()
        .nth(1)
        .map(|s| s.trim_start_matches("b/"))
        .unwrap_or("")
        .to_string()
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn cache_contains(cache: &HashSet<String>, base: &str, strict: bool) -> bool {
    cache.contains(base) || (strict && cache.contains(&strict_cache_key(base)))
}

fn strict_cache_key(base: &str) -> String {
    format!("strict:{}", base)
}

fn record_fetch_error(
    stats: &mut ScanStats,
    reasons: &mut HashMap<String, usize>,
    err: &FetchError,
) {
    stats.fetch_errors += 1;
    *reasons.entry(err.category()).or_insert(0) += 1;
}

fn print_error_breakdown(label: &str, reasons: &HashMap<String, usize>) {
    if reasons.is_empty() {
        return;
    }
    let mut pairs: Vec<(String, usize)> = reasons.iter().map(|(k, v)| (k.clone(), *v)).collect();
    pairs.sort_by_key(|b| std::cmp::Reverse(b.1));
    let breakdown: Vec<String> = pairs
        .into_iter()
        .map(|(k, v)| format!("{}: {}", k, v))
        .collect();
    println!(
        "{}",
        format!("[*] {} -> {}", label, breakdown.join(" | ")).bright_black()
    );
}

fn filter_diff_by_path(diff: &str) -> Vec<(String, String)> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_path: Option<String> = None;
    let mut current_skip = false;
    let mut current_lines = String::new();

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(path) = current_path.take()
                && !current_skip
                && !current_lines.is_empty()
            {
                sections.push((path, std::mem::take(&mut current_lines)));
            } else {
                current_lines.clear();
            }

            let file_path = rest
                .split_whitespace()
                .nth(1)
                .map(|s| s.trim_start_matches("b/"))
                .unwrap_or("")
                .to_string();

            current_skip = file_path.is_empty() || should_skip_path(Path::new(&file_path));
            current_path = Some(file_path);
            continue;
        }

        if current_skip || current_path.is_none() {
            continue;
        }

        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@") {
            continue;
        }

        if let Some(added_or_removed) = line.strip_prefix('+').or_else(|| line.strip_prefix('-')) {
            current_lines.push_str(added_or_removed);
            current_lines.push('\n');
        }
    }

    if let Some(path) = current_path
        && !current_skip
        && !current_lines.is_empty()
    {
        sections.push((path, current_lines));
    }

    sections
}

fn render_finding_header(
    out: &mut String,
    cred_type: &str,
    value: &str,
    source_info: &str,
    html_url: &str,
) {
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        "========================================".bright_black()
    );
    let _ = writeln!(
        out,
        "{} {}",
        "[!] FINDING:".yellow().bold(),
        cred_type.bright_white().bold()
    );
    let _ = writeln!(
        out,
        "{} {}",
        "VALUE  :".bright_black(),
        mask_for_log(value).green()
    );
    let _ = writeln!(out, "{} {}", "SOURCE :".bright_black(), source_info.cyan());
    let _ = writeln!(
        out,
        "{} {}",
        "URL    :".bright_black(),
        html_url.bright_black()
    );
}

fn load_sha_cache(path: &str) -> HashSet<String> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => return HashSet::new(),
    };

    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some(CACHE_HEADER) {
        // Preserve the legacy file instead of deleting it, then start clean.
        let backup = format!("{}.pre-v2", path);
        match fs::rename(path, &backup) {
            Ok(()) => eprintln!(
                "{} Legacy cache moved to {} (entries written before verification completed are not trusted).",
                "[*]".yellow().bold(),
                backup
            ),
            Err(e) => eprintln!(
                "{} Could not move legacy cache {}: {}",
                "[!]".red().bold(),
                path,
                e
            ),
        }
        return HashSet::new();
    }

    lines.map(String::from).collect()
}

fn append_sha_cache(path: &str, shas: &[String]) {
    let needs_header = fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(mut file) => {
            if needs_header && let Err(e) = writeln!(file, "{}", CACHE_HEADER) {
                eprintln!(
                    "{} Failed to write cache header {}: {}",
                    "[!]".red().bold(),
                    path,
                    e
                );
                return;
            }
            for sha in shas {
                if let Err(e) = writeln!(file, "{}", sha) {
                    eprintln!(
                        "{} Failed to update cache {}: {}",
                        "[!]".red().bold(),
                        path,
                        e
                    );
                    break;
                }
            }
        }
        Err(e) => {
            eprintln!(
                "{} Failed to open cache {}: {}",
                "[!]".red().bold(),
                path,
                e
            );
        }
    }
    // Compact cache file if it grows beyond MAX_CACHE_ENTRIES, keeping the header.
    if let Ok(content) = fs::read_to_string(path) {
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() > MAX_CACHE_ENTRIES + 1 {
            let keep_from = lines.len() - MAX_CACHE_ENTRIES;
            let compacted = format!("{}\n{}\n", CACHE_HEADER, lines[keep_from..].join("\n"));
            if let Err(e) = fs::write(path, compacted) {
                eprintln!(
                    "{} Failed to compact cache {}: {}",
                    "[!]".red().bold(),
                    path,
                    e
                );
            }
        }
    }
}

fn is_high_signal_file(path: &Path) -> bool {
    let filename = path
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    const TOOLING_CONFIG_PREFIXES: &[&str] = &[
        "tsconfig",
        "jsconfig",
        "eslint",
        "prettier",
        "babel",
        "webpack",
        "vite",
        "tailwind",
        "postcss",
        "next.config",
        "nuxt.config",
        "jest.config",
        "vitest.config",
        "playwright.config",
        "cypress.config",
        "rollup.config",
        "astro.config",
        "svelte.config",
        "metro.config",
        "karma.conf",
        "commitlint",
        "stylelint",
        "renovate",
        "dependabot",
    ];
    if TOOLING_CONFIG_PREFIXES
        .iter()
        .any(|p| filename.starts_with(p))
    {
        return false;
    }

    if filename.contains("-sample.")
        || filename.contains("_sample.")
        || filename.contains("-example.")
        || filename.contains("_example.")
        || filename.contains(".sample.")
        || filename.contains(".example.")
    {
        return false;
    }

    if filename == ".env"
        || filename.starts_with(".env.")
        || filename == "credentials"
        || filename == ".npmrc"
        || filename == ".pypirc"
        || filename == "id_rsa"
        || filename == "id_ed25519"
        || filename == "wp-config.php"
        || filename == "settings.py"
        || filename.starts_with("docker-compose")
        || filename.starts_with("secrets.")
        || filename.starts_with("application.")
        || filename.starts_with("application-")
    {
        return true;
    }

    if filename.ends_with(".pem") || filename.ends_with(".key") || filename.ends_with(".env") {
        return true;
    }

    matches!(
        filename.as_str(),
        "config.json"
            | "config.yml"
            | "config.yaml"
            | "config.toml"
            | "config.ini"
            | "config.php"
            | "database.yml"
            | "database.json"
            | "appsettings.json"
            | "appsettings.production.json"
    )
}

fn should_skip_path(path: &Path) -> bool {
    let lower = format!("/{}", path.to_string_lossy().to_lowercase());
    let filename = path
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    const SKIP_DIRS: &[&str] = &[
        "/.git/",
        "\\.git\\",
        "/node_modules/",
        "/vendor/",
        "/dist/",
        "/build/",
        "/.next/",
        "/__pycache__/",
        "/tests/",
        "/test/",
        "/__tests__/",
        "/fixtures/",
        "/testdata/",
        "/mocks/",
        "/__mocks__/",
        "/examples/",
        "/example/",
        "/docs/",
    ];
    if SKIP_DIRS.iter().any(|d| lower.contains(d)) {
        return true;
    }

    if filename.starts_with("test_")
        || filename.ends_with("_test.rs")
        || filename.ends_with("_test.go")
        || filename.ends_with("_test.py")
        || filename.ends_with(".test.js")
        || filename.ends_with(".test.ts")
        || filename.ends_with(".test.tsx")
        || filename.ends_with(".spec.js")
        || filename.ends_with(".spec.ts")
    {
        return true;
    }

    const SKIP_FILENAMES: &[&str] = &[
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "cargo.lock",
        "poetry.lock",
        "composer.lock",
        "gemfile.lock",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        "env.example",
        "wp-config-sample.php",
    ];
    if SKIP_FILENAMES.contains(&filename.as_str())
        || filename.ends_with(".example")
        || filename.ends_with(".sample")
        || filename.ends_with(".template")
    {
        return true;
    }

    const SKIP_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz", ".7z",
        ".exe", ".dll", ".so", ".dylib", ".wasm", ".pyc", ".class", ".jar", ".min.js", ".min.css",
        ".map", ".css", ".md",
    ];
    SKIP_EXTS.iter().any(|ext| filename.ends_with(ext))
}

fn mask_for_log(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 14 {
        return value.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}...{} (len={})", head, tail, chars.len())
}

fn append_loot(
    cred_type: &str,
    value: &str,
    source_info: &str,
    html_url: &str,
    status: &str,
) -> std::io::Result<()> {
    let filename = cred_type.to_lowercase().replace(' ', "_");
    let filepath = format!("loot/{}.txt", filename);
    let mut raw_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&filepath)?;
    writeln!(
        raw_file,
        "Status: {}\nValue : {}\nSource: {}\nURL   : {}\n-------------------------",
        status, value, source_info, html_url
    )
}

fn append_valid_cred(
    cred_type: &str,
    value: &str,
    source_info: &str,
    detail: &str,
) -> std::io::Result<()> {
    let mut valid_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("valid_creds.txt")?;
    writeln!(
        valid_file,
        "[{}] {} - {} ({})",
        cred_type, value, source_info, detail
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_lockfiles_tests_docs_and_env_examples() {
        assert!(should_skip_path(Path::new(".env.example")));
        assert!(should_skip_path(Path::new("sub/.env.sample")));
        assert!(should_skip_path(Path::new("wp-config-sample.php")));
        assert!(should_skip_path(Path::new("package-lock.json")));
        assert!(should_skip_path(Path::new("dist/app.min.js")));
        assert!(should_skip_path(Path::new("node_modules/a/index.js")));
        assert!(should_skip_path(Path::new("tests/test_security.py")));
        assert!(should_skip_path(Path::new("docs/setup.env")));
        assert!(should_skip_path(Path::new("src/auth.test.ts")));
        assert!(!should_skip_path(Path::new(".env")));
        assert!(!should_skip_path(Path::new("backend/.env.production")));
        assert!(!should_skip_path(Path::new("src/config.py")));
    }

    #[test]
    fn identifies_high_signal_files_and_rejects_tooling_configs() {
        assert!(is_high_signal_file(Path::new(".env")));
        assert!(is_high_signal_file(Path::new("api/.env.production")));
        assert!(is_high_signal_file(Path::new("docker-compose.yml")));
        assert!(is_high_signal_file(Path::new("app/config.json")));
        assert!(is_high_signal_file(Path::new("keys/server.pem")));
        assert!(!is_high_signal_file(Path::new("tsconfig.json")));
        assert!(!is_high_signal_file(Path::new("jsconfig.json")));
        assert!(!is_high_signal_file(Path::new("wp-config-sample.php")));
        assert!(!is_high_signal_file(Path::new("src/utils/math.py")));
        assert!(!is_high_signal_file(Path::new("README.md")));
    }

    #[test]
    fn filters_git_diff_sections_and_strips_markers() {
        let fake_tok = format!("{}{}", "ghp_", "9kM4pW8qZ2rV5tB7yN3uC6eA1sD0fG2hJ4lK");
        let diff = format!(
            "diff --git a/package-lock.json b/package-lock.json\n\
             --- a/package-lock.json\n\
             +++ b/package-lock.json\n\
             @@ -1,2 +1,2 @@\n\
             -\"secret\": \"{tok}\"\n\
             diff --git a/.env b/.env\n\
             --- a/.env\n\
             +++ b/.env\n\
             @@ -1,2 +1,2 @@\n\
             -GITHUB_TOKEN={tok}\n\
             +GITHUB_TOKEN=redacted\n\
             diff --git a/tests/test_auth.py b/tests/test_auth.py\n\
             --- a/tests/test_auth.py\n\
             +++ b/tests/test_auth.py\n\
             @@ -1 +1 @@\n\
             +TOKEN = \"{tok}\"\n",
            tok = fake_tok
        );
        let sections = filter_diff_by_path(&diff);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].0, ".env");
        assert!(
            sections[0]
                .1
                .contains(&format!("GITHUB_TOKEN={}", fake_tok))
        );
    }

    #[test]
    fn classifies_permanent_fetch_errors_cleanly() {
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
        assert_eq!(
            FetchError::Http {
                status: 422,
                body: "too large".into()
            }
            .category(),
            "DiffTooLarge(422)"
        );
    }

    #[test]
    fn strict_cache_keys_do_not_leak_into_non_strict_runs() {
        let mut cache = HashSet::new();
        cache.insert(strict_cache_key("abc123"));
        assert!(cache_contains(&cache, "abc123", true));
        assert!(!cache_contains(&cache, "abc123", false));
        assert!(!cache_contains(&cache, "missing", false));
    }

    fn unique_cache_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "creed-test-{}-{}-{}.txt",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn legacy_cache_is_set_aside_and_reloaded_as_empty() {
        let path = unique_cache_path("legacy");
        std::fs::write(&path, "oldsha1\noldsha2\n").expect("write legacy cache");
        let cache = load_sha_cache(path.to_str().expect("utf8 path"));
        assert!(cache.is_empty());
        assert!(!path.exists());
        assert!(std::path::Path::new(&format!("{}.pre-v2", path.display())).exists());

        let backup = format!("{}.pre-v2", path.display());
        let _ = std::fs::remove_file(backup);
    }

    #[test]
    fn versioned_cache_roundtrips_and_keeps_header() {
        let path = unique_cache_path("roundtrip");
        append_sha_cache(
            path.to_str().expect("utf8 path"),
            &["sha-one".to_string(), "commit:abc".to_string()],
        );
        let cache = load_sha_cache(path.to_str().expect("utf8 path"));
        assert!(cache.contains("sha-one"));
        assert!(cache.contains("commit:abc"));
        let content = std::fs::read_to_string(&path).expect("read cache");
        assert!(content.starts_with(CACHE_HEADER));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn diff_path_parsing_strips_b_prefix() {
        assert_eq!(parse_diff_path("a/src/.env b/src/.env"), "src/.env");
        assert_eq!(parse_diff_path("a/old b/new"), "new");
        assert_eq!(parse_diff_path(""), "");
    }
}
