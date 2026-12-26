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

#[derive(Debug, Clone, serde::Serialize)]
pub struct ValidFinding {
    pub cred_type: String,
    pub value: String,
    pub source: String,
    pub url: String,
    pub detail: String,
}

#[derive(Default, Debug, Clone, serde::Serialize)]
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
    include_docs: bool,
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
            include_docs: false,
        }
    }

    pub fn with_include_docs(mut self, include_docs: bool) -> Self {
        self.include_docs = include_docs;
        self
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

#[cfg(test)]
fn filter_diff_by_path(diff: &str) -> Vec<(String, String)> {
    filter_diff_by_path_with(diff, false)
}

fn filter_diff_by_path_with(diff: &str, include_docs: bool) -> Vec<(String, String)> {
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

            current_skip =
                file_path.is_empty() || should_skip_path_with(Path::new(&file_path), include_docs);
            current_path = Some(file_path);
            continue;
        }

        if current_skip || current_path.is_none() {
            continue;
        }

        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@") {
            continue;
        }

        if let Some(content) = line
            .strip_prefix('+')
            .or_else(|| line.strip_prefix('-'))
            .or_else(|| line.strip_prefix(' '))
        {
            current_lines.push_str(content);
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

pub fn normalize_repo_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let stripped = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("git@github.com:"))
        .unwrap_or(trimmed);
    stripped
        .strip_suffix(".git")
        .unwrap_or(stripped)
        .trim_matches('/')
        .to_string()
}

fn is_valid_repo_name(repo_full_name: &str) -> bool {
    let mut parts = repo_full_name.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && !part.starts_with('.')
            && !part.contains("..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    valid_part(owner) && valid_part(repo)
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

#[cfg(test)]
fn should_skip_path(path: &Path) -> bool {
    should_skip_path_with(path, false)
}

fn should_skip_path_with(path: &Path, include_docs: bool) -> bool {
    let lower = format!("/{}", path.to_string_lossy().to_lowercase());
    let filename = path
        .file_name()
        .map(|f| f.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    const ALWAYS_SKIP_DIRS: &[&str] = &[
        "/.git/",
        "\\.git\\",
        "/node_modules/",
        "/vendor/",
        "/dist/",
        "/build/",
        "/.next/",
        "/__pycache__/",
    ];
    if ALWAYS_SKIP_DIRS.iter().any(|d| lower.contains(d)) {
        return true;
    }

    const DOC_AND_TEST_DIRS: &[&str] = &[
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
    if !include_docs && DOC_AND_TEST_DIRS.iter().any(|d| lower.contains(d)) {
        return true;
    }

    if !include_docs
        && (filename.starts_with("test_")
            || filename.ends_with("_test.rs")
            || filename.ends_with("_tests.rs")
            || filename.ends_with("_test.go")
            || filename.ends_with("_tests.go")
            || filename.ends_with("_test.py")
            || filename.ends_with("_tests.py")
            || filename.ends_with(".test.js")
            || filename.ends_with(".tests.js")
            || filename.ends_with(".test.ts")
            || filename.ends_with(".tests.ts")
            || filename.ends_with(".test.tsx")
            || filename.ends_with(".tests.tsx")
            || filename.ends_with(".spec.js")
            || filename.ends_with(".spec.ts")
            || filename.ends_with(".spec.tsx")
            || filename.ends_with("_spec.rb"))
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
        || (!include_docs
            && (filename.ends_with(".example")
                || filename.ends_with(".sample")
                || filename.ends_with(".template")))
    {
        return true;
    }

    const SKIP_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz", ".7z",
        ".exe", ".dll", ".so", ".dylib", ".wasm", ".pyc", ".class", ".jar", ".min.js", ".min.css",
        ".map", ".css",
    ];
    if SKIP_EXTS.iter().any(|ext| filename.ends_with(ext)) {
        return true;
    }
    !include_docs && filename.ends_with(".md")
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

#[cfg(unix)]
fn restrict_loot_permissions(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_loot_permissions(_path: &str) -> std::io::Result<()> {
    Ok(())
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
    let _ = restrict_loot_permissions(&filepath);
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
    let _ = restrict_loot_permissions("valid_creds.txt");
    writeln!(
        valid_file,
        "[{}] {} - {} ({})",
        cred_type, value, source_info, detail
    )
}

mod history;
mod report;
mod search;
mod verify;

#[cfg(test)]
#[path = "../scan_usecase_tests.rs"]
mod tests;
