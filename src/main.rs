mod cli;
mod domain;
mod infra;
mod usecase;

use colored::*;
use dotenvy::dotenv;
use infra::github_api::GithubApi;
use infra::queries::{QuerySpec, build_query_matrix, provider_names};
use std::collections::HashSet;
use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use usecase::scan_usecase::{ScanStats, ScanUseCase};

const MAX_SEARCH_PAGES: usize = 10;

#[cfg(unix)]
fn reset_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn reset_sigpipe() {}

fn print_banner() {
    const W: usize = 70;
    const SPLIT_COL: usize = 23;
    const RIGHT_BORDER: usize = 69;
    const DEV_ROW: usize = 7;
    const CYAN_START: usize = 16;
    const CYAN_END: usize = 19;
    const TAGLINE_ROW: usize = 9;
    const TAG_TEXT_START: usize = 17;
    const TAG_TEXT_END: usize = 53;

    let wordmark = r#"┌────────────────────────────────────────────────────────────────────┐
│     ▄▄██████│ ▀▄                                                   │
│   ▄██▀      ├  ▀▄     ▄██████▀ ▄██████▄ ▄██████▀ ▄██████▀ ███████▄ │
│  ███       █    ─═    ██       ██    ██ ██       ██       ██    ██ │
│ ─███   ▄ █ █  ──══    ██       ██ ▀███▀ ██████▀  ██████▀  ██    ██ │
│  ███ ▄ █ █ █    ─═    ██       ██  ▀██▄ ██       ██       ██    ██ │
│   ▀██▄      ├  ▄▀     ▀██████▀ ██   ▀██ ▀██████▀ ▀██████▀ █▀ ████▀ │
│     ▀▀██████│ ▄█▀                                                  │
│                                                                    │
│               [ Automated Exposure Assessment Tool ]               │
└────────────────────────────────────────────────────────────────────┘"#;

    for (row, line) in wordmark.lines().enumerate() {
        let mut chars: Vec<char> = line.chars().collect();
        chars.resize(W, ' ');
        let cols = |r: std::ops::Range<usize>| -> String { chars[r].iter().collect() };

        match row {
            DEV_ROW => println!(
                "{}{}{}",
                cols(0..CYAN_START).bright_green().bold(),
                cols(CYAN_START..CYAN_END).cyan(),
                cols(CYAN_END..W).bright_green().bold(),
            ),
            1..=6 => println!(
                "{}{}{}",
                cols(0..SPLIT_COL).bright_green().bold(),
                cols(SPLIT_COL..RIGHT_BORDER).bright_white().bold(),
                cols(RIGHT_BORDER..W).bright_green().bold(),
            ),
            TAGLINE_ROW => println!(
                "{}{}{}",
                cols(0..TAG_TEXT_START).bright_green().bold(),
                cols(TAG_TEXT_START..TAG_TEXT_END).bright_white().bold(),
                cols(TAG_TEXT_END..W).bright_green().bold(),
            ),
            _ => println!("{}", cols(0..W).bright_green().bold()),
        }
    }
    println!();
}

fn load_github_tokens() -> Vec<String> {
    let mut tokens: Vec<(String, String)> = env::vars()
        .filter(|(k, v)| {
            (k == "GITHUB_TOKEN" || k.starts_with("GITHUB_TOKEN_")) && !v.trim().is_empty()
        })
        .map(|(k, v)| (k, v.trim().to_string()))
        .collect();
    tokens.sort_by(|a, b| a.0.cmp(&b.0));
    tokens.into_iter().map(|(_, v)| v).collect()
}

struct CliFlags {
    strict: bool,
    history: Option<usize>,
    full_history: bool,
    strict_coverage: bool,
    include_docs: bool,
    json_out: Option<String>,
    providers: Vec<String>,
    list_queries: bool,
    help: bool,
}

fn parse_flags(raw_args: Vec<String>) -> (Vec<String>, CliFlags) {
    let mut positional = Vec::new();
    let mut flags = CliFlags {
        strict: false,
        history: None,
        full_history: false,
        strict_coverage: false,
        include_docs: false,
        json_out: None,
        providers: Vec::new(),
        list_queries: false,
        help: false,
    };

    let mut iter = raw_args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--help" || arg == "-h" {
            flags.help = true;
        } else if arg == "--strict" {
            flags.strict = true;
        } else if arg == "--strict-coverage" {
            flags.strict_coverage = true;
        } else if arg == "--include-docs" {
            flags.include_docs = true;
        } else if arg == "--json" {
            if let Some(path) = iter.next() {
                flags.json_out = Some(path);
            }
        } else if let Some(val) = arg.strip_prefix("--json=") {
            if !val.trim().is_empty() {
                flags.json_out = Some(val.trim().to_string());
            }
        } else if arg == "--list-queries" {
            flags.list_queries = true;
        } else if let Some(val) = arg.strip_prefix("--provider=") {
            flags.providers = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        } else if arg == "--full-history" {
            flags.full_history = true;
        } else if arg == "--history" {
            flags.history = Some(0); // 0 = use mode default
        } else if let Some(val) = arg.strip_prefix("--history=") {
            let n = val.parse::<usize>().unwrap_or(0);
            flags.history = Some(n);
        } else {
            positional.push(arg);
        }
    }

    (positional, flags)
}

fn print_usage() {
    println!("{}", "[!] Usage:".red().bold());
    println!(
        "    creed hunt [pages] [--strict] [--history[=N]]           Sweep the built-in provider matrix"
    );
    println!(
        "    creed hunt loop [pages] [--strict] [--history[=N]]      Continuously sweep the matrix"
    );
    println!(
        "    creed scan \"<query>\" [pages] [--strict] [--history[=N]] Run a single query + expand repos"
    );
    println!(
        "    creed repo <owner/repo> [--strict] [--history[=N]]      Audit a single repo via API"
    );
    println!(
        "    creed repo <owner/repo> --full-history [--strict]       Stream 100% commit history (all branches)"
    );
    println!(
        "    creed org <org_or_user> [--strict] [--history[=N]]      Audit all public repos of an org/user"
    );
    println!(
        "    creed targets <file> [--strict] [--history[=N]]         Audit owner/repo list from a text file"
    );
    println!(
        "    creed web scan|report ...                               Scan web hosts; see `creed web help`"
    );
    println!(
        "    --strict                                                Only display/save live-verified VALID keys"
    );
    println!(
        "    --strict-coverage                                       Fail the run when a search result set is partial or page-capped"
    );
    println!(
        "    --provider=a,b                                          Restrict hunt to named providers (aliases allowed)"
    );
    println!(
        "    --list-queries                                          Print the provider/query matrix and exit"
    );
}

#[allow(clippy::print_literal)]
fn print_help() {
    let h = |s: &str| s.bright_white().bold().to_string();
    println!(
        "{}",
        "Creed hunts leaked credentials across public GitHub and proves them live."
            .bright_green()
            .bold()
    );
    println!(
        "{}",
        "It searches GitHub Code Search, expands matched repos, deep-dives commit history,"
            .bright_black()
    );
    println!(
        "{}",
        "then verifies each hit against the provider's own API — no webhooks are ever fired."
            .bright_black()
    );
    println!();
    println!("{}", h("MODES"));
    println!(
        "  {:<40} {}",
        "hunt [pages]".bright_white(),
        "Sweep the built-in provider query matrix"
    );
    println!(
        "  {:<40} {}",
        "hunt loop [pages]".bright_white(),
        "Repeat the sweep every 15s until stopped"
    );
    println!(
        "  {:<40} {}",
        "scan \"<query>\" [pages]".bright_white(),
        "One raw GitHub query; expands the repos it matches"
    );
    println!(
        "  {:<40} {}",
        "repo <owner/repo>".bright_white(),
        "Audit a single repo via the API (tree + history)"
    );
    println!(
        "  {:<40} {}",
        "repo <owner/repo> --full-history".bright_white(),
        "Stream the entire commit history, all branches"
    );
    println!(
        "  {:<40} {}",
        "org <org|user>".bright_white(),
        "Audit every public repo of an org or user"
    );
    println!(
        "  {:<40} {}",
        "targets <file>".bright_white(),
        "Audit an owner/repo list read from a text file"
    );
    println!(
        "  {:<40} {}",
        "web scan|report".bright_white(),
        "Scan web hosts from an inventory; see `creed web help`"
    );
    println!();
    println!("{}", h("FLAGS"));
    println!(
        "  {:<40} {}",
        "--strict".bright_white(),
        "Only report findings that verified VALID live"
    );
    println!(
        "  {:<40} {}",
        "--strict-coverage".bright_white(),
        "Exit non-zero when a search set is partial or page-capped"
    );
    println!(
        "  {:<40} {}",
        "--history[=N]".bright_white(),
        "Deep-dive the last N commits per repo (mode default when bare)"
    );
    println!(
        "  {:<40} {}",
        "--full-history".bright_white(),
        "Stream 100% of history (repo/org/targets, no token needed)"
    );
    println!(
        "  {:<40} {}",
        "--provider=a,b".bright_white(),
        "Restrict hunt to named providers (aliases allowed)"
    );
    println!(
        "  {:<40} {}",
        "--list-queries".bright_white(),
        "Print the provider/query matrix and exit"
    );
    println!(
        "  {:<40} {}",
        "--include-docs".bright_white(),
        "Also scan docs/, examples/, tests/, and .md files"
    );
    println!(
        "  {:<40} {}",
        "--json <file>".bright_white(),
        "Write structured JSON summary with masked findings"
    );
    println!(
        "  {:<40} {}",
        "-h, --help".bright_white(),
        "Show this help and exit"
    );
    println!();
    println!("{}", h("FINDING STATES"));
    println!(
        "  {}  credential proven live against the provider API",
        "VALID".bright_green()
    );
    println!(
        "  {}  format valid but not provable (no second half, no endpoint)",
        "UNVERIFIED".bright_yellow()
    );
    println!(
        "  {}  provider rejected the credential (terminal, never saved)",
        "INVALID / DEAD".red()
    );
    println!();
    println!("{}", h("EXAMPLES"));
    println!(
        "  {}  Full built-in sweep, strict, 5-commit history",
        "creed hunt 3 --strict --history".bright_black()
    );
    println!(
        "  {}  Everything in one repo, entire history",
        "creed repo stripe/stripe-cli --full-history".bright_black()
    );
    println!(
        "  {}  One query, no repo expansion",
        "creed scan \"shpat_\" 2".bright_black()
    );
    println!();
    println!(
        "{}",
        "Auth: put one or more GITHUB_TOKEN lines in .env before running.".bright_black()
    );
}

fn print_query_matrix(matrix: &[QuerySpec]) {
    let providers: HashSet<&str> = matrix.iter().map(|spec| spec.provider).collect();
    println!(
        "{}",
        format!(
            "[*] {} built-in queries across {} provider(s):",
            matrix.len(),
            providers.len()
        )
        .bright_black()
    );
    for spec in matrix {
        println!(
            "  [{}][{}] {}",
            spec.provider.bright_white(),
            spec.lane.label().cyan(),
            spec.query
        );
    }
}

fn dedupe_repos(repos: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    repos
        .into_iter()
        .filter(|repo_name| seen.insert(repo_name.clone()))
        .collect()
}

#[tokio::main]
async fn main() -> ExitCode {
    reset_sigpipe();
    // rustls carries both ring (pulled by reqwest) and aws-lc-rs (its default
    // feature), so its automatic provider choice is ambiguous and `connect_async`
    // panics. Pin the aws-lc-rs provider before any TLS client builds.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    dotenv().ok();
    print_banner();
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("web") {
        return cli::web::run(&raw_args[2..]).await;
    }
    let (args, flags) = parse_flags(raw_args);

    if flags.help || args.get(1).map(String::as_str) == Some("help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    if flags.list_queries {
        let matrix = match build_query_matrix(&flags.providers) {
            Ok(matrix) => matrix,
            Err(unknown) => {
                eprintln!(
                    "{} Unknown provider(s): {}. Available: {}",
                    "[!]".red().bold(),
                    unknown.join(", "),
                    provider_names().join(", ")
                );
                return ExitCode::from(2);
            }
        };
        print_query_matrix(&matrix);
        return ExitCode::SUCCESS;
    }

    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    let mode = &args[1];

    if !matches!(mode.as_str(), "hunt" | "scan" | "repo" | "org" | "targets") {
        println!(
            "{}",
            format!(
                "[!] Unknown mode '{}'. Use 'hunt', 'scan', 'repo', 'org', or 'targets'.",
                mode
            )
            .red()
        );
        print_usage();
        return ExitCode::from(2);
    }

    let github_tokens = load_github_tokens();
    let tokenless_full_history = flags.full_history && (mode == "repo" || mode == "targets");
    if github_tokens.is_empty() && !tokenless_full_history {
        println!(
            "{}",
            "[!] CRITICAL ERROR: No GITHUB_TOKEN found in .env"
                .red()
                .bold()
                .on_black()
        );
        return ExitCode::FAILURE;
    }

    let token_count = github_tokens.len();
    let default_history = match mode.as_str() {
        "repo" => 25,
        "org" | "targets" => 10,
        _ => 5,
    };
    let history_limit = match flags.history {
        None => 0,
        Some(0) => default_history,
        Some(n) => n.clamp(1, 100),
    };

    let history_label = if flags.full_history && matches!(mode.as_str(), "repo" | "org" | "targets")
    {
        "FULL (all branches, bare git log)".to_string()
    } else if history_limit > 0 {
        format!("ON ({} commits/repo)", history_limit)
    } else {
        "OFF".to_string()
    };

    println!(
        "{}",
        format!(
            "[*] Loaded {} GitHub token(s) | strict: {} | history: {}",
            token_count,
            if flags.strict {
                "ON (VALID only)"
            } else {
                "OFF"
            },
            history_label
        )
        .bright_black()
    );

    let repo = Arc::new(GithubApi::new(github_tokens));
    let usecase = ScanUseCase::new(repo).with_include_docs(flags.include_docs);
    let mut total = ScanStats::default();

    match mode.as_str() {
        "hunt" => {
            let matrix = match build_query_matrix(&flags.providers) {
                Ok(matrix) => matrix,
                Err(unknown) => {
                    eprintln!(
                        "{} Unknown provider(s): {}. Available: {}",
                        "[!]".red().bold(),
                        unknown.join(", "),
                        provider_names().join(", ")
                    );
                    return ExitCode::from(2);
                }
            };
            let loop_mode = args.get(2).map(|s| s.as_str()) == Some("loop");
            let pages_arg_idx = if loop_mode { 3 } else { 2 };
            let max_pages = args
                .get(pages_arg_idx)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1)
                .clamp(1, MAX_SEARCH_PAGES);

            let delay_secs: u64 = if token_count >= 2 { 4 } else { 7 };
            let mut sweep_num = 0usize;

            loop {
                sweep_num += 1;
                let sweep_started = Instant::now();
                let mut sweep_total = ScanStats::default();

                let total_queries = matrix.len();
                println!(
                    "\n{}",
                    format!(
                        "[*] Starting Ordered Credential Sweep #{} ({} queries, {} page(s)/query)...",
                        sweep_num, total_queries, max_pages
                    )
                    .bright_green()
                    .bold()
                );

                for (idx, spec) in matrix.iter().enumerate() {
                    println!(
                        "\n{}",
                        format!(
                            "[>] [{}/{}] [{}] Query: {}",
                            idx + 1,
                            total_queries,
                            spec.provider,
                            spec.query
                        )
                        .bright_magenta()
                        .bold()
                    );
                    let stats = usecase
                        .execute(
                            &spec.query,
                            max_pages,
                            flags.strict,
                            flags.strict_coverage,
                            history_limit,
                            true,
                        )
                        .await;
                    sweep_total.merge(&stats);

                    if idx + 1 < total_queries {
                        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    }
                }
                total.merge(&sweep_total);

                println!(
                    "\n{}",
                    format!(
                        "[+] Sweep #{} Complete ({:.1}s) | scanned {} file(s), {} commit(s) | search: {}/{} results, {} partial | VALID: {} | UNVERIFIED: {} | INVALID: {} | DUP SKIPPED: {}",
                        sweep_num,
                        sweep_started.elapsed().as_secs_f64(),
                        sweep_total.files_scanned,
                        sweep_total.commits_scanned,
                        sweep_total.search_results_returned,
                        sweep_total.search_results_total,
                        sweep_total.search_partial,
                        sweep_total.valid,
                        sweep_total.unverified,
                        sweep_total.invalid,
                        sweep_total.duplicates_skipped
                    )
                    .bright_green()
                    .bold()
                );

                if !loop_mode {
                    break;
                }
                println!(
                    "{}",
                    "[*] Loop mode: waiting 15s before next full sweep...".bright_black()
                );
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
        "scan" => {
            if args.len() < 3 || args[2].trim().is_empty() {
                println!("{}", "[!] Manual query cannot be empty.".red().bold());
                print_usage();
                return ExitCode::from(2);
            }
            let query = &args[2];
            let max_pages = args
                .get(3)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1)
                .clamp(1, MAX_SEARCH_PAGES);
            println!(
                "\n{}",
                format!("[>] Manual Scan: {} (pages: {})", query, max_pages)
                    .bright_magenta()
                    .bold()
            );
            let stats = usecase
                .execute(
                    query,
                    max_pages,
                    flags.strict,
                    flags.strict_coverage,
                    history_limit,
                    true,
                )
                .await;
            total.merge(&stats);
        }
        "repo" => {
            if args.len() < 3 {
                println!(
                    "{}",
                    "[!] Repository must be in 'owner/repo' format."
                        .red()
                        .bold()
                );
                print_usage();
                return ExitCode::from(2);
            }
            let normalized = usecase::scan_usecase::normalize_repo_name(&args[2]);
            if !normalized.contains('/') {
                println!(
                    "{}",
                    "[!] Repository must be in 'owner/repo' format."
                        .red()
                        .bold()
                );
                print_usage();
                return ExitCode::from(2);
            }
            let repo_name = normalized.as_str();
            let stats = if flags.full_history {
                println!(
                    "\n{}",
                    format!("[>] Full-History Bare Scan: {}", repo_name)
                        .bright_magenta()
                        .bold()
                );
                usecase
                    .execute_repo_full_history(repo_name, flags.strict)
                    .await
            } else {
                println!(
                    "\n{}",
                    format!("[>] Single-Repo Scan: {}", repo_name)
                        .bright_magenta()
                        .bold()
                );
                usecase
                    .execute_repo(repo_name, flags.strict, history_limit)
                    .await
            };
            total.merge(&stats);
        }
        "org" => {
            if args.len() < 3 || args[2].trim().is_empty() {
                println!(
                    "{}",
                    "[!] Organization or username cannot be empty.".red().bold()
                );
                print_usage();
                return ExitCode::from(2);
            }
            let target = args[2].trim();
            println!(
                "\n{}",
                format!("[>] Org/User Audit: {}", target)
                    .bright_magenta()
                    .bold()
            );
            let stats = usecase
                .execute_org(target, flags.strict, history_limit, flags.full_history)
                .await;
            total.merge(&stats);
        }
        "targets" => {
            if args.len() < 3 || args[2].trim().is_empty() {
                println!("{}", "[!] Target file path cannot be empty.".red().bold());
                print_usage();
                return ExitCode::from(2);
            }
            let file_path = args[2].trim();
            let content = match std::fs::read_to_string(file_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!(
                        "{} Failed to read {}: {}",
                        "[FAIL]".red().bold(),
                        file_path,
                        e
                    );
                    return ExitCode::FAILURE;
                }
            };
            let repos = dedupe_repos(
                content
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains('/'))
                    .map(usecase::scan_usecase::normalize_repo_name)
                    .filter(|l| l.contains('/'))
                    .collect(),
            );

            if repos.is_empty() {
                println!(
                    "{}",
                    "[!] No valid 'owner/repo' entries found in target file.".yellow()
                );
                return ExitCode::from(2);
            }

            let count = repos.len();
            println!(
                "\n{}",
                format!(
                    "[>] Batch Target Audit: {} repo(s) from {}",
                    count, file_path
                )
                .bright_magenta()
                .bold()
            );
            let mut batch_total = ScanStats::default();
            for (idx, repo_name) in repos.into_iter().enumerate() {
                println!(
                    "\n{}",
                    format!("[>] [{}/{}] Repo: {}", idx + 1, count, repo_name)
                        .bright_magenta()
                        .bold()
                );
                let stats = if flags.full_history {
                    usecase
                        .execute_repo_full_history(&repo_name, flags.strict)
                        .await
                } else {
                    usecase
                        .execute_repo(&repo_name, flags.strict, history_limit)
                        .await
                };
                batch_total.merge(&stats);
            }
            total.merge(&batch_total);
            println!(
                "\n{}",
                format!(
                    "[+] Batch Complete | {} repo(s) | scanned {} file(s), {} commit(s) | VALID: {} | UNVERIFIED: {} | INVALID: {}",
                    count,
                    batch_total.files_scanned,
                    batch_total.commits_scanned,
                    batch_total.valid,
                    batch_total.unverified,
                    batch_total.invalid
                )
                .bright_green()
                .bold()
            );
        }
        _ => unreachable!("mode validated above"),
    }

    usecase.print_valid_summary().await;

    if let Some(json_path) = &flags.json_out {
        match usecase
            .write_json_report(std::path::Path::new(json_path), &total)
            .await
        {
            Ok(()) => println!("{} {}", "[*] json report:".bright_black(), json_path),
            Err(e) => {
                eprintln!(
                    "{} Failed to write JSON report {}: {}",
                    "[!]".red().bold(),
                    json_path,
                    e
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if total.coverage_violations > 0 {
        eprintln!(
            "{}",
            format!(
                "[!] {} query/queries failed strict coverage (partial or truncated result sets).",
                total.coverage_violations
            )
            .red()
            .bold()
        );
        return ExitCode::FAILURE;
    }

    if total.fatal_errors > 0 {
        eprintln!(
            "{}",
            format!(
                "[!] Session finished with {} fatal error(s).",
                total.fatal_errors
            )
            .red()
            .bold()
        );
        return ExitCode::FAILURE;
    }

    println!("{}", "[+] Session finished.".green().bold());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strict_history_and_full_history_flags() {
        let (pos, flags) = parse_flags(vec![
            "creed".into(),
            "repo".into(),
            "owner/name".into(),
            "--strict".into(),
            "--history=15".into(),
        ]);
        assert_eq!(pos, vec!["creed", "repo", "owner/name"]);
        assert!(flags.strict);
        assert_eq!(flags.history, Some(15));
        assert!(!flags.full_history);

        let (_, flags2) = parse_flags(vec![
            "creed".into(),
            "repo".into(),
            "owner/name".into(),
            "--full-history".into(),
        ]);
        assert!(!flags2.strict);
        assert!(flags2.full_history);
    }

    #[test]
    fn dedupes_target_repositories_preserving_order() {
        let repos = dedupe_repos(vec![
            "acme/one".into(),
            "acme/two".into(),
            "acme/one".into(),
        ]);
        assert_eq!(repos, vec!["acme/one", "acme/two"]);
    }
}
