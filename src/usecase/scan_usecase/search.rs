use super::*;

impl ScanUseCase {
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
                            if !should_skip_path_with(path, self.include_docs)
                                && is_high_signal_file(path)
                            {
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
        if let Some(stats) = self
            .execute_repo_local(repo_full_name, strict, history_limit)
            .await
        {
            return stats;
        }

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
            if should_skip_path_with(path, self.include_docs) {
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
}
