use super::*;

impl ScanUseCase {
    /// Fast local scan for a single repository via shallow git clone (`--depth`),
    /// avoiding per-blob GitHub REST API calls and rate-limit waits. Returns
    /// `None` if cloning fails (e.g. private repo requiring token) so the caller
    /// can fall back cleanly to the REST API path.
    pub(super) async fn execute_repo_local(
        &self,
        repo_full_name: &str,
        strict: bool,
        history_limit: usize,
    ) -> Option<ScanStats> {
        if !is_valid_repo_name(repo_full_name) {
            return None;
        }
        let started = Instant::now();
        let mut stats = ScanStats::default();
        if let Err(e) = fs::create_dir_all("loot") {
            eprintln!("{} Failed to create loot/: {}", "[!]".red().bold(), e);
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return Some(stats);
        }

        let clone_url = format!("https://github.com/{}.git", repo_full_name);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = std::env::temp_dir().join(format!(
            "creed_shallow_{}_{}_{}",
            repo_full_name.replace('/', "_"),
            std::process::id(),
            unique
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let depth = history_limit.saturating_add(1).max(1).to_string();

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.green} {msg}")
                .expect("valid spinner template"),
        );
        pb.set_message(format!("Shallow-cloning {}...", repo_full_name));
        pb.enable_steady_tick(Duration::from_millis(100));

        let clone_ok = matches!(
            Command::new("git")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "clone",
                    "--depth",
                    &depth,
                    "--quiet",
                    "--",
                    &clone_url,
                    tmp_dir.to_string_lossy().as_ref(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .status()
                .await,
            Ok(s) if s.success()
        );
        pb.finish_and_clear();
        if !clone_ok {
            let _ = fs::remove_dir_all(&tmp_dir);
            return None;
        }

        let mut files: Vec<std::path::PathBuf> = Vec::new();
        collect_local_files(
            &tmp_dir,
            &tmp_dir,
            self.include_docs,
            &mut files,
            &mut stats,
        );
        println!(
            "{} Shallow clone ready: {} eligible file(s) ({} ignored).",
            "[OK]".green().bold(),
            files.len(),
            stats.skipped_ignored
        );

        const MAX_LOCAL_FILE_BYTES: u64 = 2 * 1024 * 1024;
        for full_path in files {
            let Ok(meta) = fs::symlink_metadata(&full_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || meta.len() > MAX_LOCAL_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&full_path) else {
                continue;
            };
            if bytes.iter().take(1024).any(|&b| b == 0) {
                continue;
            }
            let Ok(content) = String::from_utf8(bytes) else {
                continue;
            };
            let rel = full_path
                .strip_prefix(&tmp_dir)
                .unwrap_or(&full_path)
                .to_string_lossy()
                .replace('\\', "/");
            let source_info = format!("{} ({})", repo_full_name, rel);
            let html_url = format!("https://github.com/{}/blob/HEAD/{}", repo_full_name, rel);
            let (_outcome, counts) = self
                .process_creds(&content, &source_info, &html_url, strict)
                .await;
            stats.files_scanned += 1;
            counts.apply(&mut stats);
        }

        if history_limit > 0 {
            let limit_arg = history_limit.to_string();
            if let Ok(output) = Command::new("git")
                .args([
                    "-C",
                    tmp_dir.to_string_lossy().as_ref(),
                    "log",
                    "-n",
                    &limit_arg,
                    "-p",
                    "--no-color",
                    "--format=CREED_COMMIT:%H",
                ])
                .output()
                .await
                && output.status.success()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut current_sha: Option<String> = None;
                let mut current_diff = String::new();
                for line in text.lines() {
                    if let Some(sha) = line.strip_prefix("CREED_COMMIT:") {
                        if let Some(prev) = current_sha.take() {
                            self.scan_local_commit_diff(
                                repo_full_name,
                                &prev,
                                &current_diff,
                                strict,
                                &mut stats,
                            )
                            .await;
                            current_diff.clear();
                        }
                        current_sha = Some(sha.trim().to_string());
                    } else if current_sha.is_some() {
                        current_diff.push_str(line);
                        current_diff.push('\n');
                    }
                }
                if let Some(prev) = current_sha.take() {
                    self.scan_local_commit_diff(
                        repo_full_name,
                        &prev,
                        &current_diff,
                        strict,
                        &mut stats,
                    )
                    .await;
                }
            }
        }

        let _ = fs::remove_dir_all(&tmp_dir);
        print_summary(&stats, started);
        Some(stats)
    }

    async fn scan_local_commit_diff(
        &self,
        repo_full_name: &str,
        sha: &str,
        diff: &str,
        strict: bool,
        stats: &mut ScanStats,
    ) {
        stats.commits_scanned += 1;
        let short = short_sha(sha);
        let url = commit_url(repo_full_name, sha);
        for (file_path, cleaned_text) in filter_diff_by_path_with(diff, self.include_docs) {
            let source_info = format!("{} (commit {} -> {})", repo_full_name, short, file_path);
            let (_outcome, counts) = self
                .process_creds(&cleaned_text, &source_info, &url, strict)
                .await;
            counts.apply(stats);
        }
    }

    pub async fn execute_repo_full_history(&self, repo_full_name: &str, strict: bool) -> ScanStats {
        let started = Instant::now();
        let mut stats = ScanStats::default();

        if !is_valid_repo_name(repo_full_name) {
            eprintln!(
                "{} Invalid repository identifier '{}': expected 'owner/repo' with safe characters.",
                "[!]".red().bold(),
                repo_full_name
            );
            stats.fatal_errors += 1;
            print_summary(&stats, started);
            return stats;
        }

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
            .args(["clone", "--bare", "--quiet", "--", &clone_url, &bare_dir])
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
                    current_file_skip = file_path.is_empty()
                        || should_skip_path_with(Path::new(&file_path), self.include_docs);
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

    pub(super) async fn full_history_commit_cached(&self, sha: &str, strict: bool) -> bool {
        let base = format!("commit:{}", sha);
        let cache = self.sha_cache.lock().await;
        cache_contains(&cache, &base, strict)
    }

    pub(super) async fn finalize_full_history_commit(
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

    pub(super) async fn scan_matches(
        &self,
        matches: Vec<CodeMatch>,
        stats: &mut ScanStats,
        strict: bool,
    ) {
        let mut batch_seen = HashSet::new();
        let mut queue: Vec<CodeMatch> = Vec::new();

        {
            let cache = self.sha_cache.lock().await;
            for item in matches {
                if should_skip_path_with(Path::new(&item.file_path), self.include_docs) {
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

    pub(super) async fn remember_file_outcome(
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

    pub(super) async fn scan_repo_history(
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
                            for (file_path, cleaned_text) in
                                filter_diff_by_path_with(&diff, self.include_docs)
                            {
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
}

fn collect_local_files(
    root: &Path,
    dir: &Path,
    include_docs: bool,
    out: &mut Vec<std::path::PathBuf>,
    stats: &mut ScanStats,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if entry.file_name() == ".git" {
                continue;
            }
            collect_local_files(root, &path, include_docs, out, stats);
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            if should_skip_path_with(rel, include_docs) {
                stats.skipped_ignored += 1;
                continue;
            }
            out.push(path);
        }
    }
}
