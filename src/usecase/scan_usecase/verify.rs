use super::*;

impl ScanUseCase {
    pub(super) async fn process_creds(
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
