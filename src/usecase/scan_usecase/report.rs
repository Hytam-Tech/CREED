use super::*;

impl ScanUseCase {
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
                    mask_for_log(&f.value).bright_green(),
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

    pub async fn write_json_report(&self, path: &Path, stats: &ScanStats) -> std::io::Result<()> {
        let findings = self.valid_findings.lock().await;
        let masked: Vec<serde_json::Value> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "cred_type": f.cred_type,
                    "value_masked": mask_for_log(&f.value),
                    "source": f.source,
                    "url": f.url,
                    "detail": f.detail,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "tool_version": env!("CARGO_PKG_VERSION"),
            "stats": stats,
            "valid_findings": masked,
        });
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        fs::write(path, text)
    }
}
