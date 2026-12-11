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
}
