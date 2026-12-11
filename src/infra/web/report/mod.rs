use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

use crate::domain::web::engagement::Engagement;
use crate::domain::web::finding::{Finding, FindingClass, FindingInstance, Severity};
use crate::domain::web::now_iso;
use crate::domain::web::target::Host;

pub struct RenderedReport {
    pub markdown: String,
    pub json: String,
    pub html: String,
}

pub fn render(
    engagement: &Engagement,
    hosts: &[Host],
    findings: &[Finding],
    instances: &[FindingInstance],
    statuses: &[(String, String)],
    errors: &[String],
) -> RenderedReport {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut counts = [0usize; 5];
    for finding in &sorted {
        if finding.class() == FindingClass::Note {
            continue;
        }
        counts[severity_index(finding.severity)] += 1;
    }

    let (notes, findings): (Vec<&Finding>, Vec<&Finding>) = sorted
        .into_iter()
        .partition(|finding| finding.class() == FindingClass::Note);

    let mut instance_counts: HashMap<&str, usize> = HashMap::new();
    for instance in instances {
        *instance_counts
            .entry(instance.fingerprint.as_str())
            .or_default() += 1;
    }

    let markdown = build_markdown(
        engagement,
        hosts,
        ReportSections {
            findings: &findings,
            notes: &notes,
            instance_counts: &instance_counts,
            counts: &counts,
        },
        statuses,
        errors,
    );
    let html = build_html(
        engagement,
        hosts,
        ReportSections {
            findings: &findings,
            notes: &notes,
            instance_counts: &instance_counts,
            counts: &counts,
        },
        statuses,
        errors,
    );
    let json = serde_json::to_string_pretty(&json!({
        "engagement": engagement,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "generated_at": now_iso(),
        "summary": {
            "hosts": hosts.len(),
            "findings": findings.len(),
            "notes": notes.len(),
            "instances": instances.len(),
            "critical": counts[severity_index(Severity::Critical)],
            "high": counts[severity_index(Severity::High)],
            "medium": counts[severity_index(Severity::Medium)],
            "low": counts[severity_index(Severity::Low)],
            "info": counts[severity_index(Severity::Info)],
        },
        "hosts": hosts,
        "target_statuses": statuses,
        "findings": findings,
        "surface_notes": notes,
        "instances": instances,
        "errors": errors,
    }))
    .unwrap_or_else(|_| "{}".to_string());

    RenderedReport {
        markdown,
        json,
        html,
    }
}

pub fn write(dir: &Path, report: &RenderedReport) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let markdown_path = dir.join("report.md");
    let json_path = dir.join("report.json");
    let html_path = dir.join("report.html");
    std::fs::write(&markdown_path, &report.markdown)?;
    std::fs::write(&json_path, &report.json)?;
    std::fs::write(&html_path, &report.html)?;
    restrict_permissions(&markdown_path)?;
    restrict_permissions(&json_path)?;
    restrict_permissions(&html_path)?;
    Ok(())
}

struct ReportSections<'a> {
    findings: &'a [&'a Finding],
    notes: &'a [&'a Finding],
    instance_counts: &'a HashMap<&'a str, usize>,
    counts: &'a [usize; 5],
}

fn build_markdown(
    engagement: &Engagement,
    hosts: &[Host],
    sections: ReportSections<'_>,
    statuses: &[(String, String)],
    errors: &[String],
) -> String {
    let ReportSections {
        findings,
        notes,
        instance_counts,
        counts,
    } = sections;
    let mut out = String::new();
    out.push_str(&format!("# Creed Web Report — {}\n\n", engagement.client));
    out.push_str(&format!("- Engagement: `{}`\n", engagement.id));
    out.push_str(&format!("- Profile: `{}`\n", engagement.profile.as_str()));
    out.push_str(&format!("- Creed: `{}`\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!(
        "- Scope: `{}`\n",
        serde_json::to_string(&engagement.scope).unwrap_or_else(|_| "{}".to_string())
    ));
    out.push_str(&format!("- Generated: `{}`\n\n", now_iso()));

    out.push_str("## Summary\n\n");
    out.push_str("| Severity | Count |\n|---|---|\n");
    out.push_str(&format!(
        "| Critical | {} |\n| High | {} |\n| Medium | {} |\n| Low | {} |\n| Info | {} |\n\n",
        counts[severity_index(Severity::Critical)],
        counts[severity_index(Severity::High)],
        counts[severity_index(Severity::Medium)],
        counts[severity_index(Severity::Low)],
        counts[severity_index(Severity::Info)],
    ));
    out.push_str(&format!("Hosts scanned: {}\n\n", hosts.len()));

    out.push_str(&host_status_section(hosts, findings, statuses));

    if !hosts.is_empty() {
        out.push_str("## Assets\n\n");
        out.push_str("| Host | IP | Scheme | WAF |\n|---|---|---|---|\n");
        for host in hosts {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_markdown(&host.hostname),
                escape_markdown(host.ip.as_deref().unwrap_or("-")),
                host.scheme.as_str(),
                escape_markdown(host.waf.as_deref().unwrap_or("-")),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if findings.is_empty() {
        out.push_str("No findings.\n\n");
    } else {
        out.push_str(
            "| Severity | Confidence | Type | Title | Host | URL | Instances | Validation | Detail |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|---|---|\n");
        for finding in findings {
            let credential_type = finding
                .detail
                .get("credential_type")
                .and_then(|value| value.as_str())
                .unwrap_or(finding.kind.as_str());
            let detail = finding
                .detail
                .get("value_masked")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let validation = finding
                .validation
                .as_ref()
                .map(|result| format!("{:?}/{:?}", result.method, result.outcome))
                .unwrap_or_else(|| "none".to_string());
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                finding.severity.as_str(),
                finding.confidence.as_str(),
                escape_markdown(credential_type),
                escape_markdown(&finding.title),
                escape_markdown(&finding.hostname),
                escape_markdown(&finding.url),
                instance_counts
                    .get(finding.fingerprint.as_str())
                    .copied()
                    .unwrap_or(1),
                escape_markdown(&validation),
                escape_markdown(detail),
            ));
        }
        out.push('\n');
    }

    if !notes.is_empty() {
        let (excluded, surface): (Vec<&&Finding>, Vec<&&Finding>) = notes
            .iter()
            .partition(|finding| finding.detail.get("out_of_scope").is_some());
        if !surface.is_empty() {
            out.push_str("## Surface Notes\n\n");
            out.push_str("Recon and context, not vulnerabilities. Listed so the reader sees what was observed; none of these is an exposure on its own.\n\n");
            out.push_str("| Severity | Type | Note | Host | URL |\n|---|---|---|---|---|\n");
            for finding in &surface {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    finding.severity.as_str(),
                    escape_markdown(finding.kind.as_str()),
                    escape_markdown(&finding.title),
                    escape_markdown(&finding.hostname),
                    escape_markdown(&finding.url),
                ));
            }
            out.push('\n');
        }
        if !excluded.is_empty() {
            out.push_str("## Excluded by Program Policy\n\n");
            out.push_str("Observed but excluded by the program's rules (do not submit):\n\n");
            out.push_str("| Reason | Severity | Note | Host |\n|---|---|---|---|\n");
            for finding in &excluded {
                let reason = finding
                    .detail
                    .get("out_of_scope")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    escape_markdown(reason),
                    finding.severity.as_str(),
                    escape_markdown(&finding.title),
                    escape_markdown(&finding.hostname),
                ));
            }
            out.push('\n');
        }
    }

    out.push_str(&exploit_section(findings));

    if !errors.is_empty() {
        out.push_str("## Errors\n\n");
        for error in errors {
            out.push_str(&format!("- {}\n", escape_markdown(error)));
        }
    }

    out
}

/// Per-host coverage, so a `blocked` host is never read as "clean". The set is
/// the union of saved hosts and recorded target statuses: a failed or blocked
/// host is never written to the `hosts` table, so it would otherwise vanish.
fn host_status_section(
    hosts: &[Host],
    findings: &[&Finding],
    statuses: &[(String, String)],
) -> String {
    if hosts.is_empty() && statuses.is_empty() {
        return String::new();
    }

    let mut finding_counts: HashMap<&str, usize> = HashMap::new();
    for finding in findings {
        *finding_counts.entry(finding.hostname.as_str()).or_default() += 1;
    }
    let status_of: HashMap<&str, &str> = statuses
        .iter()
        .map(|(host, status)| (host.as_str(), status.as_str()))
        .collect();

    let mut order: Vec<&str> = hosts.iter().map(|host| host.hostname.as_str()).collect();
    for (host, _) in statuses {
        if !order.contains(&host.as_str()) {
            order.push(host.as_str());
        }
    }

    let mut out = String::new();
    out.push_str("## Host Status\n\n");
    out.push_str("Coverage per host. `blocked` means a WAF/challenge stopped the scan, `needs-auth` means the root demanded credentials, `throttled` means the host rate-limited the scan, and `untestable` means every path answered one SPA shell — none of these is a clean result.\n\n");
    out.push_str("| Host | Coverage | Findings |\n|---|---|---|\n");
    for host in order {
        let count = finding_counts.get(host).copied().unwrap_or(0);
        let label = coverage_label(status_of.get(host).copied(), count);
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            escape_markdown(host),
            label,
            count
        ));
    }
    out.push('\n');
    out
}

fn coverage_label(status: Option<&str>, finding_count: usize) -> &'static str {
    match status {
        Some("done") if finding_count == 0 => "clean",
        Some("done") => "partial",
        Some("blocked") => "blocked",
        Some("auth_wall") => "needs-auth",
        Some("throttled") => "throttled",
        Some("failed") => "error",
        Some("spa") if finding_count > 0 => "partial",
        Some("spa") => "untestable",
        Some("wildcard") | Some("parked") => "skipped",
        Some(_) => "unknown",
        None if finding_count > 0 => "partial",
        None => "unknown",
    }
}

fn exploit_section(findings: &[&Finding]) -> String {
    let with_exploit: Vec<&&Finding> = findings
        .iter()
        .filter(|finding| finding.detail.get("exploit").is_some())
        .collect();
    if with_exploit.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    out.push_str("## Exploit / Reproduce\n\n");
    out.push_str("Each recipe is re-checkable with `creed web verify`.\n\n");
    for finding in with_exploit {
        let exploit = &finding.detail["exploit"];
        out.push_str(&format!(
            "### {} — {}\n\n",
            escape_markdown(&finding.title),
            escape_markdown(&finding.hostname)
        ));
        out.push_str(&format!("- URL: `{}`\n", finding.url));
        if let Some(impact) = exploit.get("impact").and_then(|value| value.as_str()) {
            out.push_str(&format!("- Impact: {}\n", escape_markdown(impact)));
        }
        if let Some(proof) = exploit.get("proof") {
            out.push_str(&format!("- Proof (re-run by `web verify`): `{}`\n", proof));
        }
        if let Some(curl) = exploit.get("curl").and_then(|value| value.as_str()) {
            out.push_str(&format!("- Reproduce: `{curl}`\n"));
        }
        if let Some(steps) = exploit.get("steps").and_then(|value| value.as_array()) {
            out.push_str("- Steps:\n");
            for (index, step) in steps.iter().enumerate() {
                if let Some(step) = step.as_str() {
                    out.push_str(&format!("  {}. {}\n", index + 1, escape_markdown(step)));
                }
            }
        }
        if let Some(poc) = exploit.get("poc").and_then(|value| value.as_str()) {
            out.push_str("- PoC:\n\n```html\n");
            out.push_str(poc);
            out.push_str("\n```\n");
        }
        out.push('\n');
    }
    out
}

fn escape_markdown(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_css(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// Self-contained HTML report (no external assets), so it opens and shares as a
/// single file. It renders the same partition as the Markdown: real findings
/// separate from program-excluded and surface notes.
fn build_html(
    engagement: &Engagement,
    hosts: &[Host],
    sections: ReportSections<'_>,
    statuses: &[(String, String)],
    errors: &[String],
) -> String {
    let ReportSections {
        findings,
        notes,
        instance_counts,
        counts,
    } = sections;

    let mut out = String::new();
    out.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(&format!(
        "<title>Creed Web Report — {}</title>\n",
        html_escape(&engagement.client)
    ));
    out.push_str(
        "<style>\n\
:root{--bg:#0f1117;--panel:#171a23;--line:#262b38;--fg:#e6e8ee;--muted:#8b93a7;\n\
--critical:#ff4d6d;--high:#ff7a45;--medium:#ffb020;--low:#3ea6ff;--info:#7a8699}\n\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);\n\
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}\n\
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}\n\
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 12px;\n\
text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}\n\
.meta{color:var(--muted);font-size:12px;margin-bottom:20px}\n\
.badges{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0 8px}\n\
.badge{border:1px solid var(--line);border-radius:8px;padding:8px 12px;background:var(--panel)}\n\
.badge b{display:block;font-size:20px}.badge span{color:var(--muted);font-size:11px;\n\
text-transform:uppercase;letter-spacing:.06em}\n\
table{width:100%;border-collapse:collapse;background:var(--panel);border-radius:10px;\n\
overflow:hidden;margin:8px 0}\n\
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);\n\
vertical-align:top;font-size:13px}th{color:var(--muted);font-weight:600;font-size:11px;\n\
text-transform:uppercase;letter-spacing:.05em}\n\
tr:last-child td{border-bottom:none}code{background:#0b0d13;padding:1px 5px;\n\
border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;\n\
word-break:break-all}\n\
.sev{display:inline-block;border-radius:6px;padding:1px 8px;font-size:11px;font-weight:700;\n\
text-transform:uppercase;color:#0b0d13}\n\
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}\n\
.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}\n\
.sev.info{background:var(--info)}\n\
details{margin-top:6px}summary{cursor:pointer;color:var(--muted);font-size:12px}\n\
pre{background:#0b0d13;padding:10px;border-radius:8px;overflow:auto;font-size:12px}\n\
.empty{color:var(--muted)}\n\
</style></head><body><main>\n",
    );

    out.push_str(&format!(
        "<h1>Creed Web Report — {}</h1>\n<div class=\"meta\">engagement <code>{}</code> &middot; \
profile <code>{}</code> &middot; creed <code>{}</code> &middot; generated <code>{}</code> &middot; \
scope <code>{}</code></div>\n",
        html_escape(&engagement.client),
        html_escape(&engagement.id),
        engagement.profile.as_str(),
        env!("CARGO_PKG_VERSION"),
        now_iso(),
        html_escape(&serde_json::to_string(&engagement.scope).unwrap_or_else(|_| "{}".to_string())),
    ));

    out.push_str("<h2>Summary</h2>\n<div class=\"badges\">\n");
    for (label, index) in [
        ("Critical", severity_index(Severity::Critical)),
        ("High", severity_index(Severity::High)),
        ("Medium", severity_index(Severity::Medium)),
        ("Low", severity_index(Severity::Low)),
        ("Info", severity_index(Severity::Info)),
    ] {
        out.push_str(&format!(
            "<div class=\"badge\"><b>{}</b><span>{}</span></div>\n",
            counts[index], label
        ));
    }
    out.push_str(&format!(
        "<div class=\"badge\"><b>{}</b><span>Hosts</span></div>\n</div>\n",
        hosts.len()
    ));

    out.push_str("<h2>Host Coverage</h2>\n");
    if hosts.is_empty() && statuses.is_empty() {
        out.push_str("<p class=\"empty\">No hosts recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Host</th><th>Coverage</th><th>Findings</th></tr></thead><tbody>\n");
        let mut finding_counts: HashMap<&str, usize> = HashMap::new();
        for finding in findings {
            *finding_counts.entry(finding.hostname.as_str()).or_default() += 1;
        }
        let status_of: HashMap<&str, &str> = statuses
            .iter()
            .map(|(host, status)| (host.as_str(), status.as_str()))
            .collect();
        let mut order: Vec<&str> = hosts.iter().map(|host| host.hostname.as_str()).collect();
        for (host, _) in statuses {
            if !order.contains(&host.as_str()) {
                order.push(host.as_str());
            }
        }
        for host in order {
            let count = finding_counts.get(host).copied().unwrap_or(0);
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
                html_escape(host),
                coverage_label(status_of.get(host).copied(), count),
                count
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Findings</h2>\n");
    if findings.is_empty() {
        out.push_str("<p class=\"empty\">No findings.</p>\n");
    } else {
        out.push_str(
            "<table><thead><tr><th>Sev</th><th>Title</th><th>Host</th><th>URL</th>\
<th>Conf</th><th>Inst</th></tr></thead><tbody>\n",
        );
        for finding in findings {
            out.push_str(&format!(
                "<tr><td><span class=\"sev {}\">{}</span></td><td>{}{}</td><td>{}</td>\
<td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
                severity_css(finding.severity),
                finding.severity.as_str(),
                html_escape(&finding.title),
                html_exploit(finding),
                html_escape(&finding.hostname),
                html_escape(&finding.url),
                finding.confidence.as_str(),
                instance_counts
                    .get(finding.fingerprint.as_str())
                    .copied()
                    .unwrap_or(1),
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if !notes.is_empty() {
        let (excluded, surface): (Vec<&&Finding>, Vec<&&Finding>) = notes
            .iter()
            .partition(|finding| finding.detail.get("out_of_scope").is_some());
        if !surface.is_empty() {
            out.push_str("<h2>Surface Notes</h2>\n");
            out.push_str("<p class=\"meta\">Recon and context, not vulnerabilities.</p>\n");
            out.push_str("<table><thead><tr><th>Sev</th><th>Type</th><th>Note</th><th>Host</th><th>URL</th></tr></thead><tbody>\n");
            for finding in &surface {
                out.push_str(&format!(
                    "<tr><td><span class=\"sev {}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td>\
<td><code>{}</code></td></tr>\n",
                    severity_css(finding.severity),
                    finding.severity.as_str(),
                    html_escape(finding.kind.as_str()),
                    html_escape(&finding.title),
                    html_escape(&finding.hostname),
                    html_escape(&finding.url),
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !excluded.is_empty() {
            out.push_str("<h2>Excluded by Program Policy</h2>\n");
            out.push_str("<p class=\"meta\">Observed but excluded by the program's rules (do not submit).</p>\n");
            out.push_str("<table><thead><tr><th>Reason</th><th>Sev</th><th>Note</th><th>Host</th></tr></thead><tbody>\n");
            for finding in &excluded {
                let reason = finding
                    .detail
                    .get("out_of_scope")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                out.push_str(&format!(
                    "<tr><td>{}</td><td><span class=\"sev {}\">{}</span></td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(reason),
                    severity_css(finding.severity),
                    finding.severity.as_str(),
                    html_escape(&finding.title),
                    html_escape(&finding.hostname),
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    if !errors.is_empty() {
        out.push_str("<h2>Errors</h2>\n<ul>\n");
        for error in errors {
            out.push_str(&format!("<li>{}</li>\n", html_escape(error)));
        }
        out.push_str("</ul>\n");
    }

    out.push_str("</main></body></html>\n");
    out
}

/// Collapsible PoC under a finding row, when an exploit recipe was recorded.
fn html_exploit(finding: &Finding) -> String {
    let Some(exploit) = finding.detail.get("exploit") else {
        return String::new();
    };
    let mut out = String::from("<details><summary>reproduce</summary>");
    if let Some(impact) = exploit.get("impact").and_then(|value| value.as_str()) {
        out.push_str(&format!("<p>{}</p>", html_escape(impact)));
    }
    if let Some(curl) = exploit.get("curl").and_then(|value| value.as_str()) {
        out.push_str(&format!("<pre>{}</pre>", html_escape(curl)));
    }
    if let Some(steps) = exploit.get("steps").and_then(|value| value.as_array()) {
        out.push_str("<ol>");
        for step in steps.iter().filter_map(|step| step.as_str()) {
            out.push_str(&format!("<li>{}</li>", html_escape(step)));
        }
        out.push_str("</ol>");
    }
    out.push_str("</details>");
    out
}

fn severity_index(severity: Severity) -> usize {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::engagement::Profile;
    use crate::domain::web::finding::{Confidence, FindingKind, fingerprint};
    use crate::domain::web::scope::Scope;
    use crate::domain::web::validation::{ValidationMethod, ValidationOutcome, ValidationResult};

    fn engineering_fixture() -> (Engagement, Vec<Host>, Vec<Finding>, Vec<FindingInstance>) {
        let engagement = Engagement {
            id: "eng-1".to_string(),
            client: "example".to_string(),
            profile: Profile::Client,
            scope: Scope::from_domain("example.com"),
        };
        let hosts = vec![Host {
            hostname: "www.example.com".to_string(),
            ip: Some("203.0.113.10".to_string()),
            cname: None,
            waf: None,
            scheme: crate::domain::web::target::Scheme::Https,
        }];
        let findings = vec![Finding {
            engagement_id: engagement.id.clone(),
            hostname: "www.example.com".to_string(),
            url: "https://www.example.com/".to_string(),
            kind: FindingKind::Secret,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint(&["secret", "OpenAI Key", "value"]),
            title: "OpenAI Key exposed in response body".to_string(),
            detail: serde_json::json!({
                "credential_type": "OpenAI Key",
                "value_masked": "sk-a...zzzz"
            }),
            validation: Some(ValidationResult {
                method: ValidationMethod::LiveApi,
                outcome: ValidationOutcome::Confirmed,
                detail: "200 OK".to_string(),
            }),
            first_seen: "2026-12-08T00:00:00Z".to_string(),
            last_seen: "2026-12-08T00:00:00Z".to_string(),
        }];
        let instances = vec![
            FindingInstance {
                fingerprint: findings[0].fingerprint.clone(),
                url: "https://www.example.com/".to_string(),
                last_seen: "2026-12-08T00:00:00Z".to_string(),
            },
            FindingInstance {
                fingerprint: findings[0].fingerprint.clone(),
                url: "https://www.example.com/app.js".to_string(),
                last_seen: "2026-12-08T00:00:00Z".to_string(),
            },
        ];
        (engagement, hosts, findings, instances)
    }

    #[test]
    fn markdown_lists_findings_without_raw_secret() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let errors = vec!["www.example.com: timeout".to_string()];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &errors);
        assert!(report.markdown.contains("Creed Web Report — example"));
        assert!(report.markdown.contains("## Assets"));
        assert!(report.markdown.contains("www.example.com"));
        assert!(report.markdown.contains("OpenAI Key"));
        assert!(report.markdown.contains("sk-a...zzzz"));
        assert!(report.markdown.contains("## Errors"));
        assert!(report.markdown.contains("| 2 |"));
        assert!(!report.markdown.contains("sk-live-real-secret"));
    }

    #[test]
    fn policy_excluded_notes_get_their_own_section() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let mut excluded = findings[0].clone();
        excluded.title = "Cookie 'sid' missing HttpOnly flag".to_string();
        excluded.fingerprint = fingerprint(&["cookie", "excluded"]);
        excluded.detail = serde_json::json!({
            "check": "cookie",
            "class": "note",
            "out_of_scope": "Cookie flag hygiene",
        });
        let findings = vec![findings[0].clone(), excluded];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);

        assert!(report.markdown.contains("## Excluded by Program Policy"));
        assert!(report.markdown.contains("Cookie flag hygiene"));
        assert!(!report.markdown.contains("## Surface Notes"));
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["findings"], 1);
        assert_eq!(parsed["summary"]["notes"], 1);
    }

    #[test]
    fn notes_are_listed_apart_from_findings() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let mut note = findings[0].clone();
        note.title = "Interesting path: /x".to_string();
        note.fingerprint = fingerprint(&["deep", "note"]);
        note.detail = serde_json::json!({"check": "deep", "class": "note"});
        let findings = vec![findings[0].clone(), note];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);

        assert!(report.markdown.contains("## Surface Notes"));
        let (before, after) = report
            .markdown
            .split_once("## Surface Notes")
            .expect("notes section");
        assert!(before.contains("OpenAI Key"), "finding stays in Findings");
        assert!(
            !before.contains("Interesting path: /x"),
            "a note never sits in the Findings block"
        );
        assert!(
            after.contains("Interesting path: /x"),
            "note renders on its own"
        );

        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["notes"], 1);
        assert_eq!(parsed["summary"]["high"], 1, "notes do not inflate counts");
    }

    #[test]
    fn json_is_valid_and_contains_summary() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["high"], 1);
        assert_eq!(parsed["summary"]["instances"], 2);
        assert_eq!(parsed["engagement"]["client"], "example");
    }

    #[test]
    fn exploit_section_renders_only_when_a_recipe_exists() {
        let (engagement, hosts, mut findings, instances) = engineering_fixture();
        let without = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        assert!(!without.markdown.contains("## Exploit / Reproduce"));

        findings[0].detail["exploit"] = serde_json::json!({
            "impact": "any site reads the response",
            "proof": {"kind": "cors_reflected"},
            "curl": "curl -H 'Origin: https://evil.example' -D- https://x/",
            "steps": ["host the PoC", "victim visits it"],
            "poc": "<script>fetch('https://x/')</script>"
        });
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        assert!(report.markdown.contains("## Exploit / Reproduce"));
        assert!(report.markdown.contains("any site reads the response"));
        assert!(report.markdown.contains("cors_reflected"));
        assert!(report.markdown.contains("curl -H 'Origin"));
        assert!(report.markdown.contains("<script>fetch"));
    }

    /// A host the scan could not actually test must never read as `clean`; the
    /// wall/throttle statuses map to their own labels, not to a finding count.
    #[test]
    fn coverage_labels_never_call_an_untested_host_clean() {
        assert_eq!(coverage_label(Some("done"), 0), "clean");
        assert_eq!(coverage_label(Some("done"), 2), "partial");
        assert_eq!(coverage_label(Some("blocked"), 0), "blocked");
        assert_eq!(coverage_label(Some("auth_wall"), 0), "needs-auth");
        assert_eq!(coverage_label(Some("throttled"), 0), "throttled");
        assert_eq!(coverage_label(Some("spa"), 0), "untestable");
        assert_eq!(coverage_label(Some("failed"), 0), "error");
    }

    /// Strip the wall-clock timestamp so a rendered report is byte-stable across
    /// runs; everything else in the report is deterministic.
    fn normalize_markdown(markdown: &str) -> String {
        markdown
            .lines()
            .filter(|line| !line.starts_with("- Generated:"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn normalize_json(json: &str) -> String {
        let mut value: serde_json::Value = serde_json::from_str(json).expect("json");
        value["generated_at"] = serde_json::json!("SNAPSHOT");
        serde_json::to_string_pretty(&value).expect("json")
    }

    #[test]
    fn host_status_reports_blocked_hosts_as_not_clean() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let blocked = hosts[0].hostname.clone();
        let statuses = vec![
            (blocked.clone(), "blocked".to_string()),
            ("api.example.com".to_string(), "done".to_string()),
        ];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        assert!(report.markdown.contains("## Host Status"));
        let blocked_row = report
            .markdown
            .lines()
            .find(|line| line.contains(&blocked))
            .expect("blocked row");
        assert!(blocked_row.contains("blocked"), "row: {blocked_row}");
        let clean_row = report
            .markdown
            .lines()
            .find(|line| line.contains("api.example.com"))
            .expect("clean row");
        assert!(clean_row.contains("clean"), "row: {clean_row}");
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["target_statuses"][0][0], blocked);
    }

    #[test]
    fn spa_host_is_labelled_untestable_not_clean() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let statuses = vec![("shell.example.test".to_string(), "spa".to_string())];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        let row = report
            .markdown
            .lines()
            .find(|line| line.contains("shell.example.test"))
            .expect("spa row");
        assert!(row.contains("untestable"), "row: {row}");
        assert!(
            !row.contains("clean"),
            "a catch-all shell is not clean: {row}"
        );

        let statuses = vec![(hosts[0].hostname.clone(), "spa".to_string())];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        let row = report
            .markdown
            .lines()
            .find(|line| line.contains(&hosts[0].hostname))
            .expect("spa-with-findings row");
        assert!(row.contains("partial"), "row: {row}");
    }

    /// Golden snapshot: the exact Markdown/JSON the fixture must produce. Run
    /// with `CREED_UPDATE_SNAPSHOT=1` to regenerate after an intentional report
    /// format change, then review the diff before committing.
    #[test]
    fn report_matches_golden_snapshot() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let errors = vec!["www.example.com: timeout".to_string()];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &errors);

        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/infra/web/report/snapshots");
        let update = std::env::var("CREED_UPDATE_SNAPSHOT").is_ok();

        for (name, actual) in [
            ("report.md", normalize_markdown(&report.markdown)),
            ("report.json", normalize_json(&report.json)),
        ] {
            let path = base.join(name);
            if update {
                std::fs::create_dir_all(&base).expect("mkdir snapshots");
                std::fs::write(&path, &actual).expect("write snapshot");
            }
            let expected = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("missing snapshot {}: {}", path.display(), error));
            let expected = if name.ends_with(".md") {
                normalize_markdown(&expected)
            } else {
                expected
            };
            assert_eq!(actual, expected, "golden mismatch in {}", name);
        }
    }
}
