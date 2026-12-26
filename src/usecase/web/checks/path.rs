use super::*;

pub struct PathCheck {
    probes: Vec<PathProbe>,
}

impl PathCheck {
    pub fn default_checks() -> Self {
        Self {
            probes: default_path_probes(),
        }
    }

    #[cfg(test)]
    pub fn from_probes(probes: Vec<PathProbe>) -> Self {
        Self { probes }
    }
}

#[async_trait]
impl ExposureCheck for PathCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        use futures::StreamExt;
        let base = context.base_url.trim_end_matches('/');

        futures::stream::iter(self.probes.iter().copied())
            .map(|probe| async move {
                let url = format!("{}{}", base, probe.path);
                let request = FetchRequest {
                    method: crate::domain::web::ports::HttpMethod::Get,
                    body: None,
                    url: url.clone(),
                    timeout: context.timeout,
                    max_body: context.max_body,
                    headers: context.headers.to_vec(),
                };
                let response = transport.fetch(&request).await.ok()?;
                if response.status != 200 || looks_like_soft_404(&response, context.calibration) {
                    return None;
                }
                if !probe.signature.matches(&response) {
                    return None;
                }

                let mut finding = CheckFinding {
                    kind: FindingKind::Exposure,
                    severity: probe.severity,
                    confidence: Confidence::Confirmed,
                    title: probe.title.to_string(),
                    url: url.clone(),
                    detail: serde_json::json!({
                        "check": "path",
                        "path": probe.path,
                        "status": response.status,
                        "size": response.body.len(),
                        "truncated": response.truncated,
                    }),
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        format!("status 200 with {} signature", probe.signature.name()),
                    )),
                }
                .with_exploit(
                    Exploit::new(
                        "Exposed file is retrievable by anyone; its contents can leak secrets, source, or configuration",
                        Proof::PathSignature {
                            signature: probe.signature.name().to_string(),
                        },
                    )
                    .curl(format!("curl -s '{}'", url))
                    .steps(&[
                        "Fetch the URL directly with curl or a browser",
                        "Inspect the body for credentials, keys, private source, or config",
                    ]),
                );
                if probe.signature == PathSignature::GenericBody {
                    finding = finding.note();
                }
                Some(finding)
            })
            .buffer_unordered(6)
            .filter_map(|item| async move { item })
            .collect()
            .await
    }
}
