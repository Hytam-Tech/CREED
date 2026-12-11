//! The fingerprinting crate ecosystem is unpublished (`rquest`, and `boring-imp`
//! — which every `chromimic` release depends on — is fully yanked), so this
//! drives the battle-tested `curl-impersonate` CLI instead of linking BoringSSL.
//! A binary is resolved from `CREED_CURL`, then a Chrome wrapper on `PATH`;
//! `--impersonate` without one is a clear startup error, never a silent fallback
//! to the plain transport. Same contract as `HttpTransport`: scope-bounded,
//! manual redirects, body capped.

use async_trait::async_trait;
use std::time::Instant;

use crate::domain::web::ports::{FetchError, FetchRequest, FetchResponse, HttpMethod, Transport};
use crate::domain::web::scope::Scope;

const MAX_REDIRECTS: usize = 5;

type RawResponse = (u16, Vec<(String, String)>, Vec<u8>, bool);

type ParsedResponse<'a> = (u16, Vec<(String, String)>, &'a [u8]);

const CANDIDATES: &[&str] = &[
    "curl_chrome126",
    "curl_chrome124",
    "curl_chrome123",
    "curl_chrome120",
    "curl_chrome116",
    "curl-impersonate-chrome",
    "curl-impersonate",
];

pub struct CurlImpersonate {
    binary: String,
    scope: Scope,
}

impl CurlImpersonate {
    pub fn available() -> bool {
        resolve().is_some()
    }

    pub fn new(scope: Scope) -> Result<Self, FetchError> {
        let binary = resolve().ok_or_else(|| {
            FetchError::Network(
                "--impersonate needs curl-impersonate (set CREED_CURL or install it)".to_string(),
            )
        })?;
        Ok(Self { binary, scope })
    }
}

fn resolve() -> Option<String> {
    if let Ok(path) = std::env::var("CREED_CURL")
        && !path.trim().is_empty()
    {
        return Some(path);
    }
    CANDIDATES
        .iter()
        .find(|name| on_path(name))
        .map(|name| name.to_string())
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

#[async_trait]
impl Transport for CurlImpersonate {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let started = Instant::now();
        let mut current = reqwest::Url::parse(&request.url)
            .map_err(|error| FetchError::InvalidUrl(error.to_string()))?;

        for _ in 0..=MAX_REDIRECTS {
            if !current
                .host_str()
                .map(|host| self.scope.permits(host))
                .unwrap_or(false)
            {
                return Err(FetchError::OutOfScope(current.to_string()));
            }

            let (status, headers, body, truncated) = self.run(&current, request).await?;
            let location = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                .map(|(_, value)| value.clone());

            if let Some(location) = location.filter(|_| (300..400).contains(&status)) {
                let next = current.join(&location).map_err(|error| {
                    FetchError::InvalidUrl(format!("bad redirect target: {}", error))
                })?;
                if !next
                    .host_str()
                    .map(|host| self.scope.permits(host))
                    .unwrap_or(false)
                {
                    return Ok(FetchResponse {
                        status,
                        final_url: current.to_string(),
                        headers,
                        body: Vec::new(),
                        truncated: false,
                        out_of_scope_redirect: Some(next.to_string()),
                        elapsed_ms: started.elapsed().as_millis(),
                    });
                }
                current = next;
                continue;
            }

            let mut body = body;
            body.truncate(request.max_body);
            return Ok(FetchResponse {
                status,
                final_url: current.to_string(),
                headers,
                body,
                truncated,
                out_of_scope_redirect: None,
                elapsed_ms: started.elapsed().as_millis(),
            });
        }

        Err(FetchError::TooManyRedirects)
    }
}

impl CurlImpersonate {
    async fn run(
        &self,
        url: &reqwest::Url,
        request: &FetchRequest,
    ) -> Result<RawResponse, FetchError> {
        let seconds = request.timeout.as_secs().max(1);
        let mut command = tokio::process::Command::new(&self.binary);
        command
            .args([
                "-sS",
                "-i",
                "--max-redirs",
                "0",
                "--max-time",
                &seconds.to_string(),
                "--max-filesize",
                &request.max_body.to_string(),
            ])
            .arg("-X")
            .arg(match request.method {
                HttpMethod::Get => "GET",
                HttpMethod::Post => "POST",
                HttpMethod::Trace => "TRACE",
            });
        for (name, value) in &request.headers {
            command.arg("-H").arg(format!("{}: {}", name, value));
        }
        if request.body.is_some() {
            command.arg("--data-binary").arg("@-");
            command.stdin(std::process::Stdio::piped());
        }
        command.arg(url.as_str());

        let mut child = command
            .kill_on_drop(true)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|error| FetchError::Network(format!("spawn {}: {}", self.binary, error)))?;

        if let Some(body) = &request.body
            && let Some(mut stdin) = child.stdin.take()
        {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(body.as_bytes()).await;
        }

        let output = match tokio::time::timeout(
            request.timeout + std::time::Duration::from_secs(5),
            child.wait_with_output(),
        )
        .await
        {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                return Err(FetchError::Network(format!("curl-impersonate: {}", error)));
            }
            Err(_) => return Err(FetchError::Timeout(url.to_string())),
        };

        let (status, headers, body) = parse(&output.stdout).ok_or_else(|| {
            FetchError::Network("unparseable curl-impersonate output".to_string())
        })?;
        if status == 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FetchError::Network(format!(
                "curl-impersonate: {}",
                stderr.trim()
            )));
        }
        let truncated = output.status.code() == Some(63) || body.len() >= request.max_body;
        let body = body[..body.len().min(request.max_body)].to_vec();
        Ok((status, headers, body, truncated))
    }
}

fn parse(raw: &[u8]) -> Option<ParsedResponse<'_>> {
    let mut pos = 0;
    let mut status = 0u16;
    let mut headers: Vec<(String, String)> = Vec::new();

    while pos < raw.len() {
        let line_end = raw[pos..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|offset| pos + offset)
            .unwrap_or(raw.len());
        let mut line = &raw[pos..line_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        pos = (line_end + 1).min(raw.len());

        if line.is_empty() {
            if (100..200).contains(&status) {
                status = 0;
                headers.clear();
                continue;
            }
            if status != 0 {
                return Some((status, headers, &raw[pos..]));
            }
            continue;
        }

        if line.starts_with(b"HTTP/") {
            status = parse_status(line).unwrap_or(0);
            headers.clear();
            continue;
        }

        if status != 0
            && let Some(colon) = line.iter().position(|&byte| byte == b':')
        {
            let name = String::from_utf8_lossy(&line[..colon])
                .trim()
                .to_ascii_lowercase();
            let value = String::from_utf8_lossy(&line[colon + 1..])
                .trim()
                .to_string();
            headers.push((name, value));
        }
    }

    None
}

fn parse_status(line: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(line);
    text.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parses_http1_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody here";
        let (status, headers, body) = parse(raw).expect("parse");
        assert_eq!(status, 200);
        assert_eq!(
            headers[0],
            ("content-type".to_string(), "text/plain".to_string())
        );
        assert_eq!(body, b"body here");
    }

    #[test]
    fn parses_http2_response_and_skips_continue() {
        let raw =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 404\r\ncontent-type: text/html\r\n\r\nmissing";
        let (status, headers, body) = parse(raw).expect("parse");
        assert_eq!(status, 404);
        assert_eq!(headers[0].0, "content-type");
        assert_eq!(body, b"missing");
    }

    #[test]
    fn returns_none_without_a_status_line() {
        assert!(parse(b"garbage\nnot http").is_none());
    }

    #[tokio::test]
    async fn reports_out_of_scope_before_spawning() {
        let transport = CurlImpersonate {
            binary: "true".to_string(),
            scope: Scope::from_hosts(["allowed.example"]),
        };
        let request = FetchRequest {
            method: HttpMethod::Get,
            body: None,
            url: "http://denied.example/".to_string(),
            timeout: Duration::from_secs(1),
            max_body: 1024,
            headers: Vec::new(),
        };
        let error = transport.fetch(&request).await;
        assert!(matches!(error, Err(FetchError::OutOfScope(_))));
    }
}
