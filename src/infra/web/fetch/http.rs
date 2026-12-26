use async_trait::async_trait;
use futures::StreamExt;
use reqwest::Url;
use std::sync::Arc;
use std::time::Instant;

use crate::domain::web::hunt::registrable_domain;
use crate::domain::web::ports::{
    FetchError, FetchRequest, FetchResponse, Transport, TransportFactory,
};
use crate::domain::web::scope::Scope;

const MAX_REDIRECTS: usize = 5;
const MAX_ATTEMPTS: usize = 3;
const USER_AGENT: &str = "creed-web/0.1";

pub struct HttpTransport {
    client: std::sync::RwLock<reqwest::Client>,
    scope: Scope,
    rotator: Option<Arc<dyn ClientFactory>>,
}

pub trait ClientFactory: Send + Sync {
    fn build(&self) -> Result<reqwest::Client, FetchError>;
}

impl HttpTransport {
    pub fn new(scope: Scope) -> Result<Self, FetchError> {
        Self::with_proxy(scope, None)
    }

    pub fn with_proxy(scope: Scope, proxy_url: Option<&str>) -> Result<Self, FetchError> {
        Ok(Self {
            client: std::sync::RwLock::new(build_client(proxy_url)?),
            scope,
            rotator: None,
        })
    }

    pub fn with_rotator(scope: Scope, factory: Arc<dyn ClientFactory>) -> Result<Self, FetchError> {
        Ok(Self {
            client: std::sync::RwLock::new(factory.build()?),
            scope,
            rotator: Some(factory),
        })
    }

    /// Origin-pinned transport: DNS for `host` is overridden to `addrs` while the
    /// request still carries `host` as its Host header and TLS SNI, so a scan can
    /// reach the true origin behind a CDN. `insecure` disables certificate
    /// verification, which an origin whose cert does not cover the hostname
    /// requires; without it a mismatch fails the target instead of the run.
    #[cfg(test)]
    pub fn with_origin(
        scope: Scope,
        host: &str,
        addrs: &[std::net::SocketAddr],
        insecure: bool,
    ) -> Result<Self, FetchError> {
        Self::with_origin_and_proxy(scope, host, addrs, insecure, None)
    }

    pub fn with_origin_and_proxy(
        scope: Scope,
        host: &str,
        addrs: &[std::net::SocketAddr],
        insecure: bool,
        proxy_url: Option<&str>,
    ) -> Result<Self, FetchError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .pool_max_idle_per_host(4)
            .resolve_to_addrs(host, addrs);
        if insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(url) = proxy_url {
            let proxy = reqwest::Proxy::all(url).map_err(|error| {
                FetchError::InvalidUrl(format!("invalid proxy '{url}': {error}"))
            })?;
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            client: std::sync::RwLock::new(
                builder
                    .build()
                    .map_err(|error| FetchError::Network(error.to_string()))?,
            ),
            scope,
            rotator: None,
        })
    }

    pub fn scoped(&self, scope: Scope) -> Self {
        Self {
            client: std::sync::RwLock::new(self.client.read().unwrap().clone()),
            scope,
            rotator: self.rotator.clone(),
        }
    }

    fn current(&self) -> reqwest::Client {
        self.client.read().unwrap().clone()
    }

    fn rotate(&self) {
        let Some(rotator) = &self.rotator else {
            return;
        };
        if let Ok(client) = rotator.build() {
            *self.client.write().unwrap() = client;
        }
    }
}

fn build_client(proxy_url: Option<&str>) -> Result<reqwest::Client, FetchError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .pool_max_idle_per_host(4);
    if let Some(url) = proxy_url {
        let proxy = reqwest::Proxy::all(url)
            .map_err(|error| FetchError::InvalidUrl(format!("invalid proxy '{url}': {error}")))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|error| FetchError::Network(error.to_string()))
}

pub struct HttpTransportFactory {
    base: HttpTransport,
}

impl HttpTransportFactory {
    pub fn new() -> Result<Self, FetchError> {
        Ok(Self {
            base: HttpTransport::new(Scope::default())?,
        })
    }

    pub fn with_rotator(factory: Arc<dyn ClientFactory>) -> Result<Self, FetchError> {
        Ok(Self {
            base: HttpTransport::with_rotator(Scope::default(), factory)?,
        })
    }
}

impl TransportFactory for HttpTransportFactory {
    fn scoped(&self, host: &str) -> Arc<dyn Transport> {
        Arc::new(
            self.base
                .scoped(Scope::from_domain(&registrable_domain(host))),
        )
    }
}

#[async_trait]
impl Transport for HttpTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let mut last_error = None;
        for attempt in 0..MAX_ATTEMPTS {
            let client = self.current();
            match self.fetch_once(&client, request).await {
                Ok(response)
                    if attempt + 1 < MAX_ATTEMPTS && self.should_retry_status(response.status) =>
                {
                    last_error = Some(FetchError::Network(format!(
                        "retryable status {}",
                        response.status
                    )));
                    self.rotate();
                    backoff(attempt).await;
                }
                Ok(response) => return Ok(response),
                Err(error) if attempt + 1 < MAX_ATTEMPTS && retryable_error(&error) => {
                    last_error = Some(error);
                    self.rotate();
                    backoff(attempt).await;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| FetchError::Network("retry budget exhausted".to_string())))
    }
}

impl HttpTransport {
    async fn fetch_once(
        &self,
        client: &reqwest::Client,
        request: &FetchRequest,
    ) -> Result<FetchResponse, FetchError> {
        let started = Instant::now();
        let mut current =
            Url::parse(&request.url).map_err(|error| FetchError::InvalidUrl(error.to_string()))?;
        let mut redirect_cookies: Vec<(String, String)> = Vec::new();

        if !matches!(current.scheme(), "http" | "https") {
            return Err(FetchError::InvalidUrl(format!(
                "unsupported scheme: {}",
                current.scheme()
            )));
        }

        if !self.permits(&current) {
            return Err(FetchError::OutOfScope(current.to_string()));
        }

        for _ in 0..=MAX_REDIRECTS {
            let mut builder = client
                .request(method(request.method), current.clone())
                .timeout(request.timeout);
            let tor = self.rotator.is_some();
            for (name, value) in &request.headers {
                // Client credentials never ride a Tor circuit.
                if tor && is_sensitive_header(name) {
                    continue;
                }
                builder = builder.header(name, value);
            }
            if let Some(body) = &request.body {
                builder = builder.body(body.clone());
            }

            let response = builder
                .send()
                .await
                .map_err(|error| map_reqwest(error, &current))?;
            let status = response.status().as_u16();
            let headers = collect_headers(&response);
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.to_string());

            if let Some(location) = location.filter(|_| (300..400).contains(&status)) {
                redirect_cookies.extend(
                    headers
                        .iter()
                        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
                        .cloned(),
                );
                let next = current.join(&location).map_err(|error| {
                    FetchError::InvalidUrl(format!("bad redirect target: {}", error))
                })?;
                if !self.permits(&next) {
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

            let final_url = current.to_string();
            let mut body = Vec::new();
            let mut truncated = false;
            let mut stream = response.bytes_stream();

            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|error| FetchError::BodyRead(error.to_string()))?;
                let remaining = request.max_body.saturating_sub(body.len());
                if chunk.len() > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
                if body.len() >= request.max_body {
                    truncated = true;
                    break;
                }
            }

            let mut headers = headers;
            headers.extend(redirect_cookies);
            return Ok(FetchResponse {
                status,
                final_url,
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

impl HttpTransport {
    fn permits(&self, url: &Url) -> bool {
        url.host_str()
            .map(|host| self.scope.permits(host))
            .unwrap_or(false)
    }

    fn should_retry_status(&self, status: u16) -> bool {
        retryable_status(status) || (self.rotator.is_some() && status == 403)
    }
}

fn collect_headers(response: &reqwest::Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                value.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn map_reqwest(error: reqwest::Error, url: &Url) -> FetchError {
    if error.is_timeout() {
        FetchError::Timeout(format!("{}", url))
    } else {
        FetchError::Network(format!("{}: {}", url, error))
    }
}

fn method(value: crate::domain::web::ports::HttpMethod) -> reqwest::Method {
    match value {
        crate::domain::web::ports::HttpMethod::Get => reqwest::Method::GET,
        crate::domain::web::ports::HttpMethod::Post => reqwest::Method::POST,
        crate::domain::web::ports::HttpMethod::Put => reqwest::Method::PUT,
        crate::domain::web::ports::HttpMethod::Patch => reqwest::Method::PATCH,
        crate::domain::web::ports::HttpMethod::Delete => reqwest::Method::DELETE,
        crate::domain::web::ports::HttpMethod::Options => reqwest::Method::OPTIONS,
        crate::domain::web::ports::HttpMethod::Trace => reqwest::Method::TRACE,
    }
}

fn retryable_status(status: u16) -> bool {
    status == 429 || (500..=599).contains(&status)
}

/// Credential headers the transport refuses to send through Tor. Every auth
/// header the CLI can build (`--header`, `--cookie`, `--bearer`) resolves to one
/// of these names.
fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie")
}

fn retryable_error(error: &FetchError) -> bool {
    matches!(error, FetchError::Timeout(_) | FetchError::Network(_))
}

async fn backoff(attempt: usize) {
    let base = 150u64 << attempt;
    let jitter = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_millis() as u64 % 100)
        .unwrap_or(0);
    tokio::time::sleep(std::time::Duration::from_millis(base + jitter)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_once(response: String) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        addr
    }

    fn request(url: String, max_body: usize) -> FetchRequest {
        FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url,
            timeout: Duration::from_secs(5),
            max_body,
            headers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn caps_response_body() {
        let addr = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nabcdefghij"
                .to_string(),
        )
        .await;
        let transport = HttpTransport::new(Scope::allow_all()).expect("transport");
        let response = transport
            .fetch(&request(format!("http://{}/", addr), 4))
            .await
            .expect("fetch");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"abcd");
        assert!(response.truncated);
    }

    #[tokio::test]
    async fn stops_at_out_of_scope_redirect() {
        let addr = serve_once(
            "HTTP/1.1 302 Found\r\nLocation: http://evil.invalid/\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        )
        .await;
        let transport = HttpTransport::new(Scope::from_hosts(["127.0.0.1"])).expect("transport");
        let response = transport
            .fetch(&request(format!("http://{}/", addr), 1024))
            .await
            .expect("fetch");
        assert_eq!(response.status, 302);
        assert_eq!(
            response.out_of_scope_redirect.as_deref(),
            Some("http://evil.invalid/")
        );
    }

    #[tokio::test]
    async fn retries_after_a_dropped_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                drop(socket);
            }
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let transport = HttpTransport::new(Scope::from_hosts(["127.0.0.1"])).expect("transport");
        let response = transport
            .fetch(&request(format!("http://{}/", addr), 1024))
            .await
            .expect("fetch after retry");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
    }

    #[test]
    fn retryable_statuses_are_bounded() {
        assert!(retryable_status(429));
        assert!(retryable_status(503));
        assert!(!retryable_status(200));
        assert!(!retryable_status(404));
    }

    /// A rotator is the only Tor signal the transport has; its presence must
    /// withhold credential headers.
    struct PlainFactory;

    impl ClientFactory for PlainFactory {
        fn build(&self) -> Result<reqwest::Client, FetchError> {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|error| FetchError::Network(error.to_string()))
        }
    }

    async fn echo_once() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let received = String::from_utf8_lossy(&buf[..n]).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    received.len(),
                    received
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn tor_transport_withholds_client_credentials() {
        let addr = echo_once().await;
        let transport =
            HttpTransport::with_rotator(Scope::allow_all(), Arc::new(PlainFactory)).expect("tor");
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: format!("http://{}/", addr),
            timeout: Duration::from_secs(5),
            max_body: 4096,
            headers: vec![
                (
                    "Authorization".to_string(),
                    "Bearer supersecret".to_string(),
                ),
                ("Cookie".to_string(), "session=supersecret".to_string()),
                ("X-Keep".to_string(), "visible".to_string()),
            ],
        };
        let response = transport.fetch(&request).await.expect("fetch");
        let sent = String::from_utf8_lossy(&response.body);
        assert!(
            !sent.to_lowercase().contains("authorization"),
            "auth header leaked through tor:\n{}",
            sent
        );
        assert!(
            !sent.contains("supersecret"),
            "credential leaked through tor:\n{}",
            sent
        );
        assert!(sent.contains("X-Keep: visible") || sent.contains("x-keep: visible"));
    }

    #[tokio::test]
    async fn direct_transport_sends_client_credentials() {
        let addr = echo_once().await;
        let transport = HttpTransport::new(Scope::allow_all()).expect("direct");
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: format!("http://{}/", addr),
            timeout: Duration::from_secs(5),
            max_body: 4096,
            headers: vec![(
                "Authorization".to_string(),
                "Bearer supersecret".to_string(),
            )],
        };
        let response = transport.fetch(&request).await.expect("fetch");
        let sent = String::from_utf8_lossy(&response.body);
        assert!(
            sent.contains("supersecret"),
            "auth header dropped on direct:\n{}",
            sent
        );
    }

    #[tokio::test]
    async fn origin_pin_routes_the_hostname_to_the_given_ip() {
        let addr = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()).await;
        let transport =
            HttpTransport::with_origin(Scope::allow_all(), "origin.example", &[addr], false)
                .expect("origin transport");
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: "http://origin.example/".to_string(),
            timeout: Duration::from_secs(5),
            max_body: 1024,
            headers: Vec::new(),
        };
        let response = transport.fetch(&request).await.expect("fetch");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
    }
}
