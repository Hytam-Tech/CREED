use crate::domain::web::ports::FetchError;
use crate::infra::web::fetch::http::ClientFactory;

pub const DEFAULT_PROXY: &str = "127.0.0.1:9050";
const USER_AGENT: &str = "creed-web/0.1";

pub struct TorClientFactory {
    proxy: String,
}

impl TorClientFactory {
    pub fn new(proxy: impl Into<String>) -> Self {
        Self {
            proxy: proxy.into(),
        }
    }

    pub fn build_proxied(&self) -> Result<reqwest::Client, FetchError> {
        let (user, password) = random_credentials();
        let proxy = reqwest::Proxy::all(format!("socks5h://{}", self.proxy))
            .map_err(|error| FetchError::Network(error.to_string()))?
            .basic_auth(&user, &password);
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .timeout(std::time::Duration::from_secs(30))
            .proxy(proxy)
            .build()
            .map_err(|error| FetchError::Network(error.to_string()))
    }

    /// Confirm the circuit exits through Tor. Returns the exit IP; a non-Tor
    /// exit is a hard error there is no direct fallback to.
    pub async fn verify_exit(&self) -> Result<String, FetchError> {
        let client = self.build_proxied()?;
        let response = client
            .get("https://check.torproject.org/api/ip")
            .send()
            .await
            .map_err(|error| FetchError::Network(format!("tor exit check: {}", error)))?;
        let body = response
            .text()
            .await
            .map_err(|error| FetchError::Network(format!("tor exit check: {}", error)))?;
        let value: serde_json::Value = serde_json::from_str(&body)
            .map_err(|error| FetchError::Network(format!("tor exit check json: {}", error)))?;
        let is_tor = value
            .get("IsTor")
            .and_then(|flag| flag.as_bool())
            .unwrap_or(false);
        let ip = value
            .get("IP")
            .and_then(|ip| ip.as_str())
            .unwrap_or("unknown")
            .to_string();
        if !is_tor {
            return Err(FetchError::Network(format!(
                "egress is not Tor (exit ip {})",
                ip
            )));
        }
        Ok(ip)
    }
}

impl ClientFactory for TorClientFactory {
    fn build(&self) -> Result<reqwest::Client, FetchError> {
        self.build_proxied()
    }
}

fn random_credentials() -> (String, String) {
    let user: String = (0..16)
        .map(|_| format!("{:x}", rand::random::<u8>() % 16))
        .collect();
    let password: String = (0..16)
        .map(|_| format!("{:x}", rand::random::<u8>() % 16))
        .collect();
    (user, password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_random_and_distinct() {
        let (user_a, pass_a) = random_credentials();
        let (user_b, _pass_b) = random_credentials();
        assert_eq!(user_a.len(), 16);
        assert_eq!(pass_a.len(), 16);
        assert_ne!(user_a, user_b, "two draws collided");
        assert_ne!(user_a, pass_a);
    }

    #[test]
    fn proxied_client_builds_without_a_running_proxy() {
        let factory = TorClientFactory::new(DEFAULT_PROXY);
        assert!(factory.build_proxied().is_ok());
    }

    /// The exit check must reach the configured proxy. A listener standing in for
    /// Tor proves the request went to the proxy address and not directly out.
    #[tokio::test]
    async fn exit_check_goes_through_the_proxy_not_direct() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let saw_connection = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            }
        });

        let factory = TorClientFactory::new(addr.to_string());
        let result = factory.verify_exit().await;

        assert!(result.is_err(), "a bogus proxy must not report a Tor exit");
        saw_connection.await.expect("proxy task");
    }
}
