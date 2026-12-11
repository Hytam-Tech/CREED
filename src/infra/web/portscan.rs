//! TCP connect port sweep for `--deep`. Sequential and bounded: one connect
//! attempt per port with a short timeout, so a host is never flooded and a
//! filtered port costs at most one timeout.

use async_trait::async_trait;
use std::time::Duration;

use crate::domain::web::ports::PortScanner;

pub struct TcpPortScanner;

#[async_trait]
impl PortScanner for TcpPortScanner {
    async fn open_ports(&self, host: &str, ports: &[u16], timeout: Duration) -> Vec<u16> {
        let mut open = Vec::new();
        for &port in ports {
            if tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
                .await
                .ok()
                .and_then(|result| result.ok())
                .is_some()
            {
                open.push(port);
            }
        }
        open
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reports_only_listening_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let open_port = listener.local_addr().expect("addr").port();
        let closed_port = if open_port == 9 { 10 } else { 9 };

        let scanner = TcpPortScanner;
        let ports = [open_port, closed_port];
        let found = scanner
            .open_ports("127.0.0.1", &ports, Duration::from_millis(500))
            .await;
        assert!(found.contains(&open_port), "open port missed: {:?}", found);
        assert!(
            !found.contains(&closed_port),
            "closed port reported: {:?}",
            found
        );
    }
}
