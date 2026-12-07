use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbTarget {
    pub scheme: String,
    pub user: Option<String>,
    pub pass: String,
    pub host: String,
    pub port: u16,
    pub dbname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpProbe {
    Reachable,
    Unreachable(String),
    Blocked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisProbe {
    Accepted(String),
    Rejected(String),
    Reachable(String),
    Unreachable(String),
    Blocked(String),
}

fn default_port(scheme: &str) -> Option<u16> {
    Some(match scheme {
        "postgres" | "postgresql" => 5432,
        "mysql" => 3306,
        "mongodb" | "mongodb+srv" => 27017,
        "redis" => 6379,
        "rediss" => 6380,
        "sqlserver" => 1433,
        "amqp" => 5672,
        "amqps" => 5671,
        "smtp" => 25,
        "smtps" => 465,
        "clickhouse" => 8123,
        "http" => 80,
        "https" => 443,
        _ => return None,
    })
}

pub fn parse_db_target(uri: &str) -> Option<DbTarget> {
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_lowercase();
    let (authority, remainder) = match rest.split_once('/') {
        Some((a, r)) => (a, r),
        None => (rest, ""),
    };
    let dbname = {
        let d = remainder.split(['?', '#']).next().unwrap_or("");
        if d.is_empty() {
            None
        } else {
            Some(d.to_string())
        }
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (user, pass) = match userinfo {
        Some(u) => {
            let (name, pw) = u.split_once(':')?;
            (
                if name.is_empty() {
                    None
                } else {
                    Some(name.to_string())
                },
                pw.to_string(),
            )
        }
        None => (None, String::new()),
    };

    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .or_else(|| default_port(&scheme))
            .unwrap_or(0);
        (h.to_string(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (host_port.to_string(), default_port(&scheme).unwrap_or(0)),
        }
    } else {
        (host_port.to_string(), default_port(&scheme).unwrap_or(0))
    };

    if host.is_empty() || port == 0 {
        return None;
    }
    Some(DbTarget {
        scheme,
        user,
        pass,
        host,
        port,
        dbname,
    })
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    !(v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        || (octets[0] == 100 && (64..128).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] == 0)
}

async fn resolve_public(host: &str, port: u16) -> Result<SocketAddr, TcpProbe> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| TcpProbe::Blocked(format!("resolve failed: {}", e)))?;
    let mut found_blocked = false;
    for addr in addrs {
        if is_public_ip(addr.ip()) {
            return Ok(addr);
        }
        found_blocked = true;
    }
    if found_blocked {
        Err(TcpProbe::Blocked("non-public address".to_string()))
    } else {
        Err(TcpProbe::Blocked("no address".to_string()))
    }
}

pub async fn require_public_host(host: &str, port: u16) -> Result<SocketAddr, String> {
    resolve_public(host, port)
        .await
        .map_err(|probe| match probe {
            TcpProbe::Blocked(msg) => msg,
            other => format!("{:?}", other),
        })
}

pub async fn probe_tcp(target: &DbTarget, timeout: Duration) -> TcpProbe {
    let addr = match resolve_public(&target.host, target.port).await {
        Ok(addr) => addr,
        Err(probe) => return probe,
    };
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => TcpProbe::Reachable,
        Ok(Err(e)) => TcpProbe::Unreachable(e.to_string()),
        Err(_) => TcpProbe::Unreachable("connection timed out".to_string()),
    }
}

fn resp_array(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn tls_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(std::sync::Arc::new(config))
    })
}

async fn connect_public(target: &DbTarget, timeout: Duration) -> Result<TcpStream, RedisProbe> {
    let addr = match resolve_public(&target.host, target.port).await {
        Ok(addr) => addr,
        Err(probe) => {
            return Err(match probe {
                TcpProbe::Blocked(msg) => RedisProbe::Blocked(msg),
                other => RedisProbe::Unreachable(format!("{:?}", other)),
            });
        }
    };
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(RedisProbe::Unreachable(e.to_string())),
        Err(_) => Err(RedisProbe::Unreachable("connection timed out".to_string())),
    }
}

pub async fn probe_redis(target: &DbTarget, timeout: Duration) -> RedisProbe {
    let stream = match connect_public(target, timeout).await {
        Ok(stream) => stream,
        Err(probe) => return probe,
    };
    probe_redis_over(stream, target, timeout).await
}

pub async fn probe_redis_tls(target: &DbTarget, timeout: Duration) -> RedisProbe {
    let tcp = match connect_public(target, timeout).await {
        Ok(stream) => stream,
        Err(probe) => return probe,
    };
    let server_name = match ServerName::try_from(target.host.clone()) {
        Ok(name) => name,
        Err(_) => {
            return RedisProbe::Blocked(format!("not a valid TLS server name: {}", target.host));
        }
    };
    let stream =
        match tokio::time::timeout(timeout, tls_connector().connect(server_name, tcp)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return RedisProbe::Unreachable(format!("TLS handshake failed: {}", e)),
            Err(_) => return RedisProbe::Unreachable("TLS handshake timed out".to_string()),
        };
    probe_redis_over(stream, target, timeout).await
}

async fn probe_redis_over<S>(stream: S, target: &DbTarget, timeout: Duration) -> RedisProbe
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let auth: Vec<u8> = match &target.user {
        Some(user) => resp_array(&["AUTH", user, &target.pass]),
        None => resp_array(&["AUTH", &target.pass]),
    };
    if write_half.write_all(&auth).await.is_err() {
        return RedisProbe::Unreachable("write failed".to_string());
    }

    let mut line = String::new();
    let read = tokio::time::timeout(timeout, reader.read_line(&mut line)).await;
    match read {
        Ok(Ok(0)) => return RedisProbe::Unreachable("server closed connection".to_string()),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return RedisProbe::Unreachable(e.to_string()),
        Err(_) => return RedisProbe::Reachable("AUTH timed out (service reachable)".to_string()),
    }

    if let Some(err) = line.trim_end().strip_prefix('-') {
        return RedisProbe::Rejected(err.to_string());
    }
    if !line.starts_with('+') {
        return RedisProbe::Reachable(format!("unexpected AUTH reply: {}", line.trim()));
    }

    if write_half.write_all(&resp_array(&["PING"])).await.is_err() {
        return RedisProbe::Reachable("AUTH ok, PING write failed".to_string());
    }
    line.clear();
    match tokio::time::timeout(timeout, reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 && line.starts_with("+PONG") => {
            RedisProbe::Accepted("AUTH accepted, PONG received".to_string())
        }
        Ok(Ok(n)) if n > 0 && line.starts_with('-') => {
            RedisProbe::Rejected(line.trim().trim_start_matches('-').to_string())
        }
        Ok(Ok(_)) => RedisProbe::Reachable(format!("AUTH ok, PING reply: {}", line.trim())),
        Ok(Err(e)) => RedisProbe::Reachable(format!("AUTH ok, PING error: {}", e)),
        Err(_) => RedisProbe::Reachable("AUTH ok, PING timed out".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_pass_host_port_and_defaults() {
        let t =
            parse_db_target("postgresql://svc:K9x!mP2qR7vL@prod.db.acme-corp.net/main").unwrap();
        assert_eq!(t.scheme, "postgresql");
        assert_eq!(t.user.as_deref(), Some("svc"));
        assert_eq!(t.pass, "K9x!mP2qR7vL");
        assert_eq!(t.host, "prod.db.acme-corp.net");
        assert_eq!(t.port, 5432);
        assert_eq!(t.dbname.as_deref(), Some("main"));

        let r = parse_db_target("redis://:K9x!mP2qR7vL@cache.acme-corp.net:6380/0").unwrap();
        assert_eq!(r.user, None);
        assert_eq!(r.port, 6380);

        let c = parse_db_target("clickhouse://svc:K9x!mP2qR7vL@ch.acme-corp.net/db").unwrap();
        assert_eq!(c.port, 8123);
    }

    #[test]
    fn keeps_colons_inside_the_password() {
        let t = parse_db_target("mysql://u:a:b:c@db.acme-corp.net:3306/x").unwrap();
        assert_eq!(t.user.as_deref(), Some("u"));
        assert_eq!(t.pass, "a:b:c");
    }

    #[test]
    fn rejects_internal_and_reserved_addresses() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.1.2.3".parse().unwrap()));
        assert!(!is_public_ip("172.16.0.1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_ip("169.254.1.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.1.1".parse().unwrap()));
        assert!(!is_public_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fd00::1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_public_ip("93.184.216.34".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn resp_array_encodes_lengths() {
        assert_eq!(resp_array(&["PING"]).as_slice(), b"*1\r\n$4\r\nPING\r\n");
        assert_eq!(
            resp_array(&["AUTH", "u", "p"]).as_slice(),
            b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$1\r\np\r\n"
        );
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_db_target("not a uri").is_none());
        assert!(parse_db_target("postgres://user@host").is_none());
        assert!(parse_db_target("postgres://u:p@/db").is_none());
    }
}
