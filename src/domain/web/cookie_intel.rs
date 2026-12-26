use std::net::Ipv4Addr;

/// Private IPv4 addresses embedded in a cookie value. Covers the F5 BIG-IP
/// persistence cookie encoding (`...ffff0a82053b...` -> 10.130.5.59) and plain
/// dotted IPv4 values.
pub fn internal_ips(name: &str, value: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if name.to_ascii_lowercase().starts_with("bigipserver") {
        let lower = value.to_ascii_lowercase();
        if let Some(index) = lower.find("ffff") {
            let hex = lower[index + 4..].chars().take(8).collect::<String>();
            if hex.len() == 8
                && let Ok(bits) = u32::from_str_radix(&hex, 16)
            {
                let ip = Ipv4Addr::from(bits);
                if !crate::domain::web::hunt::is_public_ipv4(ip) && !found.contains(&ip.to_string())
                {
                    found.push(ip.to_string());
                }
            }
        }
    }
    let mut token = String::new();
    let mut tokens: Vec<String> = Vec::new();
    for ch in value.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            token.push(ch);
        } else if !token.is_empty() {
            tokens.push(std::mem::take(&mut token));
        }
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    for candidate in tokens {
        let trimmed = candidate.trim_matches('.');
        if trimmed.split('.').count() != 4 {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>()
            && !crate::domain::web::hunt::is_public_ipv4(ip)
        {
            let rendered = ip.to_string();
            if !found.contains(&rendered) {
                found.push(rendered);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bigip_cookie_and_plain_private_ips() {
        let value = "rd1256o00000000000000000000ffff0a82053bo8080";
        assert_eq!(
            internal_ips("BIGipServer~pool", value),
            vec!["10.130.5.59".to_string()]
        );
        assert_eq!(
            internal_ips(
                "BIGipServer~pajakgoid_tenant~pajakgoid_app~pajakgoid-web_pool",
                "rd1256o00000000000000000000ffff0a82053bo8080"
            ),
            vec!["10.130.5.59".to_string()]
        );
        assert_eq!(
            internal_ips("backend", "host=10.128.14.184;x=1"),
            vec!["10.128.14.184".to_string()]
        );
        assert!(internal_ips("sid", "abc123").is_empty());
        assert!(internal_ips("endpoint", "8.8.8.8").is_empty());
    }
}
