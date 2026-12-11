#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value_present: bool,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub max_age: Option<i64>,
}

pub fn parse_set_cookie(raw: &str) -> Option<Cookie> {
    let mut parts = raw.split(';');
    let pair = parts.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }

    let mut cookie = Cookie {
        name: name.to_string(),
        value_present: !value.trim().is_empty(),
        secure: false,
        http_only: false,
        same_site: None,
        domain: None,
        path: None,
        max_age: None,
    };

    for attribute in parts {
        let attribute = attribute.trim();
        if attribute.is_empty() {
            continue;
        }
        let (key, value) = match attribute.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (attribute, None),
        };
        match key.to_ascii_lowercase().as_str() {
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" => cookie.same_site = value.map(|value| value.to_ascii_lowercase()),
            "domain" => cookie.domain = value.map(|value| value.to_ascii_lowercase()),
            "path" => cookie.path = value.map(str::to_string),
            "max-age" => cookie.max_age = value.and_then(|value| value.parse::<i64>().ok()),
            _ => {}
        }
    }

    Some(cookie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags_case_insensitively() {
        let cookie = parse_set_cookie(
            "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
        )
        .expect("cookie");
        assert_eq!(cookie.name, "session");
        assert!(cookie.secure);
        assert!(cookie.http_only);
        assert_eq!(cookie.same_site.as_deref(), Some("lax"));
        assert_eq!(cookie.path.as_deref(), Some("/"));
        assert_eq!(cookie.max_age, Some(3600));
    }

    #[test]
    fn parses_domain_and_missing_flags() {
        let cookie =
            parse_set_cookie("tracker=xyz; Domain=.example.com; SameSite=None").expect("cookie");
        assert!(!cookie.secure);
        assert!(!cookie.http_only);
        assert_eq!(cookie.same_site.as_deref(), Some("none"));
        assert_eq!(cookie.domain.as_deref(), Some(".example.com"));
    }

    #[test]
    fn rejects_malformed_pairs() {
        assert!(parse_set_cookie("novalue").is_none());
        assert!(parse_set_cookie("=value").is_none());
        assert!(parse_set_cookie("").is_none());
    }
}
