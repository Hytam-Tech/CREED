//! Client authentication context for an engagement scan. Credentials live as raw
//! header pairs and ride on every request the transport permits; the transport
//! attaches them only to in-scope hosts (it rejects out-of-scope redirects) and
//! drops them outright on a Tor circuit, so a client secret never leaves through
//! an exit node.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthContext {
    headers: Vec<(String, String)>,
}

impl AuthContext {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_parts(
        headers: &[String],
        cookies: &[String],
        bearer: Option<&str>,
    ) -> Result<Self, String> {
        let mut out: Vec<(String, String)> = Vec::new();

        for raw in headers {
            let (name, value) = raw
                .split_once(':')
                .ok_or_else(|| format!("--header must be 'Name: Value', got '{}'", raw))?;
            let name = name.trim();
            if name.is_empty() {
                return Err(format!("--header has an empty name: '{}'", raw));
            }
            if !is_token(name) {
                return Err(format!("--header has an invalid name: '{}'", name));
            }
            if has_control(value) {
                return Err(format!("--header '{}' has a control character", name));
            }
            out.push((name.to_string(), value.trim().to_string()));
        }

        if !cookies.is_empty() {
            let mut jar = Vec::with_capacity(cookies.len());
            for cookie in cookies {
                if has_control(cookie) {
                    return Err("--cookie has a control character".to_string());
                }
                let (name, _) = cookie
                    .split_once('=')
                    .ok_or_else(|| format!("--cookie must be 'name=value', got '{}'", cookie))?;
                if name.trim().is_empty() {
                    return Err(format!("--cookie has an empty name: '{}'", cookie));
                }
                jar.push(cookie.trim().to_string());
            }
            out.push(("Cookie".to_string(), jar.join("; ")));
        }

        if let Some(token) = bearer {
            let token = token.trim();
            if token.is_empty() {
                return Err("--bearer token is empty".to_string());
            }
            if has_control(token) {
                return Err("--bearer token has a control character".to_string());
            }
            out.push(("Authorization".to_string(), format!("Bearer {}", token)));
        }

        Ok(Self { headers: out })
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            matches!(byte,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                    | b'^' | b'_' | b'`' | b'|' | b'~'
                    | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
        })
}

/// Any CR/LF or other control byte in a value would allow header injection.
fn has_control(value: &str) -> bool {
    value
        .bytes()
        .any(|byte| byte < 0x20 && byte != b'\t' || byte == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_header_cookie_and_bearer() {
        let auth = AuthContext::from_parts(
            &["X-Api-Key: abc".to_string()],
            &["session=deadbeef".to_string(), "theme=dark".to_string()],
            Some("tok-123"),
        )
        .expect("auth");
        assert_eq!(
            auth.headers(),
            &[
                ("X-Api-Key".to_string(), "abc".to_string()),
                (
                    "Cookie".to_string(),
                    "session=deadbeef; theme=dark".to_string()
                ),
                ("Authorization".to_string(), "Bearer tok-123".to_string()),
            ]
        );
    }

    #[test]
    fn rejects_malformed_entries() {
        assert!(AuthContext::from_parts(&["no-colon".to_string()], &[], None).is_err());
        assert!(AuthContext::from_parts(&[" : v".to_string()], &[], None).is_err());
        assert!(AuthContext::from_parts(&[], &["no-equals".to_string()], None).is_err());
        assert!(AuthContext::from_parts(&[], &[], Some("  ")).is_err());
    }

    #[test]
    fn rejects_header_injection_and_bad_names() {
        assert!(AuthContext::from_parts(&["X: a\r\nEvil: 1".to_string()], &[], None).is_err());
        assert!(AuthContext::from_parts(&["Bad Name: v".to_string()], &[], None).is_err());
        assert!(AuthContext::from_parts(&[], &["session=a\nb".to_string()], None).is_err());
        assert!(AuthContext::from_parts(&[], &[], Some("tok\r\nX: y")).is_err());
    }

    #[test]
    fn empty_context_has_no_headers() {
        assert!(AuthContext::empty().is_empty());
        assert!(
            AuthContext::from_parts(&[], &[], None)
                .expect("auth")
                .is_empty()
        );
    }
}
