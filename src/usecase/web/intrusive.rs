//! Opt-in intrusive checks: one default-credential attempt per known admin
//! panel, never a brute force. A finding is only raised on a positive
//! authenticated signal (an auth cookie, a panel body that only renders post
//! login, or a redirect off the login page) so a changed response is never
//! mistaken for access. A lockout response stops that panel immediately.

use crate::domain::web::ports::{FetchRequest, FetchResponse, HttpMethod, Transport};

pub struct Panel {
    pub name: &'static str,
    pub login_path: &'static str,
    auth: PanelAuth,
    user: &'static str,
    pass: &'static str,
    success: Success,
}

enum PanelAuth {
    Basic,
    Form {
        user_field: &'static str,
        pass_field: &'static str,
    },
}

enum Success {
    AuthCookie(&'static str),
    BodyMarker(&'static str),
    Redirect,
}

pub fn panels() -> Vec<Panel> {
    vec![
        Panel {
            name: "Tomcat Manager",
            login_path: "/manager/html",
            auth: PanelAuth::Basic,
            user: "tomcat",
            pass: "tomcat",
            success: Success::BodyMarker("Tomcat Web Application Manager"),
        },
        Panel {
            name: "Grafana",
            login_path: "/login",
            auth: PanelAuth::Form {
                user_field: "user",
                pass_field: "password",
            },
            user: "admin",
            pass: "admin",
            success: Success::AuthCookie("grafana_session"),
        },
        Panel {
            name: "Jenkins",
            login_path: "/j_spring_security_check",
            auth: PanelAuth::Form {
                user_field: "j_username",
                pass_field: "j_password",
            },
            user: "admin",
            pass: "admin",
            success: Success::Redirect,
        },
        Panel {
            name: "Nacos",
            login_path: "/nacos/v1/auth/login",
            auth: PanelAuth::Form {
                user_field: "username",
                pass_field: "password",
            },
            user: "nacos",
            pass: "nacos",
            success: Success::BodyMarker("\"accessToken\""),
        },
        Panel {
            name: "WordPress",
            login_path: "/wp-login.php",
            auth: PanelAuth::Form {
                user_field: "log",
                pass_field: "pwd",
            },
            user: "admin",
            pass: "admin",
            success: Success::AuthCookie("wordpress_logged_in"),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelResult {
    Authenticated,
    LockedOut,
}

pub async fn attempt(
    transport: &dyn Transport,
    base_url: &str,
    panel: &Panel,
    timeout: std::time::Duration,
    max_body: usize,
) -> Option<PanelResult> {
    let url = format!("{}{}", base_url.trim_end_matches('/'), panel.login_path);
    let request = match panel.auth {
        PanelAuth::Basic => {
            let credential = base64_basic(panel.user, panel.pass);
            FetchRequest {
                method: HttpMethod::Get,
                body: None,
                url,
                timeout,
                max_body,
                headers: vec![("Authorization".to_string(), credential)],
            }
        }
        PanelAuth::Form {
            user_field,
            pass_field,
        } => {
            let body = format!(
                "{}={}&{}={}",
                urlencoding::encode(user_field),
                urlencoding::encode(panel.user),
                urlencoding::encode(pass_field),
                urlencoding::encode(panel.pass),
            );
            FetchRequest {
                method: HttpMethod::Post,
                body: Some(body),
                url,
                timeout,
                max_body,
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
            }
        }
    };

    let response = transport.fetch(&request).await.ok()?;

    if is_lockout(&response) {
        return Some(PanelResult::LockedOut);
    }
    if granted(panel, &response) {
        return Some(PanelResult::Authenticated);
    }
    None
}

fn granted(panel: &Panel, response: &FetchResponse) -> bool {
    match panel.success {
        Success::AuthCookie(prefix) => response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("set-cookie") && value.starts_with(prefix)
        }),
        Success::BodyMarker(marker) => {
            response.status == 200 && String::from_utf8_lossy(&response.body).contains(marker)
        }
        Success::Redirect => {
            (300..400).contains(&response.status)
                && header(&response.headers, "location")
                    .is_some_and(|location| !location.to_ascii_lowercase().contains("login"))
        }
    }
}

/// A lockout is an explicit refusal to keep trying: rate-limit status codes or a
/// body that names a lockout. Ordinary 401/403 is not a lockout.
fn is_lockout(response: &FetchResponse) -> bool {
    if response.status == 429 || response.status == 423 {
        return true;
    }
    let body = String::from_utf8_lossy(&response.body).to_ascii_lowercase();
    [
        "locked out",
        "too many",
        "try again later",
        "account is locked",
    ]
    .iter()
    .any(|marker| body.contains(marker))
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn base64_basic(user: &str, pass: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> FetchResponse {
        FetchResponse {
            status,
            final_url: "https://example.com/".to_string(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            body: body.to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        }
    }

    fn panel(name: &str) -> Panel {
        panels()
            .into_iter()
            .find(|panel| panel.name == name)
            .unwrap()
    }

    #[test]
    fn tomcat_marker_only_counts_on_the_authenticated_page() {
        let tomcat = panel("Tomcat Manager");
        assert!(granted(
            &tomcat,
            &response(200, &[], b"Tomcat Web Application Manager")
        ));
        assert!(!granted(&tomcat, &response(401, &[], b"Unauthorized")));
    }

    #[test]
    fn grafana_auth_cookie_is_required() {
        let grafana = panel("Grafana");
        assert!(granted(
            &grafana,
            &response(200, &[("set-cookie", "grafana_session=abc; Path=/")], b"")
        ));
        assert!(!granted(&grafana, &response(200, &[], b"login")));
    }

    #[test]
    fn jenkins_success_is_a_redirect_off_login() {
        let jenkins = panel("Jenkins");
        assert!(granted(&jenkins, &response(302, &[("location", "/")], b"")));
        assert!(!granted(
            &jenkins,
            &response(302, &[("location", "/loginError")], b"")
        ));
        assert!(!granted(&jenkins, &response(302, &[], b"")));
        assert!(!granted(&jenkins, &response(200, &[], b"<form>")));
    }

    #[test]
    fn nacos_requires_a_token_and_200() {
        let nacos = panel("Nacos");
        assert!(granted(
            &nacos,
            &response(200, &[], br#"{"accessToken":"x","tokenTtl":1}"#)
        ));
        assert!(!granted(
            &nacos,
            &response(403, &[], br#"{"accessToken":"x"}"#)
        ));
    }

    #[test]
    fn lockout_is_distinct_from_a_plain_rejection() {
        assert!(is_lockout(&response(429, &[], b"")));
        assert!(is_lockout(&response(200, &[], b"Too many attempts")));
        assert!(!is_lockout(&response(401, &[], b"invalid credentials")));
        assert!(!is_lockout(&response(403, &[], b"forbidden")));
    }

    #[test]
    fn basic_header_encodes_user_and_pass() {
        assert_eq!(
            base64_basic("tomcat", "tomcat"),
            "Basic dG9tY2F0OnRvbWNhdA=="
        );
    }
}
