pub mod certstream;
#[cfg(test)]
mod contract;
pub mod internetdb;
pub mod inventory;
pub mod origin;
pub mod tranco;
pub mod urlscan;

use crate::domain::web::hunt::normalize_host;
use crate::domain::web::target::{Scheme, Target};

pub const USER_AGENT: &str = "creed-web/0.1";

pub(crate) fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("source http client")
}

pub(crate) fn target_from_url(raw: &str) -> Option<Target> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let scheme = if raw.starts_with("http://") {
        Scheme::Http
    } else {
        Scheme::Https
    };
    let host = normalize_host(raw)?;
    Some(Target::new(host, scheme, None))
}
