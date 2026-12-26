pub mod auth;
pub mod checks;
pub mod cookie_intel;
pub mod cookie_verify;
pub mod cookies;
pub mod engagement;
pub mod finding;
pub mod hunt;
pub mod ports;
pub mod scope;
pub mod target;
pub mod validation;

use std::time::SystemTime;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub fn now_iso() -> String {
    OffsetDateTime::from(SystemTime::now())
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub fn iso_in_days(days: i64) -> String {
    (OffsetDateTime::now_utc() + time::Duration::days(days))
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
