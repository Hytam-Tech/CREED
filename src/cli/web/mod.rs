use colored::*;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::domain::web::auth::AuthContext;
use crate::domain::web::engagement::{Engagement, Profile};
use crate::domain::web::ports::FindingsStore;
use crate::domain::web::scope::Scope;
use crate::infra::web::dns::doh::DohResolver;
use crate::infra::web::dns::system::SystemResolver;
use crate::infra::web::egress::tor::TorClientFactory;
use crate::infra::web::fetch::http::{HttpTransport, HttpTransportFactory};
use crate::infra::web::notify::{
    MultiNotifier, RateLimitedNotifier, TelegramNotifier, WebhookNotifier,
};
use crate::infra::web::report;
use crate::infra::web::secrets::CreedSecrets;
use crate::infra::web::source::certstream::CertStreamSource;
use crate::infra::web::source::internetdb::InternetDbSource;
use crate::infra::web::source::inventory::{InventorySource, StaticSource};
use crate::infra::web::source::origin::{
    CrtShDiscovery, HackerTargetDiscovery, OtxDiscovery, RapidDnsDiscovery, UrlScanDiscovery,
};
use crate::infra::web::source::tranco::TrancoSkipList;
use crate::infra::web::source::urlscan::{QUERIES, UrlScanSource};
use crate::infra::web::store::sqlite::SqliteStore;
use crate::usecase::web::diff as diff_engine;
use crate::usecase::web::discover;
use crate::usecase::web::run_hunt::{self, HuntConfig, HuntDeps};
use crate::usecase::web::run_scan::{ScanConfig, ScanDeps, execute};

pub async fn run(args: &[String]) -> ExitCode {
    let result = match args.first().map(String::as_str) {
        Some("scan") => scan(&args[1..]).await,
        Some("report") => report_cmd(&args[1..]).await,
        Some("hunt") => hunt_command(&args[1..]).await,
        Some("diff") => diff_cmd(&args[1..]).await,
        Some("discover") => discover_cmd(&args[1..]).await,
        Some("verify") => verify_cmd(&args[1..]).await,
        Some("explain") => explain_cmd(&args[1..]).await,
        Some("help") | Some("-h") | Some("--help") | None => {
            print_help(HelpScope::All);
            Ok(())
        }
        Some(other) => Err(format!("unknown web subcommand '{}'", other)),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{} {}", "[!]".red().bold(), message);
            ExitCode::FAILURE
        }
    }
}

mod args;
mod commands;
mod help;
mod hunt;
pub use args::*;
pub use commands::*;
pub use help::*;
pub use hunt::*;

#[cfg(test)]
#[path = "../web_tests.rs"]
mod tests;
