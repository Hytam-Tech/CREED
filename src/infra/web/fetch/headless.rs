//! Headless browser fallback for JS challenges. Opt-in (`--headless`): when the
//! origin answers with a CDN/bot challenge, re-fetch the page through a system
//! browser in `--dump-dom` mode so the challenge script runs and the rendered
//! document is what gets scanned. No browser engine is bundled — a system
//! Chromium/Chrome/Brave is used, and a missing one is a clear error at startup.

use std::time::Duration;

const CANDIDATES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "brave",
    "brave-browser",
    "microsoft-edge",
];

pub fn available() -> bool {
    browser().is_some()
}

fn browser() -> Option<String> {
    if let Ok(path) = std::env::var("CREED_BROWSER")
        && !path.trim().is_empty()
    {
        return Some(path);
    }
    CANDIDATES
        .iter()
        .find(|name| on_path(name))
        .map(|s| s.to_string())
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

pub async fn dump_dom(url: &str, timeout: Duration) -> Option<String> {
    dump_dom_with(&browser()?, url, timeout).await
}

async fn dump_dom_with(browser: &str, url: &str, timeout: Duration) -> Option<String> {
    let budget = timeout.as_millis().clamp(1_000, 20_000);
    let args = vec![
        "--headless=new".to_string(),
        "--disable-gpu".to_string(),
        "--no-sandbox".to_string(),
        "--disable-dev-shm-usage".to_string(),
        "--dump-dom".to_string(),
        "--hide-scrollbars".to_string(),
        "--mute-audio".to_string(),
        format!("--virtual-time-budget={}", budget),
        url.to_string(),
    ];
    let deadline = timeout + Duration::from_secs(10);
    let output = tokio::time::timeout(
        deadline,
        tokio::process::Command::new(browser)
            .args(&args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !output.status.success() {
        return None;
    }
    let dom = String::from_utf8_lossy(&output.stdout).into_owned();
    (!dom.trim().is_empty()).then_some(dom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn dump_dom_runs_the_given_browser_and_returns_its_document() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("fake-browser.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\necho '<html><body>rendered by fake browser</body></html>'\n",
        )
        .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let dom = dump_dom_with(
            script.to_str().expect("utf8"),
            "http://example.com/",
            Duration::from_secs(5),
        )
        .await;
        assert!(dom.unwrap().contains("rendered by fake browser"));
    }

    #[tokio::test]
    async fn a_missing_browser_yields_none() {
        let dom = dump_dom_with(
            "/nonexistent/creed-no-browser",
            "http://example.com/",
            Duration::from_secs(1),
        )
        .await;
        assert!(dom.is_none());
    }

    /// Real-browser proof, ignored by default so `cargo test` stays hermetic.
    /// Run with `cargo test headless -- --ignored` on a machine with Chromium.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires a system Chromium and starts a local HTTP server"]
    async fn a_real_browser_executes_the_page_script() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buffer = [0u8; 1024];
                let _ = socket.read(&mut buffer).await;
                let body = "<html><body><div id=\"out\">before</div>\
                    <script>document.getElementById('out').textContent='RENDERED-BY-JS'</script>\
                    </body></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        if !available() {
            println!("no browser on PATH; skipping");
            return;
        }

        let dom = dump_dom(&format!("http://{addr}/"), Duration::from_secs(10))
            .await
            .expect("dom");
        assert!(dom.contains("RENDERED-BY-JS"), "script did not run: {dom}");
    }
}
