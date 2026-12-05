//! Top-level navigation policy for every packaged WebView.
//!
//! The application document is the only content that may occupy a SSHBoss
//! window. A window that showed a remote page would be a page the user has no
//! reason to distrust, drawn by the process that holds the vault, the SSH keys
//! and every IPC command — and because the shipped CSP allows inline scripts,
//! the page's own markup is not a defense either. So navigation is refused
//! unless the target is the application's own origin.
//!
//! This is deliberately a predicate over a URL string rather than webview code:
//! it runs in every build (including plain `cargo test`, with no WebView
//! toolkit installed), and the packaged shell only has to hand the URL to it.

/// Whether a packaged WebView may navigate to `raw_url`.
///
/// Allowed:
/// * the application's own bundled document — `tauri://localhost` on Linux and
///   macOS, `https://tauri.localhost` on Windows and Android, and the
///   `http://tauri.localhost` form the webview uses when the HTTP scheme is
///   requested explicitly;
/// * a `blob:` URL whose embedded origin is one of those, which is how the page
///   hands an encrypted backup or a desktop ticket to the download manager;
/// * in a debug build only, a loopback `http(s)` URL, so `tauri dev` can serve
///   the page from its development server. A packaged release build never
///   allows this.
///
/// Everything else — a remote origin, `javascript:`, `data:`, `file:`, a bare
/// `blob:` with no origin, a same-scheme lookalike host — is refused.
pub fn allow_webview_navigation(raw_url: &str) -> bool {
    let Ok(url) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    if url.cannot_be_a_base() && url.scheme() != "blob" {
        // `javascript:`, `data:` and friends parse as opaque non-base URLs.
        return false;
    }
    if is_application_origin(&url) {
        return true;
    }
    if url.scheme().eq_ignore_ascii_case("blob") {
        // `Url` keeps the embedded origin as the path of an opaque URL, so the
        // inner URL is parsed and held to the same rule as a navigation.
        let inner = url.as_str().strip_prefix("blob:").unwrap_or_default();
        return url::Url::parse(inner).is_ok_and(|parsed| is_application_origin(&parsed));
    }
    // A debug build may point the webview at the development server; a packaged
    // build may not, and `cfg!(debug_assertions)` is exactly that distinction.
    if cfg!(debug_assertions) && matches!(url.scheme(), "http" | "https") {
        return matches!(url.host_str(), Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1"));
    }
    false
}

/// Whether `url` is the origin the packaged application serves its own document
/// from on some supported platform.
fn is_application_origin(url: &url::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "tauri" => host.eq_ignore_ascii_case("localhost"),
        "https" | "http" => host.eq_ignore_ascii_case("tauri.localhost"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::allow_webview_navigation;

    /// The application's own document has to load on every platform the shell
    /// ships for, or the packaged window shows nothing at all.
    #[test]
    fn the_bundled_document_loads_on_every_platform() {
        for url in [
            "tauri://localhost/index.html",
            "tauri://localhost/",
            "https://tauri.localhost/index.html",
            "http://tauri.localhost/index.html",
            "tauri://localhost/assets/sshboss-core.iife.js",
        ] {
            assert!(allow_webview_navigation(url), "{url}");
        }
    }

    /// Encrypted backups and desktop tickets reach the download manager as
    /// `blob:` URLs minted from the application's own origin.
    #[test]
    fn downloads_from_the_application_origin_are_allowed() {
        assert!(allow_webview_navigation(
            "blob:https://tauri.localhost/6f1c1b90-6a0e-4a4e-9a5a-3c0d0b6a1a1a"
        ));
        assert!(allow_webview_navigation(
            "blob:tauri://localhost/6f1c1b90-6a0e-4a4e-9a5a-3c0d0b6a1a1a"
        ));
    }

    /// Anything that is not the application's own document is refused, including
    /// the lookalikes that a prefix or substring check would let through.
    #[test]
    fn every_other_destination_is_refused() {
        for url in [
            "",
            "   ",
            "not a url",
            "https://evil.example.test/",
            "http://evil.example.test/index.html",
            "https://tauri.localhost.evil.example.test/",
            "https://evil.example.test/?next=https://tauri.localhost/",
            "tauri://evil.example.test/index.html",
            "tauri://localhost@evil.example.test/",
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "blob:https://evil.example.test/uuid",
            "blob:",
            "blob:not-a-url",
            "about:blank",
            "ftp://example.test/file",
            "sftp://example.test/",
            "sshboss://example.test/",
            "//evil.example.test/",
        ] {
            assert!(!allow_webview_navigation(url), "{url} must be refused");
        }
    }

    /// The loopback allowance exists for `tauri dev` only. A packaged build is a
    /// release build, so this asserts the distinction the predicate relies on
    /// instead of leaving it implicit.
    #[test]
    fn loopback_development_urls_follow_the_build_profile() {
        for url in ["http://localhost:1420/index.html", "http://127.0.0.1:1420/"] {
            assert_eq!(allow_webview_navigation(url), cfg!(debug_assertions), "{url}");
        }
        // Never a loopback URL with a different origin's name in it.
        assert!(!allow_webview_navigation("http://localhost.evil.example.test:1420/"));
        assert!(!allow_webview_navigation("http://evil.example.test/#http://localhost:1420"));
    }
}
