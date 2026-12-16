//! Helpers shared by the integration tests.

/// Checks that `response` has the CSP of an error page.
pub fn assert_error_page_csp(response: &reqwest::Response) {
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(csp.starts_with("default-src 'none'; style-src 'sha256-"));
    assert!(csp.contains("; script-src 'sha256-"));
    assert!(!csp.contains("unsafe-inline"));
}
