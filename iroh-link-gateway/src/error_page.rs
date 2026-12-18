//! Shows failures to browsers as pages that can try again by themselves.

use std::time::Duration;

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};

use crate::{ErrorKind, HttpError, html_escape};

/// When to try again after a failure that should pass within seconds.
pub(crate) const RETRY_SOON: Duration = Duration::from_secs(10);

/// When to try again while no Mainline node answers.
pub(crate) const RETRY_NOT_CONNECTED: Duration = Duration::from_secs(5);

/// Styles of the error pages.
const PAGE_CSS: &str = include_str!("page.css");

/// Lets the page's own script and style run, and nothing else.
///
/// Error pages come from the gateway, not from content, so they do not need
/// the sandbox of path routes, which would stop the refresh. A test checks
/// that the hashes match [`PAGE_CSS`] and [`RELOAD_SCRIPT`].
const CSP: HeaderValue = HeaderValue::from_static(concat!(
    "default-src 'none'; ",
    "style-src 'sha256-H4N46e//IezAZPrc8c1GWgxHrwyGyPuy/I7NjqvRA/Q='; ",
    "script-src 'sha256-V9fIvFas0BVvA6K4lMagen2fZMoGnHluJyvF/HbR6Pk='",
));

/// Reloads the page with backoff, starting at the delay in `data-retry`.
///
/// It stops after five reloads, counted per address in `sessionStorage`. Only a
/// reload within 15 minutes of the last error page keeps the count.
const RELOAD_SCRIPT: &str = r#"
(() => {
  const maxReloads = 5;
  const maxDelay = 300;
  const forgetMs = 15 * 60 * 1000;
  const key = "iroh-link-reloads " + location.href;
  const status = document.getElementById("reload");
  let reloads = 0;
  try {
    const saved = JSON.parse(sessionStorage.getItem(key));
    const reloaded = performance.getEntriesByType("navigation")[0]?.type === "reload";
    if (reloaded && saved && Date.now() - saved.at < forgetMs) reloads = saved.reloads;
    if (reloads >= maxReloads) {
      sessionStorage.removeItem(key);
      status.textContent = `Stopped trying again after ${maxReloads} attempts.`;
      return;
    }
    sessionStorage.setItem(key, JSON.stringify({ reloads: reloads + 1, at: Date.now() }));
  } catch {
    return;
  }
  let left = Math.min(Number(status.dataset.retry) * 2 ** reloads, maxDelay);
  const show = () => { status.textContent = `Trying again in ${left} s.`; };
  show();
  // Reload once: a second reload would cancel the first, and the page
  // would never get its slow answer.
  const timer = setInterval(() => {
    left -= 1;
    if (left > 0) return show();
    clearInterval(timer);
    status.textContent = new URLSearchParams(location.search).has("download")
      ? "Trying again. If the download starts, you can close this page."
      : "Trying again now.";
    location.reload();
  }, 1000);
})();
"#;

/// Turns a failure into a page for requests that accept HTML.
///
/// Other clients, such as media elements and `curl`, keep the plain text
/// reason.
///
/// A `?download` request gets a failure that can pass as 503, with its
/// `Retry-After`. Download managers, such as Android's, retry only that
/// status, and give up on a 404, 502 or 504.
pub(crate) async fn render_failures(request: Request, next: Next) -> Response {
    let wants_html = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|accept| accept.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let download = crate::has_flag(request.uri().query(), "download");
    let mut response = next.run(request).await;
    let Some(failure) = response.extensions_mut().remove::<HttpError>() else {
        return response;
    };
    if download && failure.retry.is_some() {
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    }
    // The body depends on `Accept`.
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("accept"));
    if !wants_html {
        return response;
    }
    let page = render(response.status(), &failure);
    let headers = response.headers_mut();
    headers.remove(header::CONTENT_LENGTH);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, CSP);
    *response.body_mut() = Body::from(page);
    response
}

/// Renders the page for `failure`, in the style of a browser's own error pages.
///
/// The headline says what happened in plain words. The gateway's reason
/// follows, then the status as a small code line.
fn render(status: StatusCode, failure: &HttpError) -> String {
    let headline = headline(status, failure.kind);
    let mut message = html_escape(&failure.message);
    if let Some(first) = message.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let code = status.as_str();
    let (reload_line, reload) = match failure.retry {
        Some(retry) => (
            format!(
                "<p class=\"meta\" id=\"reload\" data-retry=\"{}\"></p>\n",
                retry.as_secs().max(1)
            ),
            format!("<script>{RELOAD_SCRIPT}</script>\n"),
        ),
        None => (String::new(), String::new()),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{headline}</title>
<style>{PAGE_CSS}</style>
<main>
<h1>{headline}</h1>
<p>{message}</p>
{reload_line}<p class="code">HTTP ERROR {code}</p>
<a class="button" href="">Try again</a>
</main>
{reload}</html>
"#
    )
}

/// Returns the headline for a failure of `kind` with `status`.
fn headline(status: StatusCode, kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::MissingPath => "This page can't be found",
        ErrorKind::Unavailable => "This content isn't available right now",
        ErrorKind::General if status == StatusCode::BAD_REQUEST => "This link isn't valid",
        ErrorKind::General => "This site can't be reached",
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64;
    use sha2::{Digest, Sha256};

    use super::*;

    fn failure(retry: Option<Duration>) -> HttpError {
        match retry {
            Some(retry) => {
                HttpError::transient(StatusCode::SERVICE_UNAVAILABLE, "no <packet>", retry)
            }
            None => HttpError::new(StatusCode::NOT_FOUND, "no <packet>"),
        }
    }

    #[test]
    fn the_message_is_escaped() {
        let page = render(StatusCode::NOT_FOUND, &failure(None));
        assert!(page.contains("<p>No &lt;packet&gt;</p>"));
        assert!(page.contains("<h1>This site can't be reached</h1>"));
        assert!(page.contains("HTTP ERROR 404"));
    }

    #[test]
    fn a_transient_failure_reloads_with_backoff() {
        let page = render(
            StatusCode::SERVICE_UNAVAILABLE,
            &failure(Some(Duration::from_secs(5))),
        );
        assert!(page.contains("data-retry=\"5\""));
        assert!(page.contains(RELOAD_SCRIPT));
        assert!(!page.contains("http-equiv=\"refresh\""));
    }

    #[test]
    fn a_permanent_failure_does_not_reload() {
        let page = render(StatusCode::UNPROCESSABLE_ENTITY, &failure(None));
        assert!(!page.contains("<script>"));
        assert!(page.contains("Try again"));
    }

    #[tokio::test]
    async fn a_download_gets_a_failure_that_can_pass_as_503() {
        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::get(|| async {
                    crate::HttpError::transient(StatusCode::BAD_GATEWAY, "gone", RETRY_SOON)
                }),
            )
            .route(
                "/missing",
                axum::routing::get(|| async {
                    crate::HttpError::new(StatusCode::NOT_FOUND, "missing")
                }),
            )
            .layer(axum::middleware::from_fn(render_failures));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::new();
        let get = |path: &str| client.get(format!("http://{addr}{path}")).send();
        let download = get("/?download").await.expect("download request");
        assert_eq!(download.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(download.headers()[header::RETRY_AFTER], "10");
        let other = get("/").await.expect("plain request");
        assert_eq!(other.status(), StatusCode::BAD_GATEWAY);
        let missing = get("/missing?download").await.expect("missing download");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert!(missing.headers().get(header::RETRY_AFTER).is_none());
    }

    #[test]
    fn the_csp_allows_the_inline_style_and_script() {
        let page = render(
            StatusCode::SERVICE_UNAVAILABLE,
            &failure(Some(Duration::from_secs(5))),
        );
        let csp = CSP;
        let csp = csp.to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        for (open, close) in [("<style>", "</style>"), ("<script>", "</script>")] {
            let (_, rest) = page.split_once(open).unwrap();
            let (inline, _) = rest.split_once(close).unwrap();
            let hash = BASE64.encode(&Sha256::digest(inline));
            assert!(
                csp.contains(&format!("'sha256-{hash}'")),
                "{open} needs 'sha256-{hash}' in the CSP"
            );
        }
    }

    #[test]
    fn the_headline_names_the_failure() {
        let missing = render(StatusCode::NOT_FOUND, &crate::PATH_NOT_FOUND);
        assert!(missing.contains("<h1>This page can't be found</h1>"));
        let invalid = HttpError::new(StatusCode::BAD_REQUEST, "invalid z-base-32 BLAKE3 hash");
        let invalid = render(StatusCode::BAD_REQUEST, &invalid);
        assert!(invalid.contains("<h1>This link isn't valid</h1>"));
        let other = HttpError::new(StatusCode::NOT_FOUND, "path not found in collection");
        let other = render(StatusCode::NOT_FOUND, &other);
        assert!(other.contains("<h1>This site can't be reached</h1>"));
        let unavailable = HttpError::no_provider(iroh_blobs::Hash::new(b"content"));
        let unavailable = render(StatusCode::SERVICE_UNAVAILABLE, &unavailable);
        assert!(unavailable.contains("<h1>This content isn't available right now</h1>"));
        assert!(unavailable.contains("data-retry=\"10\""));
    }
}
