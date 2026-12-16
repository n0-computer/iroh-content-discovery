//! Shows failures to browsers as pages that can try again by themselves.

use std::{borrow::Cow, time::Duration};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};

use crate::{PATH_NOT_FOUND, html_escape};

/// When to try again after a failure that should pass within seconds.
pub(crate) const RETRY_SOON: Duration = Duration::from_secs(10);

/// When to try again while no Mainline node answers.
pub(crate) const RETRY_NOT_CONNECTED: Duration = Duration::from_secs(5);

/// Styles of the error pages.
const PAGE_CSS: &str = include_str!("page.css");

/// Reloads of one page before it stops trying again.
const MAX_RELOADS: u32 = 5;

/// Longest pause before a reload.
const MAX_RELOAD_DELAY: Duration = Duration::from_secs(300);

/// Time after which a page forgets its earlier reloads.
///
/// A tab that failed an hour ago, then worked, and fails again starts over.
const RELOADS_FORGOTTEN_AFTER: Duration = Duration::from_secs(900);

/// Lets scripts and styles inline in the page run, and nothing else.
///
/// Error pages come from the gateway, not from content, so they do not need
/// the sandbox of path routes, which would stop the refresh.
const CSP: HeaderValue = HeaderValue::from_static(
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
);

/// A failure as `HttpError` describes it, kept for [`html`].
#[derive(Debug, Clone)]
pub(crate) struct Failure {
    pub(crate) message: Cow<'static, str>,
    pub(crate) retry: Option<Duration>,
}

/// Turns a failure into a page for requests that accept HTML.
///
/// Other clients, such as media elements and `curl`, keep the plain text
/// reason.
///
/// A `?download` request gets a failure that can pass as 503, with its
/// `Retry-After`. Download managers, such as Android's, retry only that
/// status, and give up on a 404, 502 or 504.
pub(crate) async fn html(request: Request, next: Next) -> Response {
    let wants_html = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|accept| accept.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let download = crate::has_flag(request.uri().query(), "download");
    let mut response = next.run(request).await;
    let Some(failure) = response.extensions_mut().remove::<Failure>() else {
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
fn render(status: StatusCode, failure: &Failure) -> String {
    let headline = headline(status, &failure.message);
    let mut message = html_escape(&failure.message);
    if let Some(first) = message.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let code = status.as_str();
    let (reload_line, reload) = match failure.retry {
        Some(retry) => (
            "<p class=\"meta\" id=\"reload\"></p>\n",
            reload_script(retry),
        ),
        None => ("", String::new()),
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
{reload}
</html>
"#
    )
}

/// Returns the headline for a failure with `status` and `message`.
fn headline(status: StatusCode, message: &str) -> &'static str {
    if message == PATH_NOT_FOUND.message {
        "This page can't be found"
    } else if status == StatusCode::BAD_REQUEST {
        "This link isn't valid"
    } else {
        "This site can't be reached"
    }
}

/// Returns a script that reloads the page with backoff, starting at `retry`.
///
/// The script counts reloads per address in `sessionStorage` and stops after
/// [`MAX_RELOADS`], so a tab left open does not reload forever. Without
/// storage it does not reload at all.
fn reload_script(retry: Duration) -> String {
    let first = retry.as_secs().max(1);
    let max_delay = MAX_RELOAD_DELAY.as_secs();
    let forget_ms = RELOADS_FORGOTTEN_AFTER.as_millis();
    format!(
        r#"<script>
(() => {{
  const key = "iroh-link-reloads " + location.href;
  const status = document.getElementById("reload");
  let reloads = 0;
  try {{
    const saved = JSON.parse(sessionStorage.getItem(key));
    if (saved && Date.now() - saved.at < {forget_ms}) reloads = saved.reloads;
    if (reloads >= {MAX_RELOADS}) {{
      sessionStorage.removeItem(key);
      status.textContent = "Stopped trying again after {MAX_RELOADS} attempts.";
      return;
    }}
    sessionStorage.setItem(key, JSON.stringify({{ reloads: reloads + 1, at: Date.now() }}));
  }} catch {{
    return;
  }}
  let left = Math.min({first} * 2 ** reloads, {max_delay});
  const show = () => {{ status.textContent = `Trying again in ${{left}} s.`; }};
  show();
  setInterval(() => {{
    left -= 1;
    if (left <= 0) location.reload();
    else show();
  }}, 1000);
}})();
</script>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(retry: Option<Duration>) -> Failure {
        Failure {
            message: "no <packet>".into(),
            retry,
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
        assert!(page.contains("location.reload()"));
        assert!(page.contains("Math.min(5 * 2 ** reloads, 300)"));
        assert!(page.contains("reloads >= 5"));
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
            .layer(axum::middleware::from_fn(html));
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
    }

    #[test]
    fn the_headline_names_the_failure() {
        let page = |status, message: &'static str| {
            render(
                status,
                &Failure {
                    message: message.into(),
                    retry: None,
                },
            )
        };
        let missing = page(StatusCode::NOT_FOUND, "path not found in collection");
        assert!(missing.contains("<h1>This page can't be found</h1>"));
        let invalid = page(StatusCode::BAD_REQUEST, "invalid z-base-32 BLAKE3 hash");
        assert!(invalid.contains("<h1>This link isn't valid</h1>"));
    }
}
