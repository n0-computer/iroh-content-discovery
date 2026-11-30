//! Shows failures to browsers as pages that can try again by themselves.

use std::{borrow::Cow, time::Duration};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};

use crate::html_escape;

/// When to try again after a failure that should pass within seconds.
pub(crate) const RETRY_SOON: Duration = Duration::from_secs(10);

/// When to try again while no Mainline node answers.
pub(crate) const RETRY_NOT_CONNECTED: Duration = Duration::from_secs(5);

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
pub(crate) async fn html(request: Request, next: Next) -> Response {
    let wants_html = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|accept| accept.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let mut response = next.run(request).await;
    let Some(failure) = response.extensions_mut().remove::<Failure>() else {
        return response;
    };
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

fn render(status: StatusCode, failure: &Failure) -> String {
    let title = format!(
        "{} {}",
        status.as_str(),
        status.canonical_reason().unwrap_or("")
    );
    let mut message = html_escape(&failure.message);
    if let Some(first) = message.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let reload = failure.retry.map(reload_script).unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 4rem auto; padding: 0 1rem; color-scheme: light dark; }}
h1 {{ font-size: 1.25rem; font-weight: 600; }}
.status {{ color: GrayText; }}
</style>
<h1>{message}</h1>
<p><span id="reload"></span><a href="">Try again</a></p>
{reload}
<p class="status">iroh-link gateway: {title}</p>
</html>
"#
    )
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
      status.textContent = "Stopped trying again after {MAX_RELOADS} attempts. ";
      return;
    }}
    sessionStorage.setItem(key, JSON.stringify({{ reloads: reloads + 1, at: Date.now() }}));
  }} catch {{
    return;
  }}
  let left = Math.min({first} * 2 ** reloads, {max_delay});
  const show = () => {{ status.textContent = `Trying again in ${{left}} s. `; }};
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
        assert!(page.contains("<h1>No &lt;packet&gt;</h1>"));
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
}
