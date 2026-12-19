//! Outcomes of Mainline lookups, shared by Pkarr and provider lookups.

use std::{borrow::Cow, time::Duration};

use axum::http::StatusCode;
use n0_mainline::{ActorShutdown, Node};
use throttled_tracing::warn_every;

use crate::{ErrorKind, HttpError, error_page};

/// Shortest time between two warnings about the same Mainline failure.
pub(crate) const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// The answer while no Mainline node answers the gateway's lookups.
pub(crate) const NOT_CONNECTED: HttpError = HttpError {
    status: StatusCode::SERVICE_UNAVAILABLE,
    message: Cow::Borrowed("not connected to the network yet"),
    retry: Some(error_page::RETRY_NOT_CONNECTED),
    kind: ErrorKind::General,
};

/// What Mainline and the Pkarr relays know about a target, after one lookup or after all retries.
#[derive(Debug)]
pub(crate) enum Outcome<T> {
    /// The lookup found what it looked for.
    Found(T),
    /// Nodes or relays answered, but none had it.
    NotFound,
    /// No node or relay answered.
    NotConnected,
}

/// Runs `search`, and tells from `responders` whether any node answered if `search` saw none.
///
/// Waits for `responders` only if `search` ends as [`Outcome::NotConnected`],
/// and fails as soon as they report a shut-down node.
pub(crate) async fn classify<T>(
    search: impl Future<Output = Outcome<T>>,
    responders: impl Future<Output = Result<Box<[Node]>, ActorShutdown>>,
) -> Result<Outcome<T>, HttpError> {
    tokio::pin!(search, responders);
    let mut nodes = None;
    let outcome = loop {
        tokio::select! {
            outcome = &mut search => break outcome,
            result = &mut responders, if nodes.is_none() => nodes = Some(result?),
        }
    };
    if !matches!(outcome, Outcome::NotConnected) {
        return Ok(outcome);
    }
    let nodes = match nodes {
        Some(nodes) => nodes,
        None => responders.await?,
    };
    if nodes.is_empty() {
        Ok(Outcome::NotConnected)
    } else {
        Ok(Outcome::NotFound)
    }
}

impl From<ActorShutdown> for HttpError {
    fn from(_: ActorShutdown) -> Self {
        warn_every!(WARN_INTERVAL, "the Mainline node has shut down");
        Self::new(StatusCode::BAD_GATEWAY, "the Mainline node has shut down")
    }
}
