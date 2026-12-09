//! Origin publisher for the Autumn edge store (Autumn ADR-0058).
//!
//! `autumn edge bundle --store durable-object` makes a Worker with one
//! SQLite-backed Durable Object per tenant. The Worker takes signed batches
//! on `POST /__autumn/edge/publish`. This client signs and sends them.

use std::fmt;
use std::future::{Future, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use autumn_web::AppState;
use autumn_web::http::Client;
use autumn_web::webhook::hmac_sha256_hex;
use axum::extract::FromRequestParts;
use http::StatusCode;
use http::request::Parts;

use crate::refresh::secure_url;

/// The path of the Worker's publish route.
pub const PUBLISH_PATH: &str = "/__autumn/edge/publish";
/// The header with the unix time of a publish, in seconds.
pub const PUBLISH_TIMESTAMP_HEADER: &str = "x-autumn-edge-timestamp";
/// The header with the signature of a publish.
pub const PUBLISH_SIGNATURE_HEADER: &str = "x-autumn-edge-signature";
/// The most entries in one publish.
pub const PUBLISH_MAX_ENTRIES: usize = 1000;
/// The longest key, in bytes.
pub const PUBLISH_MAX_KEY_BYTES: usize = 512;
/// The largest body of one publish, in bytes.
pub const PUBLISH_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// The longest shard name, in bytes.
pub const PUBLISH_MAX_SHARD_BYTES: usize = 128;
/// The largest version. The Worker reads it as a JavaScript number.
pub const PUBLISH_MAX_VERSION: u64 = (1 << 53) - 1;

/// The time limit for one publish request.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The first wait before a retry. Each retry doubles it.
const FIRST_BACKOFF: Duration = Duration::from_millis(200);

/// The shared secret of the publish route. `Debug` output hides it.
#[derive(Clone)]
pub struct PublishSecret(String);

impl PublishSecret {
    /// Makes a secret.
    ///
    /// # Errors
    ///
    /// Returns an error for a secret shorter than 16 bytes.
    pub fn new(secret: impl Into<String>) -> Result<Self, PublishError> {
        let secret = secret.into();
        if secret.len() < 16 {
            return Err(PublishError::InvalidInput(
                "the publish secret must have 16 bytes or more".to_owned(),
            ));
        }
        Ok(Self(secret))
    }
}

impl fmt::Debug for PublishSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublishSecret(***)")
    }
}

/// One change in a publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeEntry {
    /// Store `value` under `key`.
    Put {
        /// The key.
        key: String,
        /// The value.
        value: Vec<u8>,
    },
    /// Remove `key`. The store keeps its version, so an older publish
    /// cannot put the key back.
    Delete {
        /// The key.
        key: String,
    },
}

impl EdgeEntry {
    /// Store `value` under `key`.
    #[must_use]
    pub fn put(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self::Put {
            key: key.into(),
            value: value.into(),
        }
    }

    /// Remove `key`.
    #[must_use]
    pub fn delete(key: impl Into<String>) -> Self {
        Self::Delete { key: key.into() }
    }

    fn key(&self) -> &str {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// The result of a publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[non_exhaustive]
pub struct PublishReport {
    /// The entries that the store wrote.
    pub written: usize,
    /// The entries that the store skipped, because it had a newer version.
    pub stale: usize,
}

/// A publish error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishError {
    /// The input is not valid. The client sent nothing.
    #[error("invalid publish input: {0}")]
    InvalidInput(String),
    /// An environment variable is missing.
    #[error("environment variable `{0}` is not set")]
    MissingEnv(&'static str),
    /// The Worker refused the publish. Sending it again does not help.
    #[error("the edge Worker refused the publish with status {status}: {message}")]
    Rejected {
        /// The HTTP status.
        status: StatusCode,
        /// The first line of the Worker's answer.
        message: String,
    },
    /// The store did not take the publish after all attempts. The store
    /// wrote all of the batch or none of it.
    #[error("the edge store did not take the publish after {attempts} attempt(s): {message}")]
    Unavailable {
        /// The number of attempts.
        attempts: u32,
        /// The last error.
        message: String,
    },
}

/// A client for the publish route of an Autumn edge Worker.
///
/// A publish is one signed request. The store writes all of it or none of
/// it. The client sends it again after a `503` or a transport error, at
/// most three times by default. This is safe: the store writes an equal
/// version again, and skips an older one.
///
/// The Worker URL must use `https`. Only a loopback host can use `http`.
///
/// ```rust,no_run
/// # async fn run() -> Result<(), autumn_plugin_cloudflare::PublishError> {
/// use autumn_plugin_cloudflare::{EdgeEntry, EdgePublisher, PublishSecret};
///
/// let publisher = EdgePublisher::new(
///     "https://my-app-edge.example.workers.dev",
///     PublishSecret::new("a long random secret")?,
/// )?;
/// let report = publisher
///     .publish("acme", 42, [EdgeEntry::put("greeting", "hello"), EdgeEntry::delete("old")])
///     .await?;
/// assert_eq!(report.written + report.stale, 2);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct EdgePublisher {
    client: Client,
    endpoint: String,
    secret: PublishSecret,
    attempts: u32,
}

impl fmt::Debug for EdgePublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgePublisher")
            .field("endpoint", &self.endpoint)
            .field("secret", &self.secret)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

impl EdgePublisher {
    /// Makes a client for the Worker at `worker_url`, for example
    /// `https://my-app-edge.example.workers.dev`.
    ///
    /// # Errors
    ///
    /// Returns an error for a URL that is not `https` (or loopback
    /// `http`), or that has a query or a fragment.
    pub fn new(worker_url: impl AsRef<str>, secret: PublishSecret) -> Result<Self, PublishError> {
        let base = worker_url.as_ref().trim_end_matches('/');
        if !secure_url(base) || base.contains(['?', '#']) {
            return Err(PublishError::InvalidInput(
                "the Worker URL must use https, or http with a loopback host, and have no query"
                    .to_owned(),
            ));
        }
        Ok(Self {
            client: Client::with_timeout(TIMEOUT),
            endpoint: format!("{base}{PUBLISH_PATH}"),
            secret,
            attempts: 3,
        })
    }

    /// Makes a client from `AUTUMN_EDGE_PUBLISH_URL` and
    /// `AUTUMN_EDGE_PUBLISH_SECRET`.
    ///
    /// # Errors
    ///
    /// Returns an error when a variable is missing or not valid.
    pub fn from_env() -> Result<Self, PublishError> {
        publisher_from_lookup(|name| std::env::var(name).ok())
    }

    /// Sets the most attempts for one publish. The default is 3. A value
    /// less than 1 becomes 1.
    #[must_use]
    pub fn attempts(mut self, attempts: u32) -> Self {
        self.attempts = attempts.max(1);
        self
    }

    /// Publishes `entries` to the store of `shard` at `version`.
    ///
    /// `shard` is the tenant id: `[a-z0-9_-]`, 128 bytes or less, and it
    /// starts with a letter or a digit. Use `default` for a Worker made
    /// with `--shard single`. Give each publish a version that is not less
    /// than the last one for the same keys, for example a row version or a
    /// timestamp in milliseconds.
    ///
    /// # Errors
    ///
    /// See [`PublishError`].
    pub async fn publish<I>(
        &self,
        shard: &str,
        version: u64,
        entries: I,
    ) -> Result<PublishReport, PublishError>
    where
        I: IntoIterator<Item = EdgeEntry>,
    {
        let body = publish_body(shard, version, &entries.into_iter().collect::<Vec<_>>())?;
        let mut wait = FIRST_BACKOFF;
        let mut attempt = 1;
        loop {
            let message = match self.send(&body).await {
                Attempt::Done(result) => return result,
                Attempt::Retry(message) => message,
            };
            if attempt >= self.attempts {
                return Err(PublishError::Unavailable {
                    attempts: attempt,
                    message,
                });
            }
            tokio::time::sleep(wait).await;
            wait = wait.saturating_mul(2);
            attempt += 1;
        }
    }

    async fn send(&self, body: &str) -> Attempt {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let response = self
            .client
            .post(&self.endpoint)
            .header("content-type", "application/json")
            .header(PUBLISH_TIMESTAMP_HEADER, timestamp.to_string())
            .header(
                PUBLISH_SIGNATURE_HEADER,
                sign(&self.secret.0, timestamp, body),
            )
            .bytes_body(body.to_owned())
            .no_retry()
            .no_redirect()
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(e) => return Attempt::Retry(e.to_string()),
        };
        let status = response.status();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            return Attempt::Retry(first_line(&response.text()));
        }
        if !response.is_success() {
            return Attempt::Done(Err(PublishError::Rejected {
                status,
                message: first_line(&response.text()),
            }));
        }
        Attempt::Done(
            response
                .json::<PublishReport>()
                .map_err(|_| PublishError::Rejected {
                    status,
                    message: "the answer is not a publish report".to_owned(),
                }),
        )
    }
}

enum Attempt {
    Done(Result<PublishReport, PublishError>),
    Retry(String),
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect()
}

/// The signature header value: `v1=` and the hex HMAC-SHA256 of
/// `<timestamp>.<body>` under `secret`.
#[must_use]
pub fn sign(secret: &str, timestamp: u64, body: &str) -> String {
    let message = format!("{timestamp}.{body}");
    format!(
        "v1={}",
        hmac_sha256_hex(secret.as_bytes(), message.as_bytes())
    )
}

/// Whether `shard` is a valid shard name. The rule of the Autumn fleet's
/// tenant ids.
#[must_use]
pub fn valid_shard(shard: &str) -> bool {
    !shard.is_empty()
        && shard.len() <= PUBLISH_MAX_SHARD_BYTES
        && shard
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !shard.starts_with(['-', '_'])
}

/// The JSON body of a publish. The error gives the position of a bad
/// entry, not its key.
///
/// # Errors
///
/// Returns an error for a bad shard, version, key, or size.
pub fn publish_body(
    shard: &str,
    version: u64,
    entries: &[EdgeEntry],
) -> Result<String, PublishError> {
    let invalid = |text: String| Err(PublishError::InvalidInput(text));
    if !valid_shard(shard) {
        return invalid(
            "the shard must be [a-z0-9_-], 128 bytes or less, and start with a letter or a digit"
                .to_owned(),
        );
    }
    if version > PUBLISH_MAX_VERSION {
        return invalid(format!("the version must be {PUBLISH_MAX_VERSION} or less"));
    }
    if entries.len() > PUBLISH_MAX_ENTRIES {
        return invalid(format!(
            "a publish has {PUBLISH_MAX_ENTRIES} entries or less"
        ));
    }
    let mut list = Vec::with_capacity(entries.len());
    for (position, entry) in entries.iter().enumerate() {
        let key = entry.key();
        if key.is_empty() || key.len() > PUBLISH_MAX_KEY_BYTES {
            return invalid(format!("invalid key at position {position}"));
        }
        let value = match entry {
            EdgeEntry::Put { value, .. } => serde_json::Value::String(base64(value)),
            EdgeEntry::Delete { .. } => serde_json::Value::Null,
        };
        list.push(serde_json::json!({ "key": key, "value_b64": value }));
    }
    let body =
        serde_json::json!({ "shard": shard, "version": version, "entries": list }).to_string();
    if body.len() > PUBLISH_MAX_BODY_BYTES {
        return invalid(format!(
            "a publish body has {PUBLISH_MAX_BODY_BYTES} bytes or less"
        ));
    }
    Ok(body)
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl FromRequestParts<AppState> for EdgePublisher {
    type Rejection = (StatusCode, &'static str);

    fn from_request_parts(
        _parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        ready(
            state
                .extension::<Self>()
                .map(|publisher| (*publisher).clone())
                .ok_or((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the edge publisher is not configured",
                )),
        )
    }
}

/// Makes a client from a variable lookup. `from_env` uses `std::env::var`.
///
/// # Errors
///
/// Returns an error when a variable is missing or not valid.
pub fn publisher_from_lookup<F>(lookup: F) -> Result<EdgePublisher, PublishError>
where
    F: Fn(&str) -> Option<String>,
{
    let url = lookup("AUTUMN_EDGE_PUBLISH_URL")
        .ok_or(PublishError::MissingEnv("AUTUMN_EDGE_PUBLISH_URL"))?;
    let secret = lookup("AUTUMN_EDGE_PUBLISH_SECRET")
        .ok_or(PublishError::MissingEnv("AUTUMN_EDGE_PUBLISH_SECRET"))?;
    EdgePublisher::new(url, PublishSecret::new(secret)?)
}
