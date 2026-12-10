//! `EdgeSessionStore`: publish session records to the edge store.
//!
//! An Autumn edge Worker made with `autumn edge bundle --identity session`
//! reads `session:<hex SHA-256 of the session id>` from the tenant's
//! Durable Object. This store wraps the app's session store and keeps those
//! records current (Autumn ADR-0058, plugin ADR 0003).

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use autumn_web::session::{SessionStore, SessionStoreError};

use crate::publish::{EdgeEntry, EdgePublisher, valid_shard};

/// The key prefix of a session record. Same as the JS host's
/// `SESSION_KEY_PREFIX`.
pub const SESSION_KEY_PREFIX: &str = "session:";

/// The shard of an app with no tenants: `--shard single`.
const SINGLE_SHARD: &str = "default";

/// The store key of a session id: `session:<hex SHA-256 of the id>`.
#[must_use]
pub fn session_key(id: &str) -> String {
    format!(
        "{SESSION_KEY_PREFIX}{}",
        autumn_web::sigv4::sha256_hex(id.as_bytes())
    )
}

/// A session store that publishes each signed-in session to the edge.
///
/// - A save of a session with a user publishes its record: the user id,
///   the roles and `expires_at`. A failed publish is logged, and the save
///   goes on: the edge then sends the session's requests to the origin.
/// - A save of a session that had a user and now has none, and a destroy
///   of a session that had a user, publish a tombstone first. If the
///   tombstone fails, the store returns an error and keeps the session, so
///   the origin and the edge agree. Autumn answers that request with 503.
/// - A rotation destroys the old id, so its record is removed too.
///
/// The session layer runs outside tenancy, so the store reads the tenant
/// from the session data (`tenancy.session_key`). Without
/// [`tenant_key`](Self::tenant_key), every record goes to the `default`
/// shard of a `--shard single` Worker.
///
/// ```rust,no_run
/// use autumn_plugin_cloudflare::{EdgePublisher, EdgeSessionStore};
/// use autumn_web::session::MemoryStore;
///
/// # fn build() -> Result<(), autumn_plugin_cloudflare::PublishError> {
/// let store = EdgeSessionStore::new(MemoryStore::new(), EdgePublisher::from_env()?)
///     .tenant_key("tenant_id")
///     .roles_key("roles");
/// let app = autumn_web::app().with_session_store(store);
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct EdgeSessionStore<S> {
    inner: S,
    publisher: EdgePublisher,
    user_key: String,
    roles_key: Option<String>,
    tenant_key: Option<String>,
    ttl: Duration,
}

impl<S: std::fmt::Debug> std::fmt::Debug for EdgeSessionStore<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeSessionStore")
            .field("inner", &self.inner)
            .field("user_key", &self.user_key)
            .field("roles_key", &self.roles_key)
            .field("tenant_key", &self.tenant_key)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl<S> EdgeSessionStore<S> {
    /// Wraps `inner`. The user id is under `user_id` (`[auth].session_key`),
    /// there are no roles, and a record lives 24 hours (the default
    /// `session.max_age_secs`).
    #[must_use]
    pub fn new(inner: S, publisher: EdgePublisher) -> Self {
        Self {
            inner,
            publisher,
            user_key: "user_id".to_owned(),
            roles_key: None,
            tenant_key: None,
            ttl: Duration::from_hours(24),
        }
    }

    /// The session key of the user id. Set it to `[auth].session_key`.
    #[must_use]
    pub fn user_key(mut self, key: impl Into<String>) -> Self {
        self.user_key = key.into();
        self
    }

    /// The session key of the roles, a comma-separated list.
    #[must_use]
    pub fn roles_key(mut self, key: impl Into<String>) -> Self {
        self.roles_key = Some(key.into());
        self
    }

    /// The session key of the tenant id. Set it to `tenancy.session_key`.
    /// A session with no valid tenant id is not published.
    #[must_use]
    pub fn tenant_key(mut self, key: impl Into<String>) -> Self {
        self.tenant_key = Some(key.into());
        self
    }

    /// How long a record lives after each save. Use `session.max_age_secs`
    /// or less. A shorter time limits how long a lost tombstone can matter.
    #[must_use]
    pub const fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

impl<S: SessionStore> EdgeSessionStore<S> {
    /// The shard of a session, or `None` when it has no valid tenant.
    fn shard<'a>(&self, data: &'a HashMap<String, String>) -> Option<&'a str> {
        self.tenant_key.as_ref().map_or(Some(SINGLE_SHARD), |key| {
            data.get(key)
                .map(String::as_str)
                .filter(|shard| valid_shard(shard))
        })
    }

    fn user<'a>(&self, data: &'a HashMap<String, String>) -> Option<&'a str> {
        data.get(&self.user_key)
            .map(String::as_str)
            .filter(|user| !user.is_empty())
    }

    /// The JSON record of a session with a user.
    fn record(&self, user: &str, data: &HashMap<String, String>, now: Duration) -> Vec<u8> {
        let roles: Vec<&str> = self
            .roles_key
            .as_ref()
            .and_then(|key| data.get(key))
            .map(|roles| {
                roles
                    .split(',')
                    .map(str::trim)
                    .filter(|role| !role.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let expires_at = now.saturating_add(self.ttl).as_secs();
        serde_json::json!({ "user_id": user, "roles": roles, "expires_at": expires_at })
            .to_string()
            .into_bytes()
    }

    /// Publishes a tombstone for `id` when `previous` had a user. An error
    /// means the edge may still hold the record.
    async fn remove_record(
        &self,
        id: &str,
        previous: Option<&HashMap<String, String>>,
        now: Duration,
    ) -> Result<(), SessionStoreError> {
        let Some(previous) = previous else {
            return Ok(());
        };
        if self.user(previous).is_none() {
            return Ok(());
        }
        let Some(shard) = self.shard(previous) else {
            return Ok(());
        };
        self.publisher
            .publish(shard, version(now), [EdgeEntry::delete(session_key(id))])
            .await
            .map(|_| ())
            .map_err(|error| SessionStoreError::backend("edge session tombstone", error))
    }
}

/// A publish version: unix milliseconds, so a later write wins.
fn version(now: Duration) -> u64 {
    u64::try_from(now.as_millis()).unwrap_or(u64::MAX)
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

impl<S: SessionStore> SessionStore for EdgeSessionStore<S> {
    async fn load(&self, id: &str) -> Result<Option<HashMap<String, String>>, SessionStoreError> {
        self.inner.load(id).await
    }

    async fn save(&self, id: &str, data: HashMap<String, String>) -> Result<(), SessionStoreError> {
        let now = now();
        let Some(user) = self.user(&data) else {
            let previous = self.inner.load(id).await?;
            self.remove_record(id, previous.as_ref(), now).await?;
            return self.inner.save(id, data).await;
        };
        let record = self
            .shard(&data)
            .map(|shard| (shard.to_owned(), self.record(user, &data, now)));
        self.inner.save(id, data).await?;
        if let Some((shard, record)) = record {
            let entry = EdgeEntry::put(session_key(id), record);
            if let Err(error) = self.publisher.publish(&shard, version(now), [entry]).await {
                tracing::warn!(
                    shard = %shard,
                    error = %error,
                    "edge session record not published; the edge sends this session to the origin"
                );
            }
        }
        Ok(())
    }

    async fn destroy(&self, id: &str) -> Result<(), SessionStoreError> {
        let previous = self.inner.load(id).await?;
        self.remove_record(id, previous.as_ref(), now()).await?;
        self.inner.destroy(id).await
    }
}
