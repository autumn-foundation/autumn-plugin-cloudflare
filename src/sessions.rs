//! `EdgeSessionStore`: publish session records to the edge store.
//!
//! An Autumn edge Worker made with `autumn edge bundle --identity session`
//! reads `session:<hex SHA-256 of the session id>` from the tenant's
//! Durable Object. This store wraps the app's session store and keeps those
//! records current (Autumn ADR-0058, plugin ADR 0003).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use autumn_web::auth::TokenDigest;
use autumn_web::session::{SessionId, SessionStore, SessionStoreError};

use crate::publish::{EdgeEntry, EdgePublisher, PUBLISH_MAX_ENTRIES, valid_shard};

/// The key prefix of a session record. Same as the JS host's
/// `SESSION_KEY_PREFIX`.
pub const SESSION_KEY_PREFIX: &str = "session:";

/// The shard of an app with no tenants: `--shard single`.
const SINGLE_SHARD: &str = "default";

/// The start of each key that this store keeps for itself in the inner
/// store. A session id never starts with it: Autumn makes ids as UUIDs.
const RESERVED_PREFIX: &str = "autumn-edge-";

/// The time limit for the tombstones of one revocation. A caller can hold a
/// database transaction open during this time.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The inner-store key of the shards that hold the record of a session.
fn shards_key(digest: &str) -> SessionId {
    SessionId::new(format!("{RESERVED_PREFIX}shards:{digest}"))
}

/// The inner-store key that marks a session as revoked.
fn revoked_key(digest: &str) -> SessionId {
    SessionId::new(format!("{RESERVED_PREFIX}revoked:{digest}"))
}

fn digest(id: &str) -> String {
    autumn_web::sigv4::sha256_hex(id.as_bytes())
}

/// Whether `text` is a lowercase hex SHA-256.
fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The store key of a session id: `session:<hex SHA-256 of the id>`.
#[must_use]
pub fn session_key(id: &str) -> String {
    digest_key(&digest(id))
}

fn digest_key(digest: &str) -> String {
    format!("{SESSION_KEY_PREFIX}{digest}")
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
/// - A revocation by the app, for example "sign out everywhere else",
///   deletes a row and not the session. The generated auth code passes the
///   digests to `autumn_web::session::revoke_digests`, which calls this store.
///   Other code that deletes tracked rows must call it too, or call
///   [`revoke_digests`](Self::revoke_digests).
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
        let digest = digest(id);
        let mut shards = self.published_shards(&digest).await?;
        shards.extend(self.shard(previous).map(str::to_owned));
        for shard in shards {
            self.publish_tombstones(&shard, version(now), std::slice::from_ref(&digest))
                .await?;
        }
        Ok(())
    }

    async fn publish_tombstones(
        &self,
        shard: &str,
        version: u64,
        digests: &[String],
    ) -> Result<(), SessionStoreError> {
        for batch in digests.chunks(PUBLISH_MAX_ENTRIES) {
            let entries = batch.iter().map(|d| EdgeEntry::delete(digest_key(d)));
            self.publisher
                .publish(shard, version, entries)
                .await
                .map_err(|error| SessionStoreError::backend("edge session tombstone", error))?;
        }
        Ok(())
    }

    /// The shards that can hold the record of a session. With no tenant key
    /// there is one shard, and the store keeps no list.
    async fn published_shards(&self, digest: &str) -> Result<BTreeSet<String>, SessionStoreError> {
        if self.tenant_key.is_none() {
            return Ok(BTreeSet::from([SINGLE_SHARD.to_owned()]));
        }
        let list = self.inner.load(&shards_key(digest)).await?;
        Ok(list
            .as_ref()
            .and_then(|data| data.get("shards"))
            .map(|shards| {
                shards
                    .split(',')
                    .filter(|shard| valid_shard(shard))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Adds `shard` to the list of the session. Each call also makes the list
    /// live as long as the session in a store with a time limit.
    async fn remember_shard(&self, digest: &str, shard: &str) -> Result<(), SessionStoreError> {
        if self.tenant_key.is_none() {
            return Ok(());
        }
        let mut shards = self.published_shards(digest).await?;
        shards.insert(shard.to_owned());
        let list = shards.into_iter().collect::<Vec<_>>().join(",");
        self.inner
            .save(
                &shards_key(digest),
                HashMap::from([("shards".to_owned(), list)]),
            )
            .await
    }

    async fn mark_revoked(&self, digest: &str) -> Result<(), SessionStoreError> {
        self.inner
            .save(
                &revoked_key(digest),
                HashMap::from([("revoked".to_owned(), "1".to_owned())]),
            )
            .await
    }

    /// Publishes the record of a session. Returns `false` for a revoked one.
    ///
    /// `now` must be from before this call. The order is important: a
    /// revocation writes its mark, then reads the shard list, then takes its
    /// version. So it either stops this publish, or it finds the shard and has
    /// a later version.
    async fn publish_record(
        &self,
        id: &str,
        shard: &str,
        record: Vec<u8>,
        now: Duration,
    ) -> Result<bool, SessionStoreError> {
        let digest = digest(id);
        self.remember_shard(&digest, shard).await?;
        if self.inner.load(&revoked_key(&digest)).await?.is_some() {
            // Keep the mark for as long as the session is in use.
            self.mark_revoked(&digest).await?;
            return Ok(false);
        }
        self.publisher
            .publish(
                shard,
                version(now),
                [EdgeEntry::put(digest_key(&digest), record)],
            )
            .await
            .map(|_| true)
            .map_err(|error| SessionStoreError::backend("edge session record", error))
    }

    /// Removes the edge records of the sessions that the app revoked, and
    /// never publishes them again.
    ///
    /// Each digest is the lowercase hex SHA-256 of a session id. That is the
    /// `token_digest` column of the sessions table from `autumn generate auth`.
    /// The store finds each tenant's shard itself.
    ///
    /// Call it in the transaction that deletes the rows, after the delete. On
    /// an error, roll back: the edge can still hold a record, and the user can
    /// try again. The call stops after 10 seconds.
    ///
    /// The mark that stops a new publish is in the inner store. It lives as
    /// long as a session there.
    ///
    /// ```rust,no_run
    /// # use autumn_plugin_cloudflare::EdgeSessionStore;
    /// # use autumn_web::session::{MemoryStore, SessionStoreError};
    /// # async fn run(
    /// #     store: EdgeSessionStore<MemoryStore>,
    /// #     deleted: Vec<String>,
    /// # ) -> Result<(), SessionStoreError> {
    /// store.revoke_digests(&deleted).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error for a text that is not a digest, when the inner store
    /// fails, or when the edge store does not take a tombstone.
    pub async fn revoke_digests<D>(&self, digests: &[D]) -> Result<(), SessionStoreError>
    where
        D: AsRef<str> + Sync,
    {
        if digests.iter().any(|digest| !is_digest(digest.as_ref())) {
            return Err(SessionStoreError::backend(
                "edge session revocation",
                "a digest must be the lowercase hex SHA-256 of a session id",
            ));
        }
        tokio::time::timeout(REVOKE_TIMEOUT, self.revoke(digests))
            .await
            .unwrap_or_else(|_| {
                Err(SessionStoreError::backend(
                    "edge session revocation",
                    "timed out",
                ))
            })
    }

    async fn revoke<D>(&self, digests: &[D]) -> Result<(), SessionStoreError>
    where
        D: AsRef<str> + Sync,
    {
        let mut by_shard: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for digest in digests {
            let digest = digest.as_ref();
            self.mark_revoked(digest).await?;
            for shard in self.published_shards(digest).await? {
                by_shard.entry(shard).or_default().push(digest.to_owned());
            }
        }
        // One more than now: an equal version would let a save from the same
        // millisecond write the record again.
        let version = version(now()).saturating_add(1);
        for (shard, digests) in by_shard {
            self.publish_tombstones(&shard, version, &digests).await?;
        }
        Ok(())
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
    async fn load(
        &self,
        id: &SessionId,
    ) -> Result<Option<HashMap<String, String>>, SessionStoreError> {
        // A client must not read or change this store's own keys.
        if id.as_str().starts_with(RESERVED_PREFIX) {
            return Ok(None);
        }
        self.inner.load(id).await
    }

    async fn save(
        &self,
        id: &SessionId,
        data: HashMap<String, String>,
    ) -> Result<(), SessionStoreError> {
        if id.as_str().starts_with(RESERVED_PREFIX) {
            return Err(SessionStoreError::backend(
                "edge session save",
                "the session id has a reserved prefix",
            ));
        }
        let now = now();
        let Some(user) = self.user(&data) else {
            let previous = self.inner.load(id).await?;
            self.remove_record(id.as_str(), previous.as_ref(), now)
                .await?;
            return self.inner.save(id, data).await;
        };
        let record = self
            .shard(&data)
            .map(|shard| (shard.to_owned(), self.record(user, &data, now)));
        self.inner.save(id, data).await?;
        if let Some((shard, record)) = record {
            match self.publish_record(id.as_str(), &shard, record, now).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::debug!(shard = %shard, "revoked session not published to the edge");
                }
                Err(error) => tracing::warn!(
                    shard = %shard,
                    error = %error,
                    "edge session record not published; the edge sends this session to the origin"
                ),
            }
        }
        Ok(())
    }

    async fn destroy(&self, id: &SessionId) -> Result<(), SessionStoreError> {
        if id.as_str().starts_with(RESERVED_PREFIX) {
            return Ok(());
        }
        let previous = self.inner.load(id).await?;
        self.remove_record(id.as_str(), previous.as_ref(), now())
            .await?;
        self.inner.destroy(id).await?;
        if self.tenant_key.is_some() && previous.is_some() {
            self.inner
                .destroy(&shards_key(&digest(id.as_str())))
                .await?;
        }
        Ok(())
    }

    /// Autumn calls this when the app revokes tracked sessions. The trait
    /// default does nothing, so without it a revoked session stays live at the
    /// edge.
    async fn revoke_digests(&self, digests: &[TokenDigest]) -> Result<(), SessionStoreError> {
        let digests: Vec<&str> = digests.iter().map(TokenDigest::expose_secret).collect();
        // The inherent method, not this one: an inherent method wins.
        Self::revoke_digests(self, &digests).await
    }
}
