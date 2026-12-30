//! `EdgeSessionStore` against a local fake of the Worker publish route.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use autumn_plugin_cloudflare::{
    EdgePublisher, EdgeSessionStore, PublishSecret, SESSION_KEY_PREFIX, session_key,
};
use autumn_web::auth::TokenDigest;
use autumn_web::session::{MemoryStore, SessionId, SessionStore, SessionStoreError};
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::Value;

#[derive(Clone, Default)]
struct Fake {
    /// The raw body of each publish. A test parses it.
    bodies: Arc<Mutex<Vec<String>>>,
    down: Arc<AtomicBool>,
}

impl Fake {
    /// Each publish as `(shard, key, value)`; a `None` value is a tombstone.
    fn seen(&self) -> Vec<(String, String, Option<Value>)> {
        let bodies = self.bodies.lock().expect("lock").clone();
        let mut out = Vec::new();
        for body in bodies {
            let body: Value = serde_json::from_str(&body).expect("json body");
            let shard = body["shard"].as_str().expect("shard").to_owned();
            for entry in body["entries"].as_array().expect("entries") {
                let key = entry["key"].as_str().expect("key").to_owned();
                let value = entry["value_b64"]
                    .as_str()
                    .map(|b64| serde_json::from_slice(&decode_base64(b64)).expect("json record"));
                out.push((shard.clone(), key, value));
            }
        }
        out
    }
}

async fn route(State(fake): State<Fake>, body: String) -> impl IntoResponse {
    if fake.down.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "down\n".to_owned());
    }
    fake.bodies.lock().expect("lock").push(body);
    (StatusCode::OK, r#"{"written":1,"stale":0}"#.to_owned())
}

async fn fake_publisher() -> (Fake, EdgePublisher) {
    let fake = Fake::default();
    let router = Router::new()
        .route("/__autumn/edge/publish", post(route))
        .with_state(fake.clone());
    let addr = common::serve(router).await;
    let publisher = EdgePublisher::new(
        format!("http://{addr}"),
        PublishSecret::new("a-test-publish-secret").expect("secret"),
    )
    .expect("publisher")
    .attempts(1);
    (fake, publisher)
}

async fn setup() -> (Fake, EdgeSessionStore<MemoryStore>, MemoryStore) {
    let (fake, publisher) = fake_publisher().await;
    let inner = MemoryStore::new();
    let store = EdgeSessionStore::new(inner.clone(), publisher)
        .tenant_key("tenant_id")
        .roles_key("roles")
        .ttl(Duration::from_mins(10));
    (fake, store, inner)
}

fn data(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn decode_base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buffer = 0_u32;
    let mut bits = 0;
    for byte in text.bytes().filter(|&b| b != b'=') {
        let value = ALPHABET
            .iter()
            .position(|&a| a == byte)
            .expect("base64 digit");
        buffer = (buffer << 6) | u32::try_from(value).expect("digit");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).expect("byte"));
        }
    }
    out
}

const SID: &str = "0b7c8a52-3f1e-4c1d-9a55-7d2b9e6f1a10";

#[test]
fn the_session_key_matches_the_edge_host() {
    // The same vector is in autumn's crates/autumn-edge/js/test/store.test.mjs.
    assert_eq!(
        session_key("abc"),
        format!(
            "{SESSION_KEY_PREFIX}ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
    );
}

#[tokio::test]
async fn a_signed_in_session_publishes_only_its_claims() {
    let (fake, store, inner) = setup().await;
    let session = data(&[
        ("user_id", "user-7"),
        ("roles", "reader, editor,"),
        ("tenant_id", "acme"),
        ("email", "pat@example.com"),
    ]);
    store
        .save(&SID.into(), session.clone())
        .await
        .expect("save");
    assert_eq!(inner.load(&SID.into()).await.expect("load"), Some(session));

    let seen = fake.seen();
    assert_eq!(seen.len(), 1);
    let (shard, key, record) = &seen[0];
    assert_eq!(shard, "acme");
    assert_eq!(key, &session_key(SID));
    let record = record.as_ref().expect("a record, not a tombstone");
    assert_eq!(record["user_id"], "user-7");
    assert_eq!(record["roles"], serde_json::json!(["reader", "editor"]));
    let expires_at = record["expires_at"].as_u64().expect("expires_at");
    assert!(expires_at.abs_diff(unix_now() + 600) <= 5, "{expires_at}");
    assert_eq!(
        record.as_object().expect("object").len(),
        3,
        "no other session data: {record}"
    );
}

#[tokio::test]
async fn an_anonymous_session_publishes_nothing() {
    let (fake, store, _) = setup().await;
    store
        .save(&SID.into(), data(&[("csrf", "t"), ("tenant_id", "acme")]))
        .await
        .expect("save");
    store.destroy(&SID.into()).await.expect("destroy");
    assert_eq!(fake.seen(), Vec::new());
}

#[tokio::test]
async fn sign_out_publishes_a_tombstone() {
    let (fake, store, inner) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);

    // Destroy, as `Session::destroy` and a rotation do.
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    store.destroy(&SID.into()).await.expect("destroy");
    assert_eq!(inner.load(&SID.into()).await.expect("load"), None);

    // The user key removed from a kept session.
    store.save(&"s2".into(), signed_in).await.expect("save");
    store
        .save(&"s2".into(), data(&[("tenant_id", "acme")]))
        .await
        .expect("save");

    let seen = fake.seen();
    let tombstones: Vec<_> = seen.iter().filter(|(_, _, v)| v.is_none()).collect();
    assert_eq!(tombstones.len(), 2, "{seen:?}");
    assert_eq!(tombstones[0].0, "acme");
    assert_eq!(tombstones[0].1, session_key(SID));
    assert_eq!(tombstones[1].1, session_key("s2"));
}

#[tokio::test]
async fn a_failed_tombstone_keeps_the_session() {
    let (fake, store, inner) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    fake.down.store(true, Ordering::SeqCst);

    assert!(store.destroy(&SID.into()).await.is_err());
    assert_eq!(
        inner.load(&SID.into()).await.expect("load"),
        Some(signed_in.clone())
    );
    assert!(
        store
            .save(&SID.into(), data(&[("tenant_id", "acme")]))
            .await
            .is_err()
    );
    assert_eq!(
        inner.load(&SID.into()).await.expect("load"),
        Some(signed_in)
    );
}

#[tokio::test]
async fn a_failed_record_publish_still_signs_in() {
    let (fake, store, inner) = setup().await;
    fake.down.store(true, Ordering::SeqCst);
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    assert_eq!(
        inner.load(&SID.into()).await.expect("load"),
        Some(signed_in)
    );
    assert_eq!(fake.seen(), Vec::new());
}

#[tokio::test]
async fn a_session_without_a_valid_tenant_is_not_published() {
    let (fake, store, _) = setup().await;
    for tenant in [None, Some("Acme"), Some("")] {
        let mut session = data(&[("user_id", "u")]);
        if let Some(tenant) = tenant {
            session.insert("tenant_id".to_owned(), tenant.to_owned());
        }
        store.save(&SID.into(), session).await.expect("save");
    }
    store.destroy(&SID.into()).await.expect("destroy");
    assert_eq!(fake.seen(), Vec::new());
}

#[tokio::test]
async fn without_a_tenant_key_the_shard_is_default() {
    let (fake, publisher) = fake_publisher().await;
    let single = EdgeSessionStore::new(MemoryStore::new(), publisher);
    single
        .save(&SID.into(), data(&[("user_id", "u")]))
        .await
        .expect("save");
    let seen = fake.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "default");
    assert_eq!(
        seen[0].2.as_ref().expect("record")["roles"],
        serde_json::json!([])
    );
}

/// The digest that session tracking stores for `id`: the edge key without
/// its prefix.
fn digest(id: &str) -> String {
    session_key(id)
        .strip_prefix(SESSION_KEY_PREFIX)
        .expect("prefix")
        .to_owned()
}

fn versions(fake: &Fake) -> Vec<u64> {
    fake.bodies
        .lock()
        .expect("lock")
        .iter()
        .map(|body| {
            let body: Value = serde_json::from_str(body).expect("json body");
            body["version"].as_u64().expect("version")
        })
        .collect()
}

#[tokio::test]
async fn a_revocation_removes_each_record_from_its_own_shard() {
    let (fake, store, _) = setup().await;
    for (id, tenant) in [("s1", "acme"), ("s2", "beta"), ("s3", "acme")] {
        store
            .save(&id.into(), data(&[("user_id", "u"), ("tenant_id", tenant)]))
            .await
            .expect("save");
    }
    store
        .revoke_digests(&[digest("s1"), digest("s2")])
        .await
        .expect("revoke");

    let seen = fake.seen();
    assert_eq!(
        seen[3..],
        [
            ("acme".to_owned(), session_key("s1"), None),
            ("beta".to_owned(), session_key("s2"), None),
        ]
    );
    let versions = versions(&fake);
    assert!(versions[3] > versions[0], "a tombstone wins: {versions:?}");
    assert!(versions[4] > versions[1], "a tombstone wins: {versions:?}");
}

/// The revoked device can still save its session at the origin, on a route
/// that does not check the tracked row. That must not publish it again.
#[tokio::test]
async fn a_revoked_session_is_not_published_again() {
    let (fake, store, inner) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    store.revoke_digests(&[digest(SID)]).await.expect("revoke");
    assert_eq!(fake.seen().len(), 2);

    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    assert_eq!(fake.seen().len(), 2, "no record after the tombstone");
    assert_eq!(
        inner.load(&SID.into()).await.expect("load"),
        Some(signed_in),
        "the origin still decides about its own session"
    );
}

#[tokio::test]
async fn a_revocation_covers_a_session_that_changed_tenant() {
    let (fake, store, _) = setup().await;
    for tenant in ["acme", "beta"] {
        store
            .save(
                &SID.into(),
                data(&[("user_id", "u"), ("tenant_id", tenant)]),
            )
            .await
            .expect("save");
    }
    store.revoke_digests(&[digest(SID)]).await.expect("revoke");
    let shards: Vec<_> = fake.seen()[2..].iter().map(|t| t.0.clone()).collect();
    assert_eq!(shards, ["acme", "beta"]);
}

#[tokio::test]
async fn sign_out_covers_a_session_that_changed_tenant() {
    let (fake, store, _) = setup().await;
    for tenant in ["acme", "beta"] {
        store
            .save(
                &SID.into(),
                data(&[("user_id", "u"), ("tenant_id", tenant)]),
            )
            .await
            .expect("save");
    }
    store.destroy(&SID.into()).await.expect("destroy");
    let shards: Vec<_> = fake.seen()[2..].iter().map(|t| t.0.clone()).collect();
    assert_eq!(shards, ["acme", "beta"]);
}

#[tokio::test]
async fn a_failed_revocation_is_an_error_and_can_run_again() {
    let (fake, store, _) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store.save(&SID.into(), signed_in).await.expect("save");
    fake.down.store(true, Ordering::SeqCst);
    assert!(store.revoke_digests(&[digest(SID)]).await.is_err());

    fake.down.store(false, Ordering::SeqCst);
    store.revoke_digests(&[digest(SID)]).await.expect("revoke");
    assert_eq!(fake.seen()[1].2, None);
}

#[tokio::test]
async fn a_revocation_without_a_tenant_key_uses_the_default_shard() {
    let (fake, publisher) = fake_publisher().await;
    let single = EdgeSessionStore::new(MemoryStore::new(), publisher);
    single
        .save(&SID.into(), data(&[("user_id", "u")]))
        .await
        .expect("save");
    single.revoke_digests(&[digest(SID)]).await.expect("revoke");
    assert_eq!(
        fake.seen()[1],
        ("default".to_owned(), session_key(SID), None)
    );
}

#[tokio::test]
async fn a_revocation_splits_a_large_list() {
    let (fake, publisher) = fake_publisher().await;
    let single = EdgeSessionStore::new(MemoryStore::new(), publisher);
    let digests: Vec<String> = (0..1001).map(|n| digest(&n.to_string())).collect();
    single.revoke_digests(&digests).await.expect("revoke");
    assert_eq!(fake.bodies.lock().expect("lock").len(), 2);
    assert_eq!(fake.seen().len(), 1001);
}

#[tokio::test]
async fn a_revocation_refuses_a_text_that_is_not_a_digest() {
    let (fake, store, _) = setup().await;
    for bad in [SID.to_owned(), String::new(), digest(SID).to_uppercase()] {
        assert!(store.revoke_digests(&[bad]).await.is_err());
    }
    store
        .revoke_digests::<String>(&[])
        .await
        .expect("empty list");
    assert_eq!(fake.seen(), Vec::new());
}

/// A client controls the cookie, so it can send any id when the app does
/// not sign cookies. It must not reach the store's own keys.
#[tokio::test]
async fn a_client_cannot_reach_the_stores_own_keys() {
    let (fake, store, inner) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    store.revoke_digests(&[digest(SID)]).await.expect("revoke");

    let mark = SessionId::new(format!("autumn-edge-revoked:{}", digest(SID)));
    assert!(inner.load(&mark).await.expect("load").is_some());
    assert_eq!(store.load(&mark).await.expect("load"), None);
    assert!(store.save(&mark, HashMap::new()).await.is_err());
    store.destroy(&mark).await.expect("destroy");
    store.save(&SID.into(), signed_in).await.expect("save");
    assert_eq!(fake.seen().len(), 2, "the mark is still there");
}

/// Calls the trait method, as `autumn_web::session::revoke_digests` does. The
/// trait default does nothing, so only this path shows a missing override.
async fn revoke_through_autumn(
    store: &impl SessionStore,
    ids: &[&str],
) -> Result<(), SessionStoreError> {
    let digests: Vec<TokenDigest> = ids.iter().map(|id| TokenDigest::new(digest(id))).collect();
    store.revoke_digests(&digests).await
}

#[tokio::test]
async fn a_revocation_from_autumn_removes_the_edge_record() {
    let (fake, store, _) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store
        .save(&SID.into(), signed_in.clone())
        .await
        .expect("save");
    revoke_through_autumn(&store, &[SID]).await.expect("revoke");
    assert_eq!(fake.seen().len(), 2);
    assert_eq!(fake.seen()[1], ("acme".to_owned(), session_key(SID), None));

    store.save(&SID.into(), signed_in).await.expect("save");
    assert_eq!(fake.seen().len(), 2, "no record after the tombstone");
}

#[tokio::test]
async fn a_failed_revocation_from_autumn_is_an_error() {
    let (fake, store, _) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store.save(&SID.into(), signed_in).await.expect("save");
    fake.down.store(true, Ordering::SeqCst);
    assert!(revoke_through_autumn(&store, &[SID]).await.is_err());
}
