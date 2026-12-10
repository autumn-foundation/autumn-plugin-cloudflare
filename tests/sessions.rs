//! `EdgeSessionStore` against a local fake of the Worker publish route.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use autumn_plugin_cloudflare::{
    EdgePublisher, EdgeSessionStore, PublishSecret, SESSION_KEY_PREFIX, session_key,
};
use autumn_web::session::{MemoryStore, SessionStore};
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
    store.save(SID, session.clone()).await.expect("save");
    assert_eq!(inner.load(SID).await.expect("load"), Some(session));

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
        .save(SID, data(&[("csrf", "t"), ("tenant_id", "acme")]))
        .await
        .expect("save");
    store.destroy(SID).await.expect("destroy");
    assert_eq!(fake.seen(), Vec::new());
}

#[tokio::test]
async fn sign_out_publishes_a_tombstone() {
    let (fake, store, inner) = setup().await;
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);

    // Destroy, as `Session::destroy` and a rotation do.
    store.save(SID, signed_in.clone()).await.expect("save");
    store.destroy(SID).await.expect("destroy");
    assert_eq!(inner.load(SID).await.expect("load"), None);

    // The user key removed from a kept session.
    store.save("s2", signed_in).await.expect("save");
    store
        .save("s2", data(&[("tenant_id", "acme")]))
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
    store.save(SID, signed_in.clone()).await.expect("save");
    fake.down.store(true, Ordering::SeqCst);

    assert!(store.destroy(SID).await.is_err());
    assert_eq!(
        inner.load(SID).await.expect("load"),
        Some(signed_in.clone())
    );
    assert!(
        store
            .save(SID, data(&[("tenant_id", "acme")]))
            .await
            .is_err()
    );
    assert_eq!(inner.load(SID).await.expect("load"), Some(signed_in));
}

#[tokio::test]
async fn a_failed_record_publish_still_signs_in() {
    let (fake, store, inner) = setup().await;
    fake.down.store(true, Ordering::SeqCst);
    let signed_in = data(&[("user_id", "u"), ("tenant_id", "acme")]);
    store.save(SID, signed_in.clone()).await.expect("save");
    assert_eq!(inner.load(SID).await.expect("load"), Some(signed_in));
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
        store.save(SID, session).await.expect("save");
    }
    store.destroy(SID).await.expect("destroy");
    assert_eq!(fake.seen(), Vec::new());
}

#[tokio::test]
async fn without_a_tenant_key_the_shard_is_default() {
    let (fake, publisher) = fake_publisher().await;
    let single = EdgeSessionStore::new(MemoryStore::new(), publisher);
    single
        .save(SID, data(&[("user_id", "u")]))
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
