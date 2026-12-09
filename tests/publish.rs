//! The edge publisher against a local fake of the Worker publish route.

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use autumn_plugin_cloudflare::__private::{publish_body, publisher_from_lookup, sign, valid_shard};
use autumn_plugin_cloudflare::{
    EdgeEntry, EdgePublisher, PUBLISH_MAX_ENTRIES, PUBLISH_MAX_KEY_BYTES, PUBLISH_MAX_VERSION,
    PublishError, PublishSecret,
};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::{Value, json};

const SECRET: &str = "a-test-publish-secret";

#[derive(Debug, Clone)]
struct Recorded {
    signed: bool,
    skew: u64,
    content_type: Option<String>,
    /// The raw body. A test parses it, so the fake keeps no parsed copy.
    body: String,
}

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Recorded>>>,
    replies: Arc<Mutex<VecDeque<(u16, String)>>>,
}

impl Fake {
    fn reply(&self, status: u16, body: &str) {
        self.replies
            .lock()
            .expect("lock")
            .push_back((status, body.to_owned()));
    }

    fn seen(&self) -> Vec<Recorded> {
        self.seen.lock().expect("lock").clone()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Checks the signature as the Worker does, then answers from the queue.
async fn route(State(fake): State<Fake>, headers: HeaderMap, body: String) -> impl IntoResponse {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let timestamp: u64 = header("x-autumn-edge-timestamp")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    fake.seen.lock().expect("lock").push(Recorded {
        signed: header("x-autumn-edge-signature") == Some(sign(SECRET, timestamp, &body)),
        skew: now().abs_diff(timestamp),
        content_type: header("content-type"),
        body,
    });
    let next = fake.replies.lock().expect("lock").pop_front();
    let (status, text) = next.unwrap_or_else(|| (200, r#"{"written":2,"stale":1}"#.to_owned()));
    (StatusCode::from_u16(status).expect("status"), text)
}

async fn steal(State(fake): State<Fake>) -> StatusCode {
    fake.seen.lock().expect("lock").push(Recorded {
        signed: false,
        skew: 0,
        content_type: Some("STOLEN".to_owned()),
        body: String::new(),
    });
    StatusCode::OK
}

async fn redirect() -> impl IntoResponse {
    (StatusCode::TEMPORARY_REDIRECT, [("location", "/steal")])
}

async fn fake_worker() -> (Fake, String) {
    let fake = Fake::default();
    let router = Router::new()
        .route("/__autumn/edge/publish", post(route))
        .route("/moved/__autumn/edge/publish", post(redirect))
        .route("/steal", post(steal).get(steal))
        .with_state(fake.clone());
    let addr = common::serve(router).await;
    (fake, format!("http://{addr}"))
}

fn secret() -> PublishSecret {
    PublishSecret::new(SECRET).expect("secret")
}

fn publisher(base: &str) -> EdgePublisher {
    EdgePublisher::new(base, secret()).expect("publisher")
}

fn entries() -> Vec<EdgeEntry> {
    vec![
        EdgeEntry::put("greeting", "hello"),
        EdgeEntry::put("bytes", vec![0_u8, 255, 1]),
        EdgeEntry::delete("old"),
    ]
}

#[test]
fn the_signature_matches_the_edge_host_vectors() {
    // The same vectors are in autumn's crates/autumn-edge/js/test/store.test.mjs.
    let body =
        r#"{"shard":"acme","version":1,"entries":[{"key":"greeting","value_b64":"aGVsbG8="}]}"#;
    assert_eq!(
        sign("edge-secret", 1_765_290_000, body),
        "v1=dafefbd069dff29e076ea3fb2962b098ab222a5e96fbc60940333c440623a4ca"
    );
    assert_eq!(
        sign("s", 0, ""),
        "v1=2572e102ebbc88d57bc0ef48471ee28bb7fc8c6e9c0558b3c8e5d276f84ac9c3"
    );
}

#[test]
fn the_body_is_the_worker_contract() {
    let body: Value =
        serde_json::from_str(&publish_body("acme", 7, &entries()).expect("body")).expect("json");
    assert_eq!(
        body,
        json!({
            "shard": "acme",
            "version": 7,
            "entries": [
                {"key": "greeting", "value_b64": "aGVsbG8="},
                {"key": "bytes", "value_b64": "AP8B"},
                {"key": "old", "value_b64": null},
            ],
        })
    );
}

#[test]
fn base64_pads_every_length() {
    for (value, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        let body: Value = serde_json::from_str(
            &publish_body("a", 0, &[EdgeEntry::put("k", value)]).expect("body"),
        )
        .expect("json");
        assert_eq!(body["entries"][0]["value_b64"], encoded, "{value}");
    }
}

#[test]
fn bad_input_is_refused_before_a_request() {
    let long_key = "k".repeat(PUBLISH_MAX_KEY_BYTES + 1);
    let too_many: Vec<_> = (0..=PUBLISH_MAX_ENTRIES)
        .map(|i| EdgeEntry::delete(format!("k{i}")))
        .collect();
    let cases: Vec<(&str, u64, Vec<EdgeEntry>, &str)> = vec![
        ("Acme", 1, vec![], "the shard"),
        ("", 1, vec![], "the shard"),
        ("acme", PUBLISH_MAX_VERSION + 1, vec![], "the version"),
        ("acme", 1, too_many, "entries or less"),
        ("acme", 1, vec![EdgeEntry::delete("")], "position 0"),
        (
            "acme",
            1,
            vec![EdgeEntry::delete("ok"), EdgeEntry::delete(long_key)],
            "position 1",
        ),
    ];
    for (shard, version, list, expected) in cases {
        let err = publish_body(shard, version, &list).expect_err("refused");
        assert!(
            matches!(&err, PublishError::InvalidInput(text) if text.contains(expected)),
            "{shard}: {err}"
        );
    }
    assert!(publish_body("acme", PUBLISH_MAX_VERSION, &[]).is_ok());
}

#[test]
fn shard_names_follow_the_fleet_rule() {
    for good in ["acme", "a", "0-team_x", &"a".repeat(128)] {
        assert!(valid_shard(good), "{good}");
    }
    for bad in ["", "Acme", "-a", "_a", "a.b", "a/b", &"a".repeat(129)] {
        assert!(!valid_shard(bad), "{bad}");
    }
}

#[tokio::test]
async fn a_publish_is_signed_and_reports_the_store_answer() {
    let (fake, base) = fake_worker().await;
    let report = publisher(&format!("{base}/"))
        .publish("acme", 3, entries())
        .await
        .expect("publish");
    assert_eq!((report.written, report.stale), (2, 1));
    let seen = fake.seen();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].signed);
    assert!(seen[0].skew <= 5, "skew {}", seen[0].skew);
    assert_eq!(seen[0].content_type.as_deref(), Some("application/json"));
    let body: Value = serde_json::from_str(&seen[0].body).expect("json body");
    assert_eq!(body["shard"], "acme");
    assert_eq!(body["version"], 3);
}

#[tokio::test]
async fn a_503_is_sent_again_then_succeeds() {
    let (fake, base) = fake_worker().await;
    fake.reply(503, "the store did not take the publish\n");
    let report = publisher(&base)
        .publish("acme", 1, entries())
        .await
        .expect("publish");
    assert_eq!(report.written, 2);
    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|r| r.signed));
}

#[tokio::test]
async fn after_the_last_attempt_the_store_is_unavailable() {
    let (fake, base) = fake_worker().await;
    for _ in 0..3 {
        fake.reply(503, "the store did not take the publish\nmore");
    }
    let err = publisher(&base)
        .attempts(2)
        .publish("acme", 1, entries())
        .await
        .expect_err("unavailable");
    match err {
        PublishError::Unavailable { attempts, message } => {
            assert_eq!(attempts, 2);
            assert_eq!(message, "the store did not take the publish");
        }
        other => panic!("{other}"),
    }
    assert_eq!(fake.seen().len(), 2);
}

#[tokio::test]
async fn a_refusal_is_not_sent_again() {
    let (fake, base) = fake_worker().await;
    fake.reply(401, "bad signature\n");
    let err = publisher(&base)
        .publish("acme", 1, entries())
        .await
        .expect_err("rejected");
    match err {
        PublishError::Rejected { status, message } => {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(message, "bad signature");
        }
        other => panic!("{other}"),
    }
    assert_eq!(fake.seen().len(), 1);
}

#[tokio::test]
async fn an_answer_that_is_not_a_report_is_an_error() {
    let (fake, base) = fake_worker().await;
    fake.reply(200, "ok");
    let err = publisher(&base)
        .publish("acme", 1, entries())
        .await
        .expect_err("not a report");
    assert!(matches!(err, PublishError::Rejected { status, .. } if status == StatusCode::OK));
}

#[tokio::test]
async fn a_transport_error_is_sent_again_then_unavailable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let err = publisher(&format!("http://{addr}"))
        .attempts(2)
        .publish("acme", 1, entries())
        .await
        .expect_err("no server");
    assert!(
        matches!(err, PublishError::Unavailable { attempts: 2, .. }),
        "{err}"
    );
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (fake, base) = fake_worker().await;
    let err = publisher(&format!("{base}/moved"))
        .publish("acme", 1, entries())
        .await
        .expect_err("redirect");
    assert!(
        matches!(err, PublishError::Rejected { status, .. } if status == StatusCode::TEMPORARY_REDIRECT),
        "{err}"
    );
    assert!(fake.seen().is_empty(), "the redirect was followed");
}

#[test]
fn the_worker_url_must_be_safe() {
    for bad in [
        "http://example.com",
        "ftp://example.com",
        "https://example.com?x=1",
        "https://example.com#f",
        "not a url",
    ] {
        assert!(
            matches!(
                EdgePublisher::new(bad, secret()),
                Err(PublishError::InvalidInput(_))
            ),
            "{bad}"
        );
    }
    for good in [
        "https://edge.example.workers.dev",
        "http://127.0.0.1:8787",
        "http://localhost:8787/",
    ] {
        assert!(EdgePublisher::new(good, secret()).is_ok(), "{good}");
    }
}

#[test]
fn the_secret_is_long_and_never_shown() {
    assert!(matches!(
        PublishSecret::new("short"),
        Err(PublishError::InvalidInput(_))
    ));
    let debug = format!("{:?}", publisher("https://edge.example.workers.dev"));
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(debug.contains("PublishSecret(***)"), "{debug}");
}

#[test]
fn from_lookup_reads_both_variables() {
    let lookup = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    assert!(matches!(
        publisher_from_lookup(lookup(&[])),
        Err(PublishError::MissingEnv("AUTUMN_EDGE_PUBLISH_URL"))
    ));
    assert!(matches!(
        publisher_from_lookup(lookup(&[(
            "AUTUMN_EDGE_PUBLISH_URL",
            "https://edge.example.workers.dev"
        )])),
        Err(PublishError::MissingEnv("AUTUMN_EDGE_PUBLISH_SECRET"))
    ));
    assert!(
        publisher_from_lookup(lookup(&[
            (
                "AUTUMN_EDGE_PUBLISH_URL",
                "https://edge.example.workers.dev"
            ),
            ("AUTUMN_EDGE_PUBLISH_SECRET", SECRET),
        ]))
        .is_ok()
    );
}
