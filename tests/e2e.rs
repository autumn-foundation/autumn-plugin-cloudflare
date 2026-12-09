//! End-to-end tests: a real Autumn app (`examples/hello.rs`) in a child
//! process. Requests come from `127.0.0.1`. Tests that need a Cloudflare
//! peer set `CLOUDFLARE_RANGES=127.0.0.0/8`.

mod common;

use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_mins(2);

/// Returns `(target dir, profile dir)` of this test binary.
///
/// Cargo puts a test binary in `<target>/<profile>/deps/` or, with the
/// newer build layout, in `<target>/<profile>/build/<pkg>/<hash>/out/`.
/// The profile dir is the nearest parent named `debug` or `release`.
fn dirs() -> (PathBuf, PathBuf) {
    let exe = std::env::current_exe().expect("exe");
    let profile_dir = profile_dir_of(&exe).expect("profile dir");
    let target_dir = profile_dir.parent().expect("target dir").to_path_buf();
    (target_dir, profile_dir)
}

/// Returns the nearest parent of `exe` named `debug` or `release`.
fn profile_dir_of(exe: &FsPath) -> Option<PathBuf> {
    exe.ancestors()
        .skip(1)
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n == "debug" || n == "release")
        })
        .map(FsPath::to_path_buf)
}

#[test]
fn profile_dir_is_found_in_both_build_layouts() {
    let old = FsPath::new("/t/debug/deps/e2e-1");
    let new = FsPath::new("/t/release/build/pkg/abc/out/e2e-1");
    assert_eq!(profile_dir_of(old), Some(PathBuf::from("/t/debug")));
    assert_eq!(profile_dir_of(new), Some(PathBuf::from("/t/release")));
    assert_eq!(profile_dir_of(FsPath::new("/t/x/e2e-1")), None);
}

/// Builds the example one time, with the profile of this test binary.
fn example_binary() -> &'static FsPath {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let (target_dir, profile_dir) = dirs();
        let mut cmd = Command::new(env!("CARGO"));
        // Remove the variables that cargo set for this test. Build scripts
        // watch some of them, so they cause a full rebuild.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("CARGO_") && key != "CARGO_HOME" {
                cmd.env_remove(key);
            }
        }
        cmd.args([
            "build",
            "--quiet",
            "--message-format=json-render-diagnostics",
            "--example",
            "hello",
            "--target-dir",
        ])
        .arg(&target_dir)
        .current_dir(env!("CARGO_MANIFEST_DIR"));
        if profile_dir.file_name().is_some_and(|n| n == "release") {
            cmd.arg("--release");
        }
        cmd.stderr(Stdio::inherit());
        let out = cmd.output().expect("cargo build");
        assert!(out.status.success(), "example build failed");
        // Read the path from cargo. Do not guess it from the layout.
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "hello")
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .expect("cargo reports the example executable")
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// A child app process. Drop stops it.
struct App {
    child: Child,
    port: u16,
    log: PathBuf,
}

impl App {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .stderr(Stdio::null())
            .status();
        for _ in 0..500 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the example with a clean environment and `env`.
fn spawn(env: &[(&str, String)]) -> App {
    let port = free_port();
    let (target_dir, _) = dirs();
    let log_dir = target_dir.join("e2e-logs");
    std::fs::create_dir_all(&log_dir).expect("log dir");
    let log = log_dir.join(format!("app-{port}.log"));
    let out = std::fs::File::create(&log).expect("log file");
    let err = out.try_clone().expect("log file");
    let mut cmd = Command::new(example_binary());
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("AUTUMN_LOG__LEVEL", "warn")
        .env("AUTUMN_SERVER__PORT", port.to_string())
        .env("AUTUMN_SERVER__HOST", "127.0.0.1")
        .env(
            "AUTUMN_SECURITY__TRUSTED_HOSTS__HOSTS",
            "127.0.0.1,localhost",
        )
        .env("AUTUMN_SERVER__PRESTOP_GRACE_SECS", "0")
        .env("AUTUMN_SERVER__SHUTDOWN_TIMEOUT_SECS", "1")
        .current_dir(&log_dir)
        .stdout(out)
        .stderr(err);
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    App {
        child: cmd.spawn().expect("spawn example"),
        port,
        log,
    }
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("json body")
    }
}

async fn send(app: &App, method: &str, path: &str, headers: &[(&str, &str)]) -> Option<Reply> {
    let client = reqwest::Client::new();
    let mut req = client.request(
        method.parse().expect("method"),
        format!("http://127.0.0.1:{}{path}", app.port),
    );
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = req.send().await.ok()?;
    Some(Reply {
        status: res.status().as_u16(),
        headers: res.headers().clone(),
        body: res.text().await.ok()?,
    })
}

/// Waits until the app answers, with the given headers.
async fn ready(app: &App, headers: &[(&str, &str)]) {
    let wait = tokio::time::timeout(WAIT, async {
        loop {
            // Check the body, so a different server on the port does not count.
            if let Some(reply) = send(app, "GET", "/posts/0", headers).await
                && (reply.body == "post 0" || reply.status == 403)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(wait.is_ok(), "app did not start. Log:\n{}", app.log());
}

fn loopback_is_cloudflare() -> (&'static str, String) {
    ("CLOUDFLARE_RANGES", "127.0.0.0/8".to_owned())
}

#[tokio::test]
async fn visitor_ip_reaches_the_handler_and_the_rate_limit() {
    let app = spawn(&[
        loopback_is_cloudflare(),
        ("AUTUMN_SECURITY__RATE_LIMIT__ENABLED", "true".to_owned()),
        (
            "AUTUMN_SECURITY__RATE_LIMIT__REQUESTS_PER_SECOND",
            "0.01".to_owned(),
        ),
        ("AUTUMN_SECURITY__RATE_LIMIT__BURST", "1".to_owned()),
    ]);
    ready(&app, &[("cf-connecting-ip", "192.0.2.250")]).await;

    let a = [
        ("cf-connecting-ip", "203.0.113.7"),
        ("cf-ray", "8f0e1d2c3b4a5968-AMS"),
        ("cf-ipcountry", "NL"),
        ("cf-visitor", r#"{"scheme":"https"}"#),
    ];
    let first = send(&app, "GET", "/whoami", &a).await.expect("reply");
    assert_eq!(first.status, 200, "{}", first.body);
    let body = first.json();
    assert_eq!(body["client_addr"], "203.0.113.7");
    assert_eq!(body["cloudflare"]["client_ip"], "203.0.113.7");
    assert_eq!(body["cloudflare"]["edge_ip"], "127.0.0.1");
    assert_eq!(body["cloudflare"]["ray"], "8f0e1d2c3b4a5968-AMS");
    assert_eq!(body["cloudflare"]["country"], "NL");
    assert_eq!(body["cloudflare"]["scheme"], "https");

    // The same visitor is now over its limit.
    let second = send(&app, "GET", "/whoami", &a).await.expect("reply");
    assert_eq!(second.status, 429, "{}", second.body);

    // Another visitor through the same edge has its own limit.
    let b = [("cf-connecting-ip", "198.51.100.9")];
    let third = send(&app, "GET", "/whoami", &b).await.expect("reply");
    assert_eq!(third.status, 200, "{}", third.body);
    assert_eq!(third.json()["client_addr"], "198.51.100.9");
}

#[tokio::test]
async fn spoofed_headers_from_other_peers_have_no_effect() {
    let app = spawn(&[]);
    ready(&app, &[]).await;
    let reply = send(
        &app,
        "GET",
        "/whoami",
        &[("cf-connecting-ip", "203.0.113.7"), ("cf-ray", "x")],
    )
    .await
    .expect("reply");
    assert_eq!(reply.status, 200);
    let body = reply.json();
    assert_eq!(body["client_addr"], "127.0.0.1");
    assert_eq!(body["cloudflare"], Value::Null);
}

#[tokio::test]
async fn origin_lock_rejects_other_peers() {
    let app = spawn(&[("CLOUDFLARE_LOCK_ORIGIN", "1".to_owned())]);
    ready(&app, &[]).await;
    let reply = send(&app, "GET", "/whoami", &[]).await.expect("reply");
    assert_eq!(reply.status, 403);
}

#[tokio::test]
async fn shared_secret_is_required() {
    let app = spawn(&[
        loopback_is_cloudflare(),
        ("CLOUDFLARE_ORIGIN_SECRET", "s3cret".to_owned()),
    ]);
    ready(&app, &[]).await;
    let ok = send(
        &app,
        "GET",
        "/whoami",
        &[
            ("cf-connecting-ip", "203.0.113.7"),
            ("x-origin-auth", "s3cret"),
        ],
    )
    .await
    .expect("reply");
    assert_eq!(ok.json()["client_addr"], "203.0.113.7");
    let bad = send(
        &app,
        "GET",
        "/whoami",
        &[
            ("cf-connecting-ip", "203.0.113.7"),
            ("x-origin-auth", "nope"),
        ],
    )
    .await
    .expect("reply");
    assert_eq!(bad.json()["client_addr"], "127.0.0.1");
}

#[tokio::test]
async fn pages_carry_cache_tags() {
    let app = spawn(&[]);
    ready(&app, &[]).await;
    let reply = send(&app, "GET", "/posts/7", &[]).await.expect("reply");
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.headers.get("cache-tag").and_then(|v| v.to_str().ok()),
        Some("post:7,posts")
    );
}

#[derive(Clone, Default)]
struct FakeApi {
    purges: Arc<Mutex<Vec<(String, Value)>>>,
    ip_hits: Arc<AtomicUsize>,
}

async fn fake_purge(
    State(fake): State<FakeApi>,
    headers: HeaderMap,
    body: axum::Json<Value>,
) -> axum::Json<Value> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    fake.purges.lock().expect("lock").push((auth, body.0));
    axum::Json(json!({"success": true, "errors": [], "messages": [], "result": {"id": "x"}}))
}

async fn fake_ips(State(fake): State<FakeApi>) -> axum::Json<Value> {
    fake.ip_hits.fetch_add(1, Ordering::SeqCst);
    axum::Json(json!({
        "result": {"ipv4_cidrs": ["192.0.2.0/24"], "ipv6_cidrs": ["2001:db8::/32"]},
        "success": true, "errors": [], "messages": []
    }))
}

async fn fake_api() -> (FakeApi, String) {
    let fake = FakeApi::default();
    let router = Router::new()
        .route("/client/v4/zones/{zone}/purge_cache", post(fake_purge))
        .route("/client/v4/ips", get(fake_ips))
        .with_state(fake.clone());
    let addr = common::serve(router).await;
    (fake, format!("http://{addr}/client/v4"))
}

#[tokio::test]
async fn handler_purges_through_the_api() {
    let (fake, base) = fake_api().await;
    let app = spawn(&[
        (
            "CLOUDFLARE_ZONE_ID",
            "023e105f4ecef8ad9ca31a8372d0c353".to_owned(),
        ),
        ("CLOUDFLARE_API_TOKEN", "tok-e2e".to_owned()),
        ("CLOUDFLARE_API_BASE", base),
    ]);
    ready(&app, &[]).await;
    let reply = send(&app, "POST", "/purge/posts", &[])
        .await
        .expect("reply");
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body, "purged 1");
    let purges = fake.purges.lock().expect("lock").clone();
    assert_eq!(
        purges,
        [("Bearer tok-e2e".to_owned(), json!({"tags": ["posts"]}))]
    );
}

#[tokio::test]
async fn ranges_refresh_at_startup() {
    // Loopback starts as an edge. The API list does not have loopback, so
    // after the refresh, loopback requests are direct.
    let (fake, base) = fake_api().await;
    let app = spawn(&[
        loopback_is_cloudflare(),
        ("CLOUDFLARE_RANGES_URL", format!("{base}/ips")),
        ("CLOUDFLARE_REFRESH_SECS", "3600".to_owned()),
    ]);
    ready(&app, &[]).await;
    let found = tokio::time::timeout(WAIT, async {
        loop {
            let reply = send(
                &app,
                "GET",
                "/whoami",
                &[("cf-connecting-ip", "203.0.113.7")],
            )
            .await
            .expect("reply");
            if reply.json()["client_addr"] == "127.0.0.1" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(found.is_ok(), "refresh did not run. Log:\n{}", app.log());
    assert!(fake.ip_hits.load(Ordering::SeqCst) >= 1);
}

/// What the fake Worker saw: whether the signature was good, and the body.
type Published = Arc<Mutex<Vec<(bool, String)>>>;

/// A fake edge Worker publish route. It records the body and checks the
/// signature as the Worker does.
async fn fake_publish(
    State(seen): State<Published>,
    headers: HeaderMap,
    body: String,
) -> axum::Json<Value> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let timestamp: u64 = header("x-autumn-edge-timestamp").parse().unwrap_or(0);
    let signed = header("x-autumn-edge-signature")
        == autumn_plugin_cloudflare::__private::sign("e2e-publish-secret", timestamp, &body);
    seen.lock().expect("lock").push((signed, body));
    axum::Json(json!({"written": 1, "stale": 0}))
}

#[tokio::test]
async fn handler_publishes_to_the_edge_store() {
    let seen: Published = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new()
        .route("/__autumn/edge/publish", post(fake_publish))
        .with_state(Arc::clone(&seen));
    let addr = common::serve(router).await;
    let app = spawn(&[
        ("AUTUMN_EDGE_PUBLISH_URL", format!("http://{addr}")),
        (
            "AUTUMN_EDGE_PUBLISH_SECRET",
            "e2e-publish-secret".to_owned(),
        ),
    ]);
    ready(&app, &[]).await;
    let reply = send(&app, "POST", "/publish/acme", &[])
        .await
        .expect("reply");
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body, "written 1");
    let seen: Vec<(bool, Value)> = seen
        .lock()
        .expect("lock")
        .iter()
        .map(|(signed, body)| (*signed, serde_json::from_str(body).expect("json body")))
        .collect();
    assert_eq!(
        seen,
        [(
            true,
            json!({
                "shard": "acme",
                "version": 1,
                "entries": [{"key": "greeting", "value_b64": "aGVsbG8gZnJvbSBhY21l"}],
            })
        )]
    );
}
