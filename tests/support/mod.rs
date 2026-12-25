//! End-to-end test harness: boots the real `llm-rate-limit-proxy` binary against a
//! throwaway DATA_DIR on a free port, waits for it to become healthy, and exposes
//! an HTTP client that does not auto-follow redirects (so tests can assert on raw
//! status codes).
#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Server {
    child: Child,
    pub base_url: String,
    pub client: reqwest::Client,
    // Held only to keep the temp DATA_DIR alive for the server's lifetime.
    // An Option because `stop_and_release` hands the directory to the caller
    // without moving out of a type that implements Drop.
    _data_dir: Option<tempfile::TempDir>,
}

impl Server {
    pub async fn start() -> Server {
        Self::start_with_env(&[]).await
    }

    /// Boots with the isolation defaults (credhub disabled + the operator
    /// token) plus any extra knobs. `extra` wins on key collision, so a
    /// credhub-specific test can re-enable the integration explicitly.
    pub async fn start_with_env(extra: &[(&str, &str)]) -> Server {
        let mut env: Vec<(&str, &str)> = default_env().to_vec();
        for (k, v) in extra {
            env.retain(|(ek, _)| ek != k);
            env.push((k, v));
        }
        Self::spawn(tempfile::tempdir().unwrap(), &env).await
    }

    /// Boot against a caller-supplied DATA_DIR — the entry point for restart
    /// scenarios, where the second boot must see the first boot's store.
    pub async fn start_at_dir(dir: tempfile::TempDir) -> Server {
        Self::start_at_dir_with_env(dir, &[]).await
    }

    /// `start_at_dir` with explicit env additions over the isolation defaults.
    pub async fn start_at_dir_with_env(dir: tempfile::TempDir, extra: &[(&str, &str)]) -> Server {
        let mut env: Vec<(&str, &str)> = default_env().to_vec();
        for (k, v) in extra {
            env.retain(|(ek, _)| ek != k);
            env.push((k, v));
        }
        Self::spawn(dir, &env).await
    }

    /// Stop the process and hand back its DATA_DIR so a fresh binary can boot
    /// against the same store — the restart an operator actually performs.
    pub async fn stop_and_release(mut self) -> tempfile::TempDir {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self._data_dir
            .take()
            .expect("a running server still holds its DATA_DIR")
    }

    /// The DATA_DIR this server runs against (for tests that inspect the store).
    pub fn data_dir(&self) -> &std::path::Path {
        self._data_dir
            .as_ref()
            .expect("a running server still holds its DATA_DIR")
            .path()
    }

    /// Boot with a pre-written config store (superuser already set up), for
    /// scenarios the wizard can't express — e.g. multiple provider keys.
    pub async fn start_seeded(
        store: &llm_rate_limit_proxy::config::StoredConfig,
        extra: &[(&str, &str)],
    ) -> Server {
        let dir = tempfile::tempdir().unwrap();
        llm_rate_limit_proxy::config::save(dir.path(), store).expect("seed config store");
        Self::spawn(dir, extra).await
    }

    async fn spawn(data_dir: tempfile::TempDir, extra: &[(&str, &str)]) -> Server {
        let port = free_port();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_llm-rate-limit-proxy"));
        cmd.env("HOST", "127.0.0.1")
            .env("PORT", port.to_string())
            .env("DATA_DIR", data_dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn llm-rate-limit-proxy binary");

        let base_url = format!("http://127.0.0.1:{port}");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        for _ in 0..100 {
            if let Ok(Some(status)) = child.try_wait() {
                panic!("llm-rate-limit-proxy exited before becoming healthy: {status}");
            }
            if let Ok(r) = client.get(format!("{base_url}/health")).send().await {
                if r.status().is_success() {
                    return Server {
                        child,
                        base_url,
                        client,
                        _data_dir: Some(data_dir),
                    };
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = child.kill();
        panic!("llm-rate-limit-proxy did not become healthy within 10s");
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base_url))
            .send()
            .await
            .expect("GET failed")
    }

    pub async fn post_form(&self, path: &str, form: &[(&str, &str)]) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.base_url))
            .form(form)
            .send()
            .await
            .expect("POST failed")
    }

    /// A request from a brand-new client with no credentials — an anonymous browser.
    pub async fn get_anon(&self, path: &str) -> reqwest::Response {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("{}{path}", self.base_url))
            .send()
            .await
            .expect("GET failed")
    }

    /// GET with the operator Bearer token attached.
    pub async fn get_op(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(OP_TOKEN)
            .send()
            .await
            .expect("GET failed")
    }

    /// POST JSON with the operator Bearer token attached.
    pub async fn post_json_op(&self, path: &str, body: serde_json::Value) -> reqwest::Response {
        self.client
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(OP_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("POST failed")
    }
}

/// The operator token every console-authenticated test presents. The env token
/// channel is the manual path in production and the deterministic one here:
/// the default spawn env also carries LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE=1,
/// so a developer machine with a real `cred` on PATH cannot leak test runs
/// into their real ledger.
pub const OP_TOKEN: &str = "test-operator-token";

/// The env every default server boot carries.
pub fn default_env() -> [(&'static str, &'static str); 2] {
    [
        ("LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE", "1"),
        ("LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN", OP_TOKEN),
    ]
}

/// A store with one provider — the seed that used to be the wizard's job.
/// Returns the store and a client key's secret.
pub fn store_with_provider(
    name: &str,
    mock_url: &str,
    api_key: &str,
) -> (llm_rate_limit_proxy::config::StoredConfig, String) {
    use llm_rate_limit_proxy::config::{Provider, ProviderKey, StoredConfig, STORE_VERSION};
    let (secret, rec) = llm_rate_limit_proxy::auth::new_client_key("test", "main");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: name.into(),
            base_url: mock_url.to_string(),
            protocol: Default::default(),
            keys: vec![ProviderKey {
                key: api_key.into(),
                enabled: true,
                rpm: 40,
                owner: "main".into(),
            }],
        }],
        clients: vec![rec],
        aliases: vec![],
        settings: Default::default(),
    };
    (store, secret)
}

/// Boot a server seeded with one provider and the operator token env — the
/// replacement for the old wizard+login dance. Returns the server and the
/// seeded client key.
pub async fn boot_with_key(name: &str, mock_url: &str, api_key: &str) -> (Server, String) {
    let (store, key) = store_with_provider(name, mock_url, api_key);
    let s = Server::start_seeded(&store, &default_env()).await;
    (s, key)
}

/// [`boot_with_key`] for tests that don't need the client key.
pub async fn boot_with_provider(name: &str, mock_url: &str, api_key: &str) -> Server {
    boot_with_key(name, mock_url, api_key).await.0
}

/// [`boot_with_key`] with extra env knobs layered over the isolation defaults
/// (e.g. the provider-window test timer).
pub async fn boot_with_key_env(
    name: &str,
    mock_url: &str,
    api_key: &str,
    extra: &[(&str, &str)],
) -> (Server, String) {
    let (store, key) = store_with_provider(name, mock_url, api_key);
    let mut env: Vec<(&str, &str)> = default_env().to_vec();
    for (k, v) in extra {
        env.retain(|(ek, _)| ek != k);
        env.push((k, v));
    }
    let s = Server::start_seeded(&store, &env).await;
    (s, key)
}

/// A stand-in upstream provider: answers any path with a small JSON body, so a
/// proxied request can be observed arriving on the other side.
pub async fn start_mock_upstream() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|| async {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"mock":"ok"}"#,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider that echoes the request body back — used to observe what the
/// proxy actually forwarded (e.g. a rewritten model).
pub async fn start_echo_mock() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|body: axum::body::Bytes| async move {
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider that reports which API key served the request, so a test can
/// observe routing decisions (affinity, spillover) instead of inferring them.
pub async fn start_key_reporting_mock() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|headers: axum::http::HeaderMap| async move {
            let key = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .trim_start_matches("Bearer ")
                .to_string();
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                format!(r#"{{"served_by":"{key}"}}"#),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider that 429s `sick_key` with a `Retry-After`, counting how many
/// times that key is presented. Lets a test prove the proxy remembers a rebuff
/// across requests instead of rediscovering the same wall on every one.
pub async fn start_benching_mock(
    sick_key: &str,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use axum::response::IntoResponse;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let sick = format!("Bearer {sick_key}");
    let counter = hits.clone();
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(move |headers: axum::http::HeaderMap| {
            let sick = sick.clone();
            let counter = counter.clone();
            async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth == sick {
                    counter.fetch_add(1, Ordering::Relaxed);
                    return (
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        [(axum::http::header::RETRY_AFTER, "5")],
                        r#"{"error":"rate limited"}"#,
                    )
                        .into_response();
                }
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"mock":"ok"}"#,
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{port}"), hits)
}

/// A mock provider that rebuffs *every* key. Failing over cannot help against
/// this, which is the signature of a model-scoped limit rather than a per-key one.
pub async fn start_pressured_mock() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|| async {
            (
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                [(axum::http::header::RETRY_AFTER, "1")],
                r#"{"error":"too many concurrent requests for this model"}"#,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider serving a model catalog, counting how often it is asked.
/// Lets a test prove catalog polls are answered from cache rather than forwarded.
pub async fn start_catalog_mock(
    model_id: &str,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let body = format!(r#"{{"object":"list","data":[{{"id":"{model_id}","object":"model"}}]}}"#);
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(move || {
            let counter = counter.clone();
            let body = body.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{port}"), hits)
}

/// A mock provider that rejects any request carrying `stream_options`, the way a
/// model that doesn't support the field would. Everything else succeeds.
pub async fn start_rejects_stream_options_mock() -> String {
    use axum::response::IntoResponse;
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|body: axum::body::Bytes| async move {
            if String::from_utf8_lossy(&body).contains("stream_options") {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    r#"{"error":"unknown field stream_options"}"#,
                )
                    .into_response();
            }
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"mock":"ok"}"#,
            )
                .into_response()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider that waits `delay` before answering — used to trip deadlines.
pub async fn start_slow_mock(delay: Duration) -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(move || async move {
            tokio::time::sleep(delay).await;
            (
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                r#"{"mock":"ok"}"#,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// A mock provider that 429s any request bearing `bad_key` and 200s the rest —
/// lets a test prove the proxy fails a request over from a bad key to a good one.
pub async fn start_failover_mock(bad_key: &str) -> String {
    let bad = format!("Bearer {bad_key}");
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(move |headers: axum::http::HeaderMap| {
            let bad = bad.clone();
            async move {
                use axum::response::IntoResponse;
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == bad {
                    (
                        axum::http::StatusCode::TOO_MANY_REQUESTS,
                        r#"{"error":"rate"}"#,
                    )
                        .into_response()
                } else {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        r#"{"mock":"ok"}"#,
                    )
                        .into_response()
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

#[derive(Clone)]
struct MockState {
    violations: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    hits: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    limit: usize,
    window: Duration,
}

async fn enforce_handler(
    axum::extract::State(st): axum::extract::State<MockState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    st.total.fetch_add(1, Ordering::Relaxed);
    let key = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let now = Instant::now();
    let over = {
        let mut map = st.hits.lock().unwrap();
        let dq = map.entry(key).or_default();
        while let Some(&front) = dq.front() {
            if now.duration_since(front) >= st.window {
                dq.pop_front();
            } else {
                break;
            }
        }
        dq.push_back(now);
        dq.len() > st.limit
    };
    if over {
        st.violations.fetch_add(1, Ordering::Relaxed);
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"rate"}"#,
        )
            .into_response();
    }
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"mock":"ok"}"#,
    )
        .into_response()
}

pub struct EnforcingMock {
    pub base_url: String,
    pub violations: Arc<AtomicUsize>,
    pub total: Arc<AtomicUsize>,
}

/// A mock provider that strictly enforces `limit` requests per `window` per key,
/// counting every excess as a violation — the yardstick the load test asserts on.
pub async fn start_enforcing_mock(limit: usize, window: Duration) -> EnforcingMock {
    let st = MockState {
        violations: Arc::new(AtomicUsize::new(0)),
        total: Arc::new(AtomicUsize::new(0)),
        hits: Arc::new(Mutex::new(HashMap::new())),
        limit,
        window,
    };
    let (violations, total) = (st.violations.clone(), st.total.clone());
    let app = axum::Router::new()
        .route("/{*rest}", axum::routing::any(enforce_handler))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    EnforcingMock {
        base_url: format!("http://127.0.0.1:{port}"),
        violations,
        total,
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An Anthropic-shaped upstream. Reports back which credential headers it was
/// presented with and echoes the body it received, so a test can prove the proxy
/// authenticated the Anthropic way and forwarded the request unaltered.
pub async fn start_anthropic_mock() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(
            |headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                let h = |n: &str| {
                    headers
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string()
                };
                let sent: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    serde_json::json!({
                        "id": "msg_test",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-test",
                        "content": [{"type": "text", "text": "ok"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 11, "output_tokens": 7},
                        // Observation surface for the test, not part of the protocol.
                        "saw_x_api_key": h("x-api-key"),
                        "saw_authorization": h("authorization"),
                        "saw_anthropic_version": h("anthropic-version"),
                        "saw_body": sent,
                    })
                    .to_string(),
                )
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}

/// An Anthropic upstream that streams the real four-frame shape: input tokens
/// nested under `message` in `message_start`, output tokens and the stop reason
/// arriving later in `message_delta`.
pub async fn start_anthropic_stream_mock() -> String {
    let app = axum::Router::new().route(
        "/{*rest}",
        axum::routing::any(|| async {
            let frames = concat!(
                "event: message_start\n",
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"type\":\"message\",",
                "\"role\":\"assistant\",\"model\":\"claude-test\",\"content\":[],",
                "\"usage\":{\"input_tokens\":42,\"output_tokens\":0}}}\n\n",
                "event: content_block_delta\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,",
                "\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
                "event: message_delta\n",
                "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},",
                "\"usage\":{\"output_tokens\":9}}\n\n",
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            );
            (
                [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                frames,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{port}")
}
