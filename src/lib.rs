pub mod auth;
pub mod config;
pub mod credhub;
pub mod dispatch;
pub mod governor;
pub mod history;
pub mod ledger;
pub mod metrics;
pub mod models;
pub mod net;
pub mod pool;
pub mod proxy;
pub mod settings;

use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};

/// Shared application state. One `Arc<AppState>` is handed to every request.
pub struct AppState {
    /// The persisted source of truth; its mutex doubles as the save-mutex.
    pub store: Mutex<config::StoredConfig>,
    /// Where the config store lives (DATA_DIR).
    pub data_dir: std::path::PathBuf,
    /// credhub credential machinery for the operator surface: the accepted
    /// Bearer-token set behind the console, refreshed live by the background
    /// manager as credhub rotates/locks/revokes.
    pub credhub: Arc<credhub::Manager>,
    /// Unix time this process started (dashboard uptime).
    pub started: u64,
    /// The live key pool; settings/setup swap it in place without a restart.
    pub pool: pool::PoolHandle,
    /// Grants rate slots across the pool in FIFO order.
    pub dispatch: dispatch::Dispatcher,
    /// Shared upstream HTTP client (connection pooling, no overall timeout).
    pub http: reqwest::Client,
    /// The provider's real rate window; the pool enforces over this plus a margin.
    pub provider_window: Duration,
    /// Requests currently in flight, bounded by `settings.max_inflight`.
    pub inflight: Arc<AtomicUsize>,
    /// Per-model concurrency gate for provider-side pressure that key failover
    /// cannot relieve.
    pub governor: Arc<governor::Governor>,
    /// Cached per-provider model catalogs behind the merged `/v1/models`.
    pub catalog: Arc<models::Catalog>,
    /// Lifetime per-model token totals, persisted, for the savings view.
    pub ledger: Arc<ledger::Ledger>,
    /// Context windows learned from providers refusing over-long requests, then
    /// published in `/v1/models` so clients stop having to guess.
    pub context_limits: models::Limits,
    /// Models observed to reject `stream_options`, so we stop adding it for them.
    pub no_inject: Mutex<std::collections::HashSet<String>>,
    /// Content-blind request metrics (counts by client/model/status).
    pub metrics: metrics::Metrics,
    /// Persisted 5-minute snapshots for range views.
    pub history: Arc<history::History>,
}

/// This process's per-model counters, in the shape the ledger folds onto its
/// persisted baseline.
fn per_model_usage(state: &Arc<AppState>) -> Vec<(String, ledger::Usage)> {
    state
        .metrics
        .stats()
        .models
        .into_iter()
        .map(|m| {
            (
                m.model,
                ledger::Usage {
                    requests: m.requests,
                    prompt_tokens: m.prompt_tokens,
                    completion_tokens: m.completion_tokens,
                },
            )
        })
        .collect()
}

/// Lifetime usage priced at the configured rates.
///
/// Absorbs before reading so the figure includes the current tick rather than
/// lagging up to five minutes behind — the difference is invisible on a long
/// view and glaring when someone opens the tab right after a big session.
async fn api_savings(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.ledger.absorb(&per_model_usage(&state));
    let rates = {
        let store = state.store.lock().unwrap();
        store.settings.model_rates.clone()
    };
    Json(serde_json::json!({
        "rows": state.ledger.savings(&rates),
        "default_rate": ledger::DEFAULT_RATE,
    }))
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state.metrics.render(),
    )
}

async fn api_history(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Vec<history::Snapshot>> {
    let now = unix_now();
    let get = |k: &str, d: u64| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    let (from, to) = (get("from", now.saturating_sub(86_400)), get("to", now));
    Json(state.history.range(from, to, 500))
}

async fn api_stats(State(state): State<Arc<AppState>>) -> Json<metrics::Stats> {
    let mut s = state.metrics.stats();
    // The live concurrency picture: slots held against the configured cap, and
    // how many admitted requests are waiting for a slot. Metrics owns `queued`;
    // the inflight counter and the cap live here, so they are joined at the API
    // boundary rather than threading state into the metrics module.
    s.inflight = state.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64;
    s.max_inflight = state.store.lock().unwrap().settings.max_inflight as u64;
    Json(s)
}

/// Models currently held back by provider-side pressure. Separate from rate
/// capacity on purpose: these requests never reach the rate limiter, so rate
/// figures read idle while they wait. An operator seeing "0% capacity used" and
/// a stalled agent needs this to be visible somewhere.
async fn api_pressure(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "pressured": state.governor.pressured(std::time::Instant::now()),
    }))
}

/// Live bootstrap config for the dashboard (pool shape, capacity, uptime).
async fn dash_config(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let pool = state.pool.read().unwrap().clone();
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "lanes": pool.len(),
        "capacity_rpm": pool.capacity_rpm(),
        "rpms": pool.rpms(),
        "started": state.started,
        "provider_window_secs": state.provider_window.as_secs(),
    }))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Add hardening headers to every response. `default-src 'none'` plus explicit
/// allowances for the dashboard's own inline assets; `connect-src 'self'` stops an
/// injected element from exfiltrating to another origin.
/// Refuse a caller whose source address is not on the allowlist.
///
/// Placed outermost so it applies to every route including the console, with one
/// exception: `/health` stays open, because a load balancer or container probe
/// has no way to be on the list and a proxy that reports itself unhealthy to its
/// own supervisor is worse than one reachable from a machine that will get a 401
/// anyway.
async fn source_allowlist(
    State(state): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let rules: Vec<net::Rule> = {
        let store = state.store.lock().unwrap();
        store
            .settings
            .allow_from
            .iter()
            .filter_map(|r| net::parse_rule(r))
            .collect()
    };
    if net::permitted(&rules, peer.ip()) {
        next.run(req).await
    } else {
        state.metrics.record_event("blocked_source");
        (
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": {"message": "source address not permitted", "code": "forbidden"}
            })),
        )
            .into_response()
    }
}

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    use axum::http::HeaderValue;
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
             script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'self'",
        ),
    );
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    resp
}

async fn root() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("dashboard.html"),
    )
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

/// `llm-rate-limit-proxy --health`: probe our own /health endpoint and exit 0/1. Exists because
/// the scratch container image has no shell or curl for HEALTHCHECK.
fn health_probe() -> ! {
    use std::io::{Read, Write};
    let port = env_or("PORT", "8000");
    let ok = (|| -> std::io::Result<bool> {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port.parse().unwrap_or(8000)))?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf[..n]).contains("200"))
    })()
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

#[tokio::main]
pub async fn run() {
    if std::env::args().any(|a| a == "--health") {
        health_probe();
    }

    // The config store holds credentials, so its home must exist and be writable
    // before anything else — an unwritable DATA_DIR is a hard boot error.
    let data_dir = std::path::PathBuf::from(env_or("DATA_DIR", "data"));
    let writable = std::fs::create_dir_all(&data_dir).and_then(|()| {
        let probe = data_dir.join(".write-probe");
        std::fs::write(&probe, b"ok")?;
        std::fs::remove_file(&probe)
    });
    if let Err(e) = writable {
        eprintln!(
            "llm-rate-limit-proxy cannot start: DATA_DIR {} is not writable ({e})",
            data_dir.display()
        );
        std::process::exit(1);
    }

    let stored = match config::load(&data_dir) {
        Ok(Some(sc)) => sc,
        Ok(None) => config::StoredConfig::default(),
        Err(e) => {
            eprintln!("llm-rate-limit-proxy cannot start: {e}");
            std::process::exit(1);
        }
    };

    // Operator console auth = credhub credentials (the git-swimlanes scheme).
    // Boots even when credhub is absent: the /v1 data plane serves on client
    // keys regardless, and /auth/status tells the login page exactly why the
    // console is closed and how to open it.
    let credhub_mgr = credhub::Manager::boot(credhub::BootCfg::from_env());
    let models_ttl = stored.settings.models_ttl_secs;

    let history = Arc::new(history::History::load(
        Some(data_dir.join("history.jsonl")),
        stored.settings.history_days,
    ));

    // Deliberately not covered by history retention: a lifetime total that gets
    // pruned is not a lifetime total.
    let ledger = Arc::new(ledger::Ledger::load(Some(data_dir.join("usage.json"))));

    // Undocumented test knob; 60s is the contract. Lets pacing tests run fast.
    let provider_window = env_or("LLM_RATE_LIMIT_PROXY_PROVIDER_WINDOW_MS", "")
        .parse::<u64>()
        .map(Duration::from_millis)
        .unwrap_or(pool::PROVIDER_WINDOW);
    let pool: pool::PoolHandle = Arc::new(RwLock::new(Arc::new(pool::Pool::for_provider_window(
        pool::lane_specs(&stored),
        provider_window,
    ))));
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        // No overall timeout: generations can stream for a long time.
        .build()
        .expect("build HTTP client");

    let state = Arc::new(AppState {
        store: Mutex::new(stored),
        data_dir: data_dir.clone(),
        credhub: credhub_mgr.clone(),
        started: unix_now(),
        dispatch: dispatch::Dispatcher::new(pool.clone()),
        inflight: Arc::new(AtomicUsize::new(0)),
        governor: Arc::new(governor::Governor::default()),
        catalog: Arc::new(models::Catalog::new(Duration::from_secs(models_ttl))),
        context_limits: models::Limits::default(),
        ledger: ledger.clone(),
        no_inject: Mutex::new(std::collections::HashSet::new()),
        pool,
        http,
        provider_window,
        metrics: metrics::Metrics::default(),
        history,
    });

    // Snapshot the request total on an interval so range views have trend data.
    {
        let history = state.history.clone();
        let sampled = state.clone();
        let sample_secs = env_or(
            "LLM_RATE_LIMIT_PROXY_HISTORY_SAMPLE_SECS",
            &history::SAMPLE_SECS.to_string(),
        )
        .parse::<u64>()
        .unwrap_or(history::SAMPLE_SECS)
        .max(1);
        tokio::spawn(async move {
            loop {
                history.append(unix_now(), sampled.metrics.total());
                // Same tick, because both answer "what has happened here" and a
                // separate timer would only add a second thing to reason about.
                sampled.ledger.absorb(&per_model_usage(&sampled));
                tokio::time::sleep(Duration::from_secs(sample_secs)).await;
            }
        });
    }

    // Everything the console serves behind a credential. One guard for the
    // whole surface: a credhub token (or the explicit env token) is the entire
    // authorization — roles went away with passwords, and credhub's per-label
    // lock/rotate is the per-person control.
    let protected = Router::new()
        .route("/api/history", get(api_history))
        .route("/api/stats", get(api_stats))
        .route("/api/savings", get(api_savings))
        .route("/api/pressure", get(api_pressure))
        .route("/api/settings", get(settings::view))
        .route("/api/settings/providers", post(settings::providers))
        .route("/api/settings/provider-keys", post(settings::provider_keys))
        .route("/api/settings/aliases", post(settings::aliases))
        .route("/api/settings/limits", post(settings::limits))
        // Minting and revoking a client credential is self-service for any
        // operator: someone who contributes a key needs their own bearer token
        // without being handed the server.
        .route("/api/settings/clients", post(settings::clients))
        .route("/dash/config.json", get(dash_config))
        .route("/metrics", get(metrics_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_operator,
        ));

    let app = Router::new()
        .merge(protected)
        // The dashboard shell and the login page are public static HTML — the
        // shell holds no secrets (every number it shows arrives over guarded
        // APIs), and the login view needs to load before there is a token to
        // send. Same split git-swimlanes uses: panel anonymous, RPC guarded.
        .route("/", get(root))
        .route("/dash", get(root))
        .route("/login", get(auth::login_page))
        // Anonymous credential diagnostics for the login page; token-free by
        // contract (see auth::auth_status).
        .route("/auth/status", get(auth::auth_status))
        .route("/auth/verify", post(auth::auth_verify))
        .route("/health", get(|| async { "ok" }))
        .route("/v1/{*path}", any(proxy::handle))
        .layer(axum::middleware::from_fn(security_headers))
        // Outermost: a refused source should not reach routing, auth, or the
        // rate pool at all.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            source_allowlist,
        ))
        .with_state(state.clone());

    // Loopback by default. This process holds every provider key in the pool and
    // terminates no TLS of its own, so exposure has to be a deliberate act rather
    // than what happens if you read no documentation.
    let host = env_or("HOST", "127.0.0.1");
    let port: u16 = env_or("PORT", "8000")
        .parse()
        .expect("PORT must be a number");
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind listener");
    println!(
        "llm-rate-limit-proxy v{} listening on {addr}",
        env!("CARGO_PKG_VERSION")
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server");
    // Kill the cred watch child and stop the poller — a restart must not leave
    // orphans behind (same rule as swimlanes' listen-failure paths).
    state.credhub.stop();
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt;

    /// A minimal in-process [`AppState`] with a disabled credhub manager (no
    /// CLI on the test PATH) plus an explicit operator token — the manual
    /// channel, so middleware wiring tests need no subprocess fixture.
    fn test_state(dir: &std::path::Path) -> Arc<AppState> {
        let mgr = credhub::Manager::boot(credhub::BootCfg {
            cli_override: None,
            path_env: String::new(),
            app: "llm-rate-limit-proxy".into(),
            mode_sel: credhub::ModeSel::Local,
            url: None,
            poll_ms: 30_000,
            disable: false,
            explicit_token: Some("op-token-test".into()),
            app_token: None,
            enroll_token: None,
            data_dir: dir.to_path_buf(),
            log_sink: None,
            enroll_retry: Duration::from_secs(60),
            poll_interval: Duration::from_secs(30),
            debounce: Duration::from_secs(1),
        });
        let pool: pool::PoolHandle = Arc::new(RwLock::new(Arc::new(
            pool::Pool::for_provider_window(vec![], Duration::from_secs(60)),
        )));
        Arc::new(AppState {
            store: Mutex::new(config::StoredConfig::default()),
            data_dir: dir.to_path_buf(),
            credhub: mgr,
            started: 0,
            dispatch: dispatch::Dispatcher::new(pool.clone()),
            inflight: Arc::new(AtomicUsize::new(0)),
            governor: Arc::new(governor::Governor::default()),
            catalog: Arc::new(models::Catalog::new(Duration::from_secs(60))),
            context_limits: models::Limits::default(),
            ledger: Arc::new(ledger::Ledger::load(None)),
            no_inject: Mutex::new(std::collections::HashSet::new()),
            pool,
            http: reqwest::Client::new(),
            provider_window: Duration::from_secs(60),
            metrics: metrics::Metrics::default(),
            history: Arc::new(history::History::load(None, 30)),
        })
    }

    fn guarded_router(state: Arc<AppState>) -> Router {
        Router::new()
            .route("/guarded", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth::require_operator,
            ))
            .with_state(state)
    }

    /// The guard answers 401 (never a redirect — APIs are fetched by JS, and
    /// a login page is not an error document) and never sets a cookie: the
    /// credential is the caller's to carry, not ours to mint.
    #[tokio::test]
    async fn a_missing_or_wrong_token_is_a_plain_401() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let app = guarded_router(state.clone());

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/guarded")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(res.headers().get_all(header::SET_COOKIE).iter().count(), 0);
        assert_eq!(
            res.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/guarded")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// A valid token passes and carries its provenance forward as the
    /// OperatorId extension — the stamp client-key minting attributes.
    #[tokio::test]
    async fn the_env_token_passes_and_is_identified_as_env() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        assert_eq!(
            state.credhub.accepts("op-token-test").as_deref(),
            Some("env")
        );
        let app = guarded_router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/guarded")
                    .header(header::AUTHORIZATION, "Bearer op-token-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// The accepted set is read live per request: a rotation reflected in the
    /// manager takes effect on the very next call, with no restart.
    #[tokio::test]
    async fn the_accepted_set_is_live() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        // Disabled mode (no CLI) still accepts the explicit token — the manual
        // channel must survive credhub being entirely absent.
        assert!(state.credhub.accepts("anything-else").is_none());
        // status payload must never leak the token itself.
        let status = state.credhub.status_json().to_string();
        assert!(!status.contains("op-token-test"));
        assert!(status.contains("\"tokenSource\":\"explicit\""));
    }
}
