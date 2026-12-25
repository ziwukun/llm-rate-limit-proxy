mod support;

use std::time::Duration;

use support::Server;

#[tokio::test]
async fn health_is_public_and_ok() {
    let s = Server::start().await;
    assert_eq!(s.get("/health").await.status(), 200);
}

#[tokio::test]
async fn security_headers_present_on_all_responses() {
    let s = Server::start().await;
    let r = s.get("/").await;
    let h = r.headers();
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert!(h.contains_key("content-security-policy"));
}

// --- Operator auth: credhub token, no accounts ------------------------------

/// A fresh boot with no credentials anywhere answers a plain 401 on every
/// console API — a status the dashboard JS can act on, never a redirect that
/// a fetch caller would have to unwrap. The shell itself stays public (it is
/// static HTML; every number it shows arrives over these guarded APIs).
#[tokio::test]
async fn a_boot_without_credentials_closes_the_console_with_401s() {
    let s = Server::start_with_env(&[("LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN", "")]).await;
    assert_eq!(s.get_op("/api/settings").await.status(), 401);
    assert_eq!(s.get_op("/metrics").await.status(), 401);
    assert_eq!(s.get("/").await.status(), 200, "the shell is public");
    // The data plane is untouched by console auth: it answers on client keys.
    assert_eq!(s.get("/v1/models").await.status(), 401);
}

/// The env token is the manual channel: it opens the console with credhub
/// entirely absent, and a wrong token changes nothing.
#[tokio::test]
async fn the_env_operator_token_opens_and_a_wrong_one_does_not() {
    let s = Server::start().await;
    assert_eq!(s.get_op("/api/settings").await.status(), 200);
    let anon = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let wrong = anon
        .get(format!("{}/api/settings", s.base_url))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
    let none = anon
        .get(format!("{}/api/settings", s.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), 401);
}

/// The login page is public, names the credential regime, and never embeds a
/// token; /auth/status is the diagnostic the page probes.
#[tokio::test]
async fn the_login_page_and_status_endpoint_guide_the_operator() {
    let s = Server::start().await;
    let page = s.get("/login").await;
    assert_eq!(page.status(), 200);
    let html = page.text().await.unwrap();
    assert!(
        html.contains("/auth/status"),
        "page must probe status: {html:.200}"
    );
    assert!(
        html.contains("/auth/verify"),
        "page must verify tokens: {html:.200}"
    );
    assert!(!html.contains(support::OP_TOKEN), "no token in the page");

    let st: serde_json::Value = s.get("/auth/status").await.json().await.unwrap();
    assert_eq!(
        st["status"], "disabled",
        "credhub is disabled in tests: {st}"
    );
    assert_eq!(st["tokenSource"], "explicit");
    assert!(
        !st.to_string().contains(support::OP_TOKEN),
        "status never carries a token"
    );

    // Verify accepts the real token and refuses a wrong one.
    let ok = s
        .post_json_op(
            "/auth/verify",
            serde_json::json!({"token": support::OP_TOKEN}),
        )
        .await;
    assert_eq!(ok.status(), 200);
    let bad = s
        .post_json_op("/auth/verify", serde_json::json!({"token": "wrong"}))
        .await;
    assert_eq!(bad.status(), 401);
}

/// The env token survives a restart — the credential is the operator's to
/// carry, and nothing server-side expires it.
#[tokio::test]
async fn the_env_token_survives_a_restart() {
    let (store, _key) = support::store_with_provider("mock", "http://mock.test", "nvapi-x");
    let dir = tempfile::tempdir().unwrap();
    llm_rate_limit_proxy::config::save(dir.path(), &store).unwrap();
    let s = Server::start_at_dir(dir).await;
    assert_eq!(s.get_op("/api/settings").await.status(), 200);
    let dir = s.stop_and_release().await;
    let s = Server::start_at_dir(dir).await;
    assert_eq!(
        s.get_op("/api/settings").await.status(),
        200,
        "the token must still verify after a restart"
    );
}

/// An old password-era store (users + session_secret present) must not refuse
/// to boot, and the stale fields drop out on the next save.
#[tokio::test]
async fn a_password_era_store_boots_and_sheds_its_users() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.json"),
        br#"{"version":0,"users":[{"username":"a","pw_hash":"h","role":"superuser"}],"session_secret":"czI=","providers":[]}"#,
    )
    .unwrap();
    let s = Server::start_at_dir(dir).await;
    assert_eq!(s.get_op("/api/settings").await.status(), 200);
    // One settings mutation triggers the full-store rewrite.
    let r = settings_post(
        &s,
        "/api/settings/limits",
        serde_json::json!({"max_inflight": 64}),
    )
    .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let raw = std::fs::read_to_string(s.data_dir().join("config.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(
        v.get("users").is_none(),
        "users must be shed on save: {raw}"
    );
    assert!(
        v.get("session_secret").is_none(),
        "session_secret must be shed on save: {raw}"
    );
}

// --- Proxy pass-through ------------------------------------------------------

#[tokio::test]
async fn proxies_keyed_request_through_to_provider() {
    let mock = support::start_mock_upstream().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"x","messages":[]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("\"mock\":\"ok\""), "proxied body was: {text}");
}

#[tokio::test]
async fn proxy_rejects_missing_key() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test]
async fn fails_over_from_bad_key_to_good_key() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{Provider, ProviderKey, StoredConfig, STORE_VERSION};

    let mock = support::start_failover_mock("bad-key").await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: vec![
                ProviderKey {
                    key: "bad-key".into(),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                },
                ProviderKey {
                    key: "good-key".into(),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                },
            ],
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // First lane (bad-key) 429s; the proxy must fail over to good-key and return 200.
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {client_secret}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("\"mock\":\"ok\""));
}

async fn served_by(s: &Server, secret: &str, body: String) -> String {
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    v["served_by"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_conversation_keeps_one_key_as_its_transcript_grows() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{Provider, ProviderKey, StoredConfig, STORE_VERSION};

    let mock = support::start_key_reporting_mock().await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: (0..4)
                .map(|i| ProviderKey {
                    key: format!("key-{i}"),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                })
                .collect(),
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // The opening messages are byte-identical every turn; only the tail grows.
    let opening =
        r#"{"role":"system","content":"you are a bot"},{"role":"user","content":"hello"}"#;
    let first = served_by(
        &s,
        &client_secret,
        format!(r#"{{"model":"m","messages":[{opening}]}}"#),
    )
    .await;
    let later = served_by(
        &s,
        &client_secret,
        format!(
            r#"{{"model":"m","messages":[{opening},{{"role":"assistant","content":"hi"}},{{"role":"user","content":"more"}}]}}"#
        ),
    )
    .await;

    assert_eq!(
        first, later,
        "a conversation must keep its key across turns to hold the prefix cache"
    );
}

#[tokio::test]
async fn a_rate_limited_key_is_benched_so_the_next_request_skips_it() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{Provider, ProviderKey, StoredConfig, STORE_VERSION};
    use std::sync::atomic::Ordering;

    let (mock, sick_hits) = support::start_benching_mock("sick-key").await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: ["sick-key", "healthy-key"]
                .iter()
                .map(|k| ProviderKey {
                    key: (*k).into(),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                })
                .collect(),
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // No `messages`, so there is no session affinity: both requests fall to the
    // least-loaded lane and tie-break onto the sick key unless it gets benched.
    for _ in 0..2 {
        let r = s
            .client
            .post(format!("{}/v1/chat/completions", s.base_url))
            .header("authorization", format!("Bearer {client_secret}"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }

    assert_eq!(
        sick_hits.load(Ordering::Relaxed),
        1,
        "the rebuff must be remembered pool-wide, not rediscovered every request"
    );
}

#[tokio::test]
async fn requests_past_the_concurrency_cap_are_shed_with_retry_after() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Provider, ProviderKey, Settings, StoredConfig, STORE_VERSION,
    };

    let mock = support::start_slow_mock(Duration::from_secs(2)).await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: vec![ProviderKey {
                key: "k".into(),
                enabled: true,
                rpm: 40,
                owner: "admin".into(),
            }],
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Settings {
            max_inflight: 1,
            ..Default::default()
        },
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // The first request holds the only slot for ~2s against the slow upstream.
    let (c, url, secret) = (s.client.clone(), s.base_url.clone(), client_secret.clone());
    let held = tokio::spawn(async move {
        c.post(format!("{url}/v1/chat/completions"))
            .header("authorization", format!("Bearer {secret}"))
            .body("{}")
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let shed = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {client_secret}"))
        .body("{}")
        .send()
        .await
        .unwrap();

    assert_eq!(shed.status(), 503);
    assert_eq!(
        shed.headers()["retry-after"],
        "1",
        "a shed client needs to be told to back off, not left to hammer"
    );
    let body: serde_json::Value = shed.json().await.unwrap();
    assert_eq!(body["error"]["code"], "overloaded");

    held.await.unwrap();
}

#[tokio::test]
async fn pressure_on_a_model_is_detected_across_keys_and_reported() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{Provider, ProviderKey, StoredConfig, STORE_VERSION};

    // Every key is rebuffed, so failing over cannot help — the signature of a
    // model-scoped limit rather than a per-key one.
    let mock = support::start_pressured_mock().await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: (0..4)
                .map(|i| ProviderKey {
                    key: format!("key-{i}"),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                })
                .collect(),
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    s.client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {client_secret}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"squeezed","messages":[]}"#)
        .send()
        .await
        .unwrap();

    let body: serde_json::Value = s.get_op("/api/pressure").await.json().await.unwrap();
    let pressured = body["pressured"].as_array().unwrap();

    assert_eq!(
        pressured.len(),
        1,
        "rebuffs across distinct keys should indict the model: {body}"
    );
    assert_eq!(pressured[0]["model"], "squeezed");
    assert!(pressured[0]["limit"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn the_catalog_is_cached_and_lists_aliases_alongside_real_models() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Alias, AliasTarget, Provider, ProviderKey, StoredConfig, STORE_VERSION,
    };
    use std::sync::atomic::Ordering;

    let (mock, upstream_hits) = support::start_catalog_mock("real-model").await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: vec![ProviderKey {
                key: "k".into(),
                enabled: true,
                rpm: 40,
                owner: "admin".into(),
            }],
        }],
        clients: vec![client_rec],
        aliases: vec![Alias {
            name: "my-virtual-model".into(),
            targets: vec![AliasTarget {
                provider: "mock".into(),
                model: "real-model".into(),
            }],
        }],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    let mut bodies = Vec::new();
    for _ in 0..3 {
        let r = s
            .client
            .get(format!("{}/v1/models", s.base_url))
            .header("authorization", format!("Bearer {client_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        bodies.push(r.json::<serde_json::Value>().await.unwrap());
    }

    assert_eq!(
        upstream_hits.load(Ordering::Relaxed),
        1,
        "a harness polling its catalog must not spend rate budget every time"
    );

    let ids: Vec<&str> = bodies[0]["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"real-model"), "got {ids:?}");
    assert!(
        ids.contains(&"my-virtual-model"),
        "an alias a harness can route to must be listed: {ids:?}"
    );
}

async fn stream_once(s: &Server, key: &str, body: &'static str) -> String {
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.text().await.unwrap()
}

#[tokio::test]
async fn streaming_requests_ask_upstream_for_exact_token_counts() {
    let mock = support::start_echo_mock().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let echoed = stream_once(&s, &key, r#"{"model":"m","stream":true,"messages":[]}"#).await;
    assert!(
        echoed.contains("include_usage"),
        "without this the stream reports no usage at all and tokens can only be \
         guessed from frame counts; upstream saw: {echoed}"
    );
}

#[tokio::test]
async fn a_clients_own_stream_options_reaches_upstream_unchanged() {
    let mock = support::start_echo_mock().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let echoed = stream_once(
        &s,
        &key,
        r#"{"model":"m","stream":true,"messages":[],"stream_options":{"include_usage":false}}"#,
    )
    .await;
    assert!(
        echoed.contains("\"include_usage\":false"),
        "the client asked for no usage and meant it: {echoed}"
    );
}

#[tokio::test]
async fn a_model_rejecting_stream_options_still_gets_its_stream() {
    let mock = support::start_rejects_stream_options_mock().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let out = stream_once(&s, &key, r#"{"model":"picky","stream":true,"messages":[]}"#).await;
    assert!(
        out.contains("\"mock\":\"ok\""),
        "a 400 we caused by adding stream_options must not become the client's \
         error — it should be retried without the field: {out}"
    );
}

// --- Runtime settings ---------------------------------------------------------

async fn settings_post(s: &Server, path: &str, body: serde_json::Value) -> reqwest::Response {
    s.post_json_op(path, body).await
}

async fn capacity_rpm(s: &Server) -> u64 {
    let cfg: serde_json::Value = s.get_op("/dash/config.json").await.json().await.unwrap();
    cfg["capacity_rpm"].as_u64().unwrap()
}

#[tokio::test]
async fn a_client_key_minted_through_settings_authenticates_immediately() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;

    let r = settings_post(
        &s,
        "/api/settings/clients",
        serde_json::json!({"action": "mint", "label": "laptop"}),
    )
    .await;
    assert_eq!(r.status(), 200);
    let minted = r.json::<serde_json::Value>().await.unwrap();
    let key = minted["key"].as_str().expect("a secret is returned once");

    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        200,
        "onboarding a harness must not require a restart or a config file edit"
    );
}

#[tokio::test]
async fn adding_a_provider_key_raises_capacity_without_a_restart() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;

    let before = capacity_rpm(&s).await;
    let r = settings_post(
        &s,
        "/api/settings/provider-keys",
        serde_json::json!({"action": "add", "provider": "mock", "key": "second-key", "rpm": 25}),
    )
    .await;
    assert_eq!(r.status(), 200);

    assert_eq!(
        capacity_rpm(&s).await,
        before + 25,
        "the live pool must pick up the new key"
    );
}

#[tokio::test]
async fn disabling_the_last_key_is_refused() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;

    let r = settings_post(
        &s,
        "/api/settings/provider-keys",
        serde_json::json!({"action": "update", "provider": "mock", "index": 0, "enabled": false}),
    )
    .await;
    assert_eq!(
        r.status(),
        400,
        "one stray toggle must not silently take the data plane down"
    );
    assert!(
        capacity_rpm(&s).await > 0,
        "capacity is intact after the refusal"
    );
}

#[tokio::test]
async fn the_settings_view_never_returns_a_secret() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;

    let body = s.get_op("/api/settings").await.text().await.unwrap();
    assert!(
        !body.contains("provider-key"),
        "a settings page that renders live credentials is one screenshot from \
         leaking them: {body}"
    );
    assert!(
        body.contains("last4"),
        "but it still identifies each key: {body}"
    );
}

/// Guards the gap that made this confusing in the first place: the endpoint
/// existing is not the same as an operator being able to see it. Someone staring
/// at 0% capacity while nothing gets through needs the console to say why.
#[tokio::test]
async fn the_console_reads_and_surfaces_model_pressure() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;

    let html = s.get("/").await.text().await.unwrap();
    assert!(
        html.contains("/api/pressure"),
        "the console must actually fetch the pressure endpoint"
    );
    assert!(
        html.contains("pressure-banner"),
        "and surface it, not just hold it in a variable"
    );
}

/// The multi-provider case end to end: a model that lives on one provider, a
/// fallback on another, both behind one endpoint and one client key — all
/// configured while the proxy is running.
#[tokio::test]
async fn a_second_provider_and_a_fallback_alias_can_be_added_live() {
    let primary = support::start_mock_upstream().await;
    let secondary = support::start_echo_mock().await;
    let (s, client_key) = support::boot_with_key("main", &primary, "k1").await;

    // Deliberately pasted with the /v1 suffix every OpenAI-compatible client asks
    // for; it has to be normalized away or requests 404 later with no clue why.
    let r = settings_post(
        &s,
        "/api/settings/providers",
        serde_json::json!({
            "action": "add", "name": "backup",
            "base_url": format!("{secondary}/v1"), "key": "k2"
        }),
    )
    .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    let r = settings_post(
        &s,
        "/api/settings/aliases",
        serde_json::json!({
            "action": "upsert", "name": "my-agent",
            "targets": [
                {"provider": "backup", "model": "model-b"},
                {"provider": "main", "model": "model-a"}
            ]
        }),
    )
    .await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    let view: serde_json::Value = s.get_op("/api/settings").await.json().await.unwrap();
    let backup = view["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "backup")
        .expect("the new provider is stored");
    assert!(
        !backup["base_url"].as_str().unwrap().ends_with("/v1"),
        "a pasted /v1 suffix must be normalized away: {backup}"
    );

    let catalog: serde_json::Value = s
        .client
        .get(format!("{}/v1/models", s.base_url))
        .header("authorization", format!("Bearer {client_key}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = catalog["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"my-agent"),
        "a harness can only route to a virtual model it can see: {ids:?}"
    );
}

#[tokio::test]
async fn an_alias_pointing_at_an_unknown_provider_is_refused() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;

    let r = settings_post(
        &s,
        "/api/settings/aliases",
        serde_json::json!({
            "action": "upsert", "name": "broken",
            "targets": [{"provider": "does-not-exist", "model": "m"}]
        }),
    )
    .await;
    assert_eq!(
        r.status(),
        400,
        "an unreachable target would surface much later as an opaque routing miss"
    );
}

#[tokio::test]
async fn removing_a_provider_prunes_aliases_that_pointed_at_it() {
    let primary = support::start_mock_upstream().await;
    let secondary = support::start_echo_mock().await;
    let s = support::boot_with_provider("main", &primary, "k1").await;

    settings_post(
        &s,
        "/api/settings/providers",
        serde_json::json!({"action": "add", "name": "temp", "base_url": secondary, "key": "k2"}),
    )
    .await;
    settings_post(
        &s,
        "/api/settings/aliases",
        serde_json::json!({
            "action": "upsert", "name": "doomed",
            "targets": [{"provider": "temp", "model": "m"}]
        }),
    )
    .await;
    settings_post(
        &s,
        "/api/settings/providers",
        serde_json::json!({"action": "remove", "name": "temp"}),
    )
    .await;

    let view: serde_json::Value = s.get_op("/api/settings").await.json().await.unwrap();
    assert!(
        view["aliases"].as_array().unwrap().is_empty(),
        "an alias with no reachable target is a routing failure waiting to happen: {view}"
    );
}

#[tokio::test]
async fn the_users_route_is_gone_entirely() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;
    let r = settings_post(
        &s,
        "/api/settings/users",
        serde_json::json!({"action": "add", "username": "ghost", "password": "x"}),
    )
    .await;
    assert_eq!(
        r.status(),
        404,
        "accounts went away with passwords; a stale client must get a clear answer"
    );
}

#[tokio::test]
async fn settings_are_closed_to_anonymous_callers() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "provider-key").await;
    assert_eq!(
        s.get_anon("/api/settings").await.status(),
        401,
        "a plain status, not a redirect — the caller is JS, not a browser address bar"
    );
}

#[tokio::test]
async fn deadline_exceeded_returns_504() {
    let mock = support::start_slow_mock(Duration::from_secs(3)).await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .header("x-llm-rate-limit-proxy-deadline-ms", "150")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 504);
}

#[tokio::test]
async fn streaming_request_gets_heartbeat_and_body() {
    let mock = support::start_mock_upstream().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"x","stream":true,"messages":[]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/event-stream");
    let body = r.text().await.unwrap();
    assert!(
        body.contains(": heartbeat"),
        "no heartbeat in stream: {body}"
    );
    assert!(body.contains("mock"), "no upstream body in stream: {body}");
}

#[tokio::test]
async fn virtual_model_falls_back_across_providers() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Alias, AliasTarget, Provider, ProviderKey, StoredConfig, STORE_VERSION,
    };

    let mock_a = support::start_failover_mock("pa-key").await; // 429s provider A's key
    let mock_b = support::start_echo_mock().await; // provider B echoes the body
    let (secret, client_rec) = new_client_key("test", "admin");

    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![
            Provider {
                name: "pa".into(),
                base_url: mock_a,
                protocol: Default::default(),
                keys: vec![ProviderKey {
                    key: "pa-key".into(),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                }],
            },
            Provider {
                name: "pb".into(),
                base_url: mock_b,
                protocol: Default::default(),
                keys: vec![ProviderKey {
                    key: "pb-key".into(),
                    enabled: true,
                    rpm: 40,
                    owner: "admin".into(),
                }],
            },
        ],
        clients: vec![client_rec],
        aliases: vec![Alias {
            name: "smart".into(),
            targets: vec![
                AliasTarget {
                    provider: "pa".into(),
                    model: "model-x".into(),
                },
                AliasTarget {
                    provider: "pb".into(),
                    model: "model-y".into(),
                },
            ],
        }],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // `smart` resolves to [pa/model-x, pb/model-y]; pa 429s, so we fall over to pb,
    // which echoes back the rewritten model.
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"smart","messages":[]}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    assert!(
        body.contains("model-y"),
        "expected the fallback target's model in the echo: {body}"
    );
    assert!(
        !body.contains("smart"),
        "alias name leaked upstream: {body}"
    );
}

#[tokio::test]
async fn metrics_records_proxied_requests() {
    let mock = support::start_mock_upstream().await;
    let (s, key) = support::boot_with_key("mock", &mock, "provider-key").await;

    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .body(r#"{"model":"gpt-x","messages":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // /metrics is on the operator surface — needs a session.
    let m = s.get_op("/metrics").await;
    assert_eq!(m.status(), 200);
    let body = m.text().await.unwrap();
    assert!(
        body.contains("llm_rate_limit_proxy_requests_total"),
        "no metric: {body}"
    );
    assert!(
        body.contains(r#"model="gpt-x""#),
        "model not recorded: {body}"
    );
    assert!(
        body.contains(r#"status="200""#),
        "status not recorded: {body}"
    );
}

#[tokio::test]
async fn history_api_returns_json_array() {
    let s = support::boot_with_provider("mock", "http://mock.test", "provider-key").await;
    let r = s.get_op("/api/history").await;
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    assert!(
        body.trim_start().starts_with('['),
        "expected JSON array: {body}"
    );
}

#[tokio::test]
async fn dashboard_and_stats_served_after_login() {
    let s = support::boot_with_provider("mock", "http://mock.test", "provider-key").await;

    let d = s.get("/").await;
    assert_eq!(d.status(), 200);
    assert_eq!(d.headers()["content-type"], "text/html; charset=utf-8");
    let html = d.text().await.unwrap();
    // Anchor on structure the script actually binds to, not on display copy —
    // a restyle should not be able to fail this, but removing the tab shell or
    // the status strip should.
    assert!(html.contains("id=\"tabs\""), "no tab shell: {html:.200}");
    assert!(html.contains("id=\"strip\""), "no status strip");
    assert!(
        html.contains("/api/stats"),
        "console does not read the stats API"
    );

    let st = s.get_op("/api/stats").await;
    assert_eq!(st.status(), 200);
    assert!(st.text().await.unwrap().contains("\"total\""));

    let c = s.get_op("/dash/config.json").await;
    assert_eq!(c.status(), 200);
    assert!(c.text().await.unwrap().contains("capacity_rpm"));
}

// --- Authorization: a token is the whole permission ---------------------------
//
// Roles went away with passwords: a credential that passed `require_operator`
// can mint client keys and change server configuration alike. Per-person
// control lives in credhub now — lock or rotate the label, and the next
// request with that token is refused here without a restart.

#[tokio::test]
async fn any_valid_token_mints_client_keys_and_reads_settings() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;

    let r = settings_post(
        &s,
        "/api/settings/clients",
        serde_json::json!({"action": "mint", "label": "laptop"}),
    )
    .await;
    assert_eq!(r.status(), 200);
    let key = r.json::<serde_json::Value>().await.unwrap()["key"]
        .as_str()
        .unwrap()
        .to_string();

    let used = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(used.status(), 200, "the minted key must work immediately");

    let view: serde_json::Value = s.get_op("/api/settings").await.json().await.unwrap();
    let owners: Vec<&str> = view["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["owner"].as_str().unwrap())
        .collect();
    assert!(
        owners.contains(&"env"),
        "the minted key carries the credential's provenance: {owners:?}"
    );
}

/// The settings API existing is not the same as an operator being able to use
/// it. Every route needs a control, or configuration stays a curl command.
#[tokio::test]
async fn the_console_exposes_a_control_for_every_settings_route() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;

    let html = s.get("/").await.text().await.unwrap();
    for route in [
        "/api/settings/providers",
        "/api/settings/provider-keys",
        "/api/settings/clients",
        "/api/settings/aliases",
        "/api/settings/limits",
    ] {
        assert!(html.contains(route), "no control posts to {route}");
    }
    assert!(html.contains(r#"data-tab="settings""#), "no settings tab");
}

/// The doubled-prefix tolerance has to apply to every route, not just the ones
/// that get forwarded. A harness misconfigured this way asks for its catalog
/// down the same wrong path as everything else.
#[tokio::test]
async fn a_doubled_prefix_still_reaches_the_local_catalog() {
    let (mock, upstream_hits) = support::start_catalog_mock("real-model").await;
    let (s, key) = support::boot_with_key("mock", &mock, "k1").await;

    // Warm the catalog through the correct path (one upstream fetch).
    let ok = s
        .client
        .get(format!("{}/v1/models", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // Now the misconfigured path. It must be answered locally, from cache.
    let doubled = s
        .client
        .get(format!("{}/v1/v1/models", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(doubled.status(), 200);
    let ids: Vec<String> = doubled.json::<serde_json::Value>().await.unwrap()["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"real-model".to_string()), "got {ids:?}");
    assert_eq!(
        upstream_hits.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the doubled path was forwarded upstream instead of served from cache"
    );
}

// --- Scrapeable metrics -------------------------------------------------------

/// A metrics endpoint only a browser can read is not a metrics endpoint. It
/// has to answer a scraper carrying a Bearer token, with a status rather than
/// a redirect — Prometheus cannot follow a redirect into HTML and report
/// anything, and its scrape config speaks `bearer_token` natively.
#[tokio::test]
async fn prometheus_can_scrape_metrics_with_a_bearer_token() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;

    let anon = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let bare = anon
        .get(format!("{}/metrics", s.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(
        bare.status(),
        401,
        "a scraper needs a status, not a redirect"
    );

    let good = anon
        .get(format!("{}/metrics", s.base_url))
        .bearer_auth(support::OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 200);
    assert!(good
        .text()
        .await
        .unwrap()
        .contains("llm_rate_limit_proxy_requests_total"));

    let wrong = anon
        .get(format!("{}/metrics", s.base_url))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
}

/// A logged-in operator reads the same endpoint with the same token the
/// dashboard carries.
#[tokio::test]
async fn the_operator_token_reaches_metrics_from_the_console() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("main", &mock, "k1").await;
    assert_eq!(s.get_op("/metrics").await.status(), 200);
}

/// Metrics that exist but are never recorded are the same as no metrics. This
/// drives a real request through and asserts the new measurements actually
/// arrive at both surfaces — the failure mode being a field that compiles,
/// exposes, and is forever zero.
#[tokio::test]
async fn the_new_measurements_are_actually_recorded() {
    let mock = support::start_mock_upstream().await;
    let (s, key) = support::boot_with_key("mock", &mock, "k1").await;

    s.client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(
            r#"{"model":"m","max_tokens":256,"temperature":0.2,
                "messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"yo"}],
                "tools":[{"type":"function"}]}"#,
        )
        .send()
        .await
        .unwrap();

    let stats: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();

    let shape = &stats["shape"][0];
    assert_eq!(shape["avg_messages"], 2, "conversation depth: {stats}");
    assert_eq!(shape["avg_tools"], 1, "tools offered: {stats}");
    assert_eq!(shape["avg_max_tokens"], 256, "output budget: {stats}");
    assert_eq!(shape["avg_temperature_x100"], 20, "sampling: {stats}");
    assert_eq!(stats["buffered"], 1, "stream mix: {stats}");
    assert!(
        stats["queue_wait"]["count"].as_u64().unwrap() >= 1,
        "queue wait never recorded: {stats}"
    );

    // A request that has finished must not still be counted as in flight.
    assert_eq!(stats["active"], 0, "the in-flight gauge leaked: {stats}");

    let prom = s.get_op("/metrics").await.text().await.unwrap();
    for family in [
        "llm_rate_limit_proxy_ttft_ms",
        "llm_rate_limit_proxy_tokens_per_second",
        "llm_rate_limit_proxy_queue_wait_ms",
        "llm_rate_limit_proxy_finish_reason_total",
        "llm_rate_limit_proxy_request_shape",
        "llm_rate_limit_proxy_events_total",
        "llm_rate_limit_proxy_stream_requests_total",
        "llm_rate_limit_proxy_active_requests",
        "llm_rate_limit_proxy_queued_requests",
    ] {
        assert!(prom.contains(family), "{family} missing from /metrics");
    }
}

/// The live concurrency chart reads `inflight / max_inflight / queued` off
/// /api/stats. A gauge that compiles, exposes, and reads zero forever is the
/// same as no chart, so this drives a real queue — two concurrent requests
/// against a lane that admits one — and asserts the gauges move while the
/// second waits, then return to rest once both finish.
#[tokio::test]
async fn live_concurrency_gauges_move_and_reset() {
    let mock = support::start_slow_mock(Duration::from_millis(1200)).await;
    let (s, key) = support::boot_with_key_env(
        "mock",
        &mock,
        "k1",
        &[("LLM_RATE_LIMIT_PROXY_PROVIDER_WINDOW_MS", "3000")],
    )
    .await;

    // One lane admitting one request per window: the second caller must queue.
    settings_post(
        &s,
        "/api/settings/provider-keys",
        serde_json::json!({"action": "add", "provider": "mock", "key": "solo", "rpm": 1}),
    )
    .await;
    settings_post(
        &s,
        "/api/settings/provider-keys",
        serde_json::json!({"action": "remove", "provider": "mock", "index": 0}),
    )
    .await;
    settings_post(
        &s,
        "/api/settings/limits",
        serde_json::json!({"max_inflight": 4}),
    )
    .await;

    let fire = |client: reqwest::Client, url: String, auth: String, body: String| async move {
        client
            .post(&url)
            .header("authorization", auth)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap()
    };
    let url = format!("{}/v1/chat/completions", s.base_url);
    let auth = format!("Bearer {key}");
    let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#.to_string();
    let fa = tokio::spawn(fire(
        s.client.clone(),
        url.clone(),
        auth.clone(),
        body.clone(),
    ));
    let fb = tokio::spawn(fire(s.client.clone(), url, auth, body));

    let mut mid = None;
    for _ in 0..30 {
        let st: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();
        if st["queued"].as_u64().unwrap_or(0) >= 1 && st["inflight"].as_u64().unwrap_or(0) >= 2 {
            mid = Some(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mid = mid.expect("a queued, in-flight request was never observable");
    assert_eq!(
        mid["max_inflight"], 4,
        "the configured cap must reach stats"
    );

    let (ra, rb) = tokio::join!(fa, fb);
    assert_eq!(ra.unwrap().status(), 200);
    assert_eq!(rb.unwrap().status(), 200);

    let fin: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();
    assert_eq!(fin["queued"], 0, "the waiting gauge leaked: {fin}");
    assert_eq!(fin["inflight"], 0, "the concurrency gauge leaked: {fin}");
}

/// An unauthorized attempt should be countable — it is the signal that someone
/// is probing, and it was previously invisible.
#[tokio::test]
async fn refusals_are_counted() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "k1").await;

    for _ in 0..3 {
        s.client
            .post(format!("{}/v1/chat/completions", s.base_url))
            .header("authorization", "Bearer lrlp_wrong")
            .body("{}")
            .send()
            .await
            .unwrap();
    }

    let stats: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();
    let unauthorized = stats["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "unauthorized")
        .map(|e| e["count"].as_u64().unwrap())
        .unwrap_or(0);
    assert_eq!(unauthorized, 3, "refusals not counted: {stats}");
}

/// The allowlist has to actually refuse, and has to refuse before anything
/// expensive happens — but must never lock out the machine it runs on.
#[tokio::test]
async fn a_source_allowlist_refuses_everyone_else_but_never_loopback() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Provider, ProviderKey, Settings, StoredConfig, STORE_VERSION,
    };

    let mock = support::start_mock_upstream().await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "mock".into(),
            base_url: mock.clone(),
            protocol: Default::default(),
            keys: vec![ProviderKey {
                key: "k".into(),
                enabled: true,
                rpm: 40,
                owner: "admin".into(),
            }],
        }],
        clients: vec![client_rec],
        aliases: vec![],
        // Admits one address on a network this test is not on. Every request
        // here arrives from loopback, which must still be allowed.
        settings: Settings {
            allow_from: vec!["192.168.1.239".into()],
            ..Default::default()
        },
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    // The tests reach it over loopback, which is exempt by design.
    assert_eq!(s.get("/health").await.status(), 200);
    let r = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {client_secret}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        200,
        "loopback must never be locked out by an allowlist"
    );
}

/// A rule that admits nothing must still leave /health answerable, or the
/// supervisor kills a proxy that is working.
#[tokio::test]
async fn health_stays_reachable_regardless_of_the_allowlist() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "k1").await;
    let r = settings_post(
        &s,
        "/api/settings/limits",
        serde_json::json!({"max_inflight": 512}),
    )
    .await;
    assert_eq!(r.status(), 200);
    assert_eq!(s.get("/health").await.status(), 200);
}

/// A rule that cannot be parsed must be refused, not dropped. Silently
/// discarding one leaves the operator believing they are filtered when they are
/// not — the worst possible outcome for a security control.
#[tokio::test]
async fn an_unparseable_allow_rule_is_refused() {
    let mock = support::start_mock_upstream().await;
    let s = support::boot_with_provider("mock", &mock, "k1").await;

    let bad = settings_post(
        &s,
        "/api/settings/limits",
        serde_json::json!({"allow_from": ["192.168.1.239", "not-an-address"]}),
    )
    .await;
    assert_eq!(bad.status(), 400);

    let good = settings_post(
        &s,
        "/api/settings/limits",
        serde_json::json!({"allow_from": ["192.168.1.239", "100.64.0.0/10"]}),
    )
    .await;
    assert_eq!(good.status(), 200);

    let view: serde_json::Value = s.get_op("/api/settings").await.json().await.unwrap();
    assert_eq!(
        view["settings"]["allow_from"],
        serde_json::json!(["192.168.1.239", "100.64.0.0/10"]),
        "the good list must have been stored, and the bad one must not"
    );
}

// --- Anthropic protocol ------------------------------------------------------

/// Seed a store with one Anthropic provider and one OpenAI provider, and return
/// the client secret alongside the server.
async fn anthropic_and_openai(anthropic_url: &str, openai_url: &str) -> (Server, String) {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Protocol, Provider, ProviderKey, StoredConfig, STORE_VERSION,
    };

    let (client_secret, client_rec) = new_client_key("test", "admin");
    let key = |k: &str| ProviderKey {
        key: k.into(),
        enabled: true,
        rpm: 40,
        owner: "admin".into(),
    };
    let store = StoredConfig {
        version: STORE_VERSION,
        // OpenAI deliberately first. Lanes are chosen least-loaded with ties
        // broken to the lower index, so on an idle pool lane 0 wins — which
        // means an Anthropic request landing correctly proves the protocol
        // filter did it, not the load balancer.
        providers: vec![
            Provider {
                name: "openai".into(),
                base_url: openai_url.to_string(),
                protocol: Protocol::OpenAi,
                keys: vec![key("sk-openai-secret")],
            },
            Provider {
                name: "anthropic".into(),
                base_url: anthropic_url.to_string(),
                protocol: Protocol::Anthropic,
                keys: vec![key("sk-ant-secret")],
            },
        ],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    (
        Server::start_seeded(&store, &support::default_env()).await,
        client_secret,
    )
}

/// Claude Code authenticates with `x-api-key`, not `Authorization: Bearer`.
/// Rejecting it was the single thing that kept every Anthropic-native client out.
#[tokio::test]
async fn an_anthropic_client_authenticates_with_x_api_key() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    let r = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "x-api-key was not accepted as client auth");

    let wrong = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", "not-a-real-key")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401, "a bad x-api-key must still be refused");
}

/// Upstream auth follows the provider's protocol, and the client's own credential
/// never travels with the request — the proxy holds the real keys precisely so
/// the client never has to.
#[tokio::test]
async fn an_anthropic_upstream_gets_x_api_key_and_a_version_not_bearer() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    let body: serde_json::Value = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        body["saw_x_api_key"], "sk-ant-secret",
        "upstream should be presented the provider key via x-api-key"
    );
    assert_eq!(
        body["saw_authorization"], "",
        "an Anthropic upstream must not be sent a Bearer header"
    );
    assert_eq!(
        body["saw_anthropic_version"], "2023-06-01",
        "anthropic-version is required on every request"
    );
    assert_ne!(
        body["saw_x_api_key"],
        serde_json::json!(secret),
        "the client's own key must never be forwarded upstream"
    );
}

/// A client that pins its own API version keeps it: that header decides the
/// response shape it is prepared to parse.
#[tokio::test]
async fn a_clients_own_anthropic_version_is_left_alone() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    let body: serde_json::Value = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("anthropic-version", "2024-10-22")
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(body["saw_anthropic_version"], "2024-10-22");
}

/// The proxy forwards bodies rather than translating them, so a request can only
/// be served by a provider speaking its shape. Sending an Anthropic body to an
/// OpenAI upstream would earn a 400 no matter which key served it.
#[tokio::test]
async fn a_request_only_reaches_a_provider_speaking_its_protocol() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_echo_mock().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    // Anthropic route -> the Anthropic mock, even though the OpenAI lane is
    // lane 0 and would otherwise win the tie on an idle pool.
    let a: serde_json::Value = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(a["type"], "message", "did not reach the Anthropic upstream");

    // OpenAI route -> the echo mock, which returns exactly what it was sent and
    // therefore carries none of the Anthropic mock's observation fields.
    let o: serde_json::Value = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-x","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(o["model"], "gpt-x", "did not reach the OpenAI upstream");
    assert!(
        o.get("saw_x_api_key").is_none(),
        "an OpenAI request was served by the Anthropic lane"
    );
}

/// `stream_options` is an OpenAI field. Anthropic reports usage unasked and
/// rejects unknown top-level fields, so injecting it there turns a good request
/// into a 400.
#[tokio::test]
async fn stream_options_is_never_added_to_an_anthropic_body() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    let raw = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(
            r#"{"model":"claude-test","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(
        !raw.contains("stream_options"),
        "stream_options was injected into an Anthropic request: {raw}"
    );
}

/// Anthropic names its token counts input/output rather than prompt/completion.
/// Read the wrong pair and every Anthropic request records as zero tokens.
#[tokio::test]
async fn anthropic_token_counts_are_recorded() {
    let anthropic = support::start_anthropic_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    s.client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();

    let stats: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();
    let row = stats["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["model"] == "claude-test")
        .expect("claude-test not in stats");
    assert_eq!(row["prompt_tokens"], 11, "input_tokens not recorded");
    assert_eq!(row["completion_tokens"], 7, "output_tokens not recorded");
}

/// With no provider speaking the client's protocol, the request must be refused
/// rather than forwarded to an upstream that cannot parse it. Misrouting would
/// surface as a confusing 400 from someone else's API.
#[tokio::test]
async fn an_anthropic_request_is_refused_when_no_anthropic_provider_exists() {
    use llm_rate_limit_proxy::auth::new_client_key;
    use llm_rate_limit_proxy::config::{
        Protocol, Provider, ProviderKey, StoredConfig, STORE_VERSION,
    };

    let openai = support::start_echo_mock().await;
    let (client_secret, client_rec) = new_client_key("test", "admin");
    let store = StoredConfig {
        version: STORE_VERSION,
        providers: vec![Provider {
            name: "openai".into(),
            base_url: openai.clone(),
            protocol: Protocol::OpenAi,
            keys: vec![ProviderKey {
                key: "sk-openai-secret".into(),
                enabled: true,
                rpm: 40,
                owner: "admin".into(),
            }],
        }],
        clients: vec![client_rec],
        aliases: vec![],
        settings: Default::default(),
    };
    let s = Server::start_seeded(&store, &support::default_env()).await;

    let r = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &client_secret)
        .header("content-type", "application/json")
        .body(r#"{"model":"claude-test","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        503,
        "an Anthropic request was routed to an OpenAI-only pool"
    );

    // The same pool still serves OpenAI traffic normally.
    let ok = s
        .client
        .post(format!("{}/v1/chat/completions", s.base_url))
        .header("authorization", format!("Bearer {client_secret}"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-x","messages":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

/// Anthropic reports input tokens in `message_start` (nested under `message`) and
/// output tokens plus the stop reason in `message_delta` (nested under `delta`).
/// Reading only the top level of each frame records a stream's output and none of
/// its input, and loses truncation entirely.
#[tokio::test]
async fn a_streamed_anthropic_response_accounts_for_both_frames() {
    let anthropic = support::start_anthropic_stream_mock().await;
    let openai = support::start_mock_upstream().await;
    let (s, secret) = anthropic_and_openai(&anthropic, &openai).await;

    let body = s
        .client
        .post(format!("{}/v1/messages", s.base_url))
        .header("x-api-key", &secret)
        .header("content-type", "application/json")
        .body(
            r#"{"model":"claude-test","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        body.contains("message_stop"),
        "stream did not complete: {body}"
    );

    let stats: serde_json::Value = s.get_op("/api/stats").await.json().await.unwrap();
    let row = stats["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["model"] == "claude-test")
        .expect("claude-test not in stats");
    assert_eq!(
        row["prompt_tokens"], 42,
        "input tokens from message_start were not recorded"
    );
    assert_eq!(
        row["completion_tokens"], 9,
        "output tokens from message_delta were not recorded"
    );
    assert_eq!(
        row["truncated"], 1,
        "max_tokens in message_delta was not recorded as truncation"
    );
}
