//! Credential logic and the operator auth surface: password hashing, signed session
//! tokens, client API keys, the `require_session` guard, and login/logout. Kept in
//! one place so the security posture is auditable from a single file.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ClientKey;
use crate::AppState;

const PBKDF2_ROUNDS: u32 = 600_000;

/// Session lifetime and the cookie it rides in.
///
/// Thirty days with sliding renewal: any authenticated visit that finds less
/// than half the lifetime left re-mints a full one, so a browser in regular
/// use never sees the login page again, and one left idle for a month does.
/// Combined with the signing key being persisted in the config store, the
/// login is effectively once per browser.
pub const SESSION_TTL: u64 = 30 * 24 * 3600;
const SESSION_COOKIE: &str = "llm_rate_limit_proxy_session";

/// Failed-login throttle: after this many failures inside the window, further
/// attempts are rejected until the window elapses.
const MAX_LOGIN_FAILS: u32 = 5;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);

type HmacSha256 = Hmac<Sha256>;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn b64d(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).unwrap_u8() == 1
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    let mut s = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

// --- Passwords ---------------------------------------------------------------

/// Hash a password with PBKDF2-HMAC-SHA256 (600k iterations, random 16-byte salt),
/// stored as `pbkdf2$sha256$<rounds>$<b64salt>$<b64hash>`.
pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("system RNG");
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, PBKDF2_ROUNDS, &mut out);
    format!("pbkdf2$sha256${PBKDF2_ROUNDS}${}${}", b64(&salt), b64(&out))
}

/// Constant-time verification of a password against a stored hash.
pub fn verify_password(pw: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
        return false;
    }
    let Ok(rounds) = parts[2].parse::<u32>() else {
        return false;
    };
    let (Some(salt), Some(expected)) = (b64d(parts[3]), b64d(parts[4])) else {
        return false;
    };
    let mut out = vec![0u8; expected.len()];
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, rounds, &mut out);
    ct_eq(&out, &expected)
}

// --- Sessions ----------------------------------------------------------------

/// Ensure `secret` holds a usable signing key, generating and writing one back
/// into it when it is absent or malformed. Returns the 32 key bytes.
///
/// The key lives in the config store rather than in process memory alone so a
/// restart does not end every session: the whole point of a long-lived cookie
/// is that the browser stays signed in across `restart.sh`. The file is the
/// same 0600 store that already holds password hashes, so the key does not
/// lower the bar — whoever can read it can already rewrite the accounts.
pub fn ensure_session_key(secret: &mut Option<String>) -> [u8; 32] {
    if let Some(s) = secret.as_deref() {
        if let Some(k) = parse_session_secret(s) {
            return k;
        }
    }
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).expect("system RNG");
    *secret = Some(b64(&key));
    key
}

/// Decode a stored secret into exactly 32 key bytes, or nothing.
fn parse_session_secret(s: &str) -> Option<[u8; 32]> {
    let raw = b64d(s.trim())?;
    raw.try_into().ok()
}

struct LoginThrottle {
    fails: u32,
    window_start: Instant,
}

/// Session machinery: an HMAC signing key (persisted in the config store, so
/// sessions survive restarts), the `trust_proxy` flag that marks cookies
/// `Secure`, and the shared failed-login throttle.
pub struct Admin {
    key: [u8; 32],
    trust_proxy: bool,
    throttle: Mutex<LoginThrottle>,
}

impl Admin {
    pub fn new(trust_proxy: bool) -> Self {
        // `ensure_session_key` on an empty slot generates a fresh key — the
        // one implementation of "make a signing key", shared with boot.
        Self::with_key(ensure_session_key(&mut None), trust_proxy)
    }

    /// Build the admin state around a persisted signing key.
    pub fn with_key(key: [u8; 32], trust_proxy: bool) -> Self {
        Self {
            key,
            trust_proxy,
            throttle: Mutex::new(LoginThrottle {
                fails: 0,
                window_start: Instant::now(),
            }),
        }
    }

    /// Whether session cookies should carry the `Secure` attribute.
    pub fn secure_cookies(&self) -> bool {
        self.trust_proxy
    }

    /// Unix seconds; `pub(crate)` so router-wiring tests can measure lifetimes.
    pub(crate) fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn sign_token(&self, username: &str, witness: &str, expiry: u64) -> String {
        let payload = format!("{username}|{witness}|{expiry}");
        let sig = hmac_sha256(&self.key, payload.as_bytes());
        format!("{}.{}", b64(payload.as_bytes()), b64(&sig))
    }

    /// Mint a session token valid for `ttl_secs` seconds.
    pub fn mint(&self, username: &str, witness: &str, ttl_secs: u64) -> String {
        self.sign_token(username, witness, Self::now() + ttl_secs)
    }

    /// A short, non-reversible witness of a stored password hash.
    ///
    /// Sessions carry this so a password change invalidates them. The hash
    /// itself never goes in the cookie — only evidence of which hash was current
    /// when the session began.
    pub fn pw_witness(pw_hash: &str) -> String {
        sha256_hex(pw_hash.as_bytes())[..12].to_string()
    }

    /// Return `(username, password witness, expiry)` iff the signature is valid
    /// and the token has not expired. The caller checks the witness against the
    /// account's current hash, which is what makes a password reset end live
    /// sessions; the expiry drives sliding renewal.
    pub fn verify(&self, token: &str) -> Option<(String, String, u64)> {
        let (payload_b64, sig_b64) = token.split_once('.')?;
        let payload = b64d(payload_b64)?;
        let sig = b64d(sig_b64)?;
        let expected = hmac_sha256(&self.key, &payload);
        if !ct_eq(&sig, &expected) {
            return None;
        }
        let payload = String::from_utf8(payload).ok()?;
        // Split from the right: only the last two fields are ours, so a username
        // containing the separator cannot shift the parse.
        let (head, expiry) = payload.rsplit_once('|')?;
        let (username, witness) = head.rsplit_once('|')?;
        let expiry = expiry.parse::<u64>().ok()?;
        if Self::now() >= expiry {
            return None;
        }
        Some((username.to_string(), witness.to_string(), expiry))
    }

    /// Whether a just-verified session should be re-minted for another full
    /// [`SESSION_TTL`]. True once less than half the lifetime remains, so a
    /// browser in regular use is renewed roughly every 15 days without a
    /// single extra login.
    pub fn should_renew(now: u64, expiry: u64) -> bool {
        expiry.saturating_sub(now) < SESSION_TTL / 2
    }

    /// True while the failure window is saturated — reject new attempts.
    pub fn is_throttled(&self) -> bool {
        let t = self.throttle.lock().unwrap();
        t.fails >= MAX_LOGIN_FAILS && t.window_start.elapsed() < LOGIN_WINDOW
    }

    fn record_login_failure(&self) {
        let mut t = self.throttle.lock().unwrap();
        if t.window_start.elapsed() >= LOGIN_WINDOW {
            t.fails = 0;
            t.window_start = Instant::now();
        }
        t.fails += 1;
    }

    fn reset_login_failures(&self) {
        self.throttle.lock().unwrap().fails = 0;
    }
}

fn session_cookie(token: &str, secure: bool) -> String {
    let mut c = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"
    );
    if secure {
        c.push_str("; Secure");
    }
    c
}

fn clear_cookie(secure: bool) -> String {
    let mut c = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    if secure {
        c.push_str("; Secure");
    }
    c
}

fn session_from_cookies(header: Option<&str>) -> Option<String> {
    let prefix = format!("{SESSION_COOKIE}=");
    header?
        .split(';')
        .find_map(|p| p.trim().strip_prefix(&prefix).map(str::to_string))
}

// --- Operator auth surface ---------------------------------------------------

/// Guard for the dashboard surface. Pre-setup, everything routes to the wizard;
/// after setup, an unauthenticated request is bounced to the login page.
pub async fn require_session(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if state.setup_required.load(Ordering::Relaxed) {
        return Redirect::to("/setup").into_response();
    }
    let cookie = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let who = session_from_cookies(cookie)
        .and_then(|t| state.admin.verify(&t))
        .filter(|(username, witness, _)| {
            // The account must still exist and still have the password this
            // session was issued against. A reset or a deletion ends it here.
            let store = state.store.lock().unwrap();
            store
                .users
                .iter()
                .find(|u| &u.username == username)
                .is_some_and(|u| Admin::pw_witness(&u.pw_hash) == *witness)
        });
    match who {
        Some((username, witness, expiry)) => {
            // Carry the identity forward. Discarding it here is what let every
            // logged-in account act with full authority: a handler that cannot
            // tell who is calling cannot refuse anybody.
            let mut req = req;
            req.extensions_mut().insert(SessionUser(username.clone()));
            let mut resp = next.run(req).await;
            // Sliding renewal: when this visit finds the session past its
            // half-life, hand back another full lifetime so a browser in
            // regular use never falls out to the login page.
            if Admin::should_renew(Admin::now(), expiry) {
                let token = state.admin.mint(&username, &witness, SESSION_TTL);
                if let Ok(value) = header::HeaderValue::from_str(&session_cookie(
                    &token,
                    state.admin.secure_cookies(),
                )) {
                    resp.headers_mut().append(header::SET_COOKIE, value);
                }
            }
            resp
        }
        None => Redirect::to("/login").into_response(),
    }
}

/// The authenticated operator, attached by [`require_session`].
#[derive(Clone, Debug)]
pub struct SessionUser(pub String);

impl SessionUser {
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// Guard for the metrics endpoint: a session, or credentials a scraper can
/// carry.
///
/// Prometheus cannot follow a redirect into a login page and report anything
/// useful, so this answers 401 rather than bouncing to `/login`. Credentials are
/// any operator account, over HTTP Basic — the same identities that can read the
/// console, since the numbers are the same numbers.
pub async fn require_session_or_basic(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if state.setup_required.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "setup required").into_response();
    }
    let headers = req.headers();
    let by_session =
        session_from_cookies(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()))
            .and_then(|t| state.admin.verify(&t))
            .is_some_and(|(username, witness, _)| {
                let store = state.store.lock().unwrap();
                store
                    .users
                    .iter()
                    .find(|u| u.username == username)
                    .is_some_and(|u| Admin::pw_witness(&u.pw_hash) == witness)
            });

    let by_basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| {
            URL_SAFE_NO_PAD
                .decode(b)
                .ok()
                .or_else(|| STANDARD.decode(b).ok())
        })
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|pair| {
            let (user, pass) = pair.split_once(':')?;
            let store = state.store.lock().unwrap();
            let ok = store
                .users
                .iter()
                .find(|u| u.username == user)
                .is_some_and(|u| verify_password(pass, &u.pw_hash));
            ok.then_some(())
        })
        .is_some();

    if by_session || by_basic {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                "Basic realm=\"llm-rate-limit-proxy metrics\"",
            )],
            "credentials required",
        )
            .into_response()
    }
}

/// Guard for routes that change server-wide configuration.
///
/// A session proves who someone is, not what they may do. Without this the
/// weakest password on the box is a route to every provider key in the pool.
pub async fn require_admin(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let is_admin = req
        .extensions()
        .get::<SessionUser>()
        .and_then(|u| {
            let store = state.store.lock().unwrap();
            store
                .users
                .iter()
                .find(|x| x.username == u.0)
                .map(|x| x.role.is_admin())
        })
        .unwrap_or(false);
    if is_admin {
        next.run(req).await
    } else {
        (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "error": {"message": "administrator role required", "code": "forbidden"}
            })),
        )
            .into_response()
    }
}

const LOGIN_HTML: &str = r#"<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title data-i18n="auth_title">LLM Rate Limit Proxy — Sign in</title>
<style>
  *{box-sizing:border-box}
  body{font-family:ui-monospace,Menlo,Consolas,monospace;margin:60px auto;max-width:420px;padding:0 16px;line-height:1.55}
  input,button{font:inherit;width:100%;padding:5px 7px;margin-top:2px}
  button{margin-top:8px;cursor:pointer}
  .langbtn{position:fixed;top:12px;right:14px;width:auto;background:none;border:1px solid #888;color:#555;font-size:11px;padding:3px 9px;cursor:pointer}
</style>
<button id=lang-btn class=langbtn type=button data-i18n-title="lang_btn_title" title="Switch language">EN / 中文</button>
<h1 data-i18n="auth_heading">LLM Rate Limit Proxy</h1>
<form method=post action=/login>
  <p><input name=username placeholder=Username data-i18n-placeholder="auth_ph_username" autofocus></p>
  <p><input name=password type=password placeholder=Password data-i18n-placeholder="auth_ph_password"></p>
  <p><button type=submit data-i18n="auth_btn_signin">Sign in</button></p>
</form>
<script>
(function(){"use strict";
var I18N={
en:{
lang_btn_title:"Switch language",
auth_title:"LLM Rate Limit Proxy — Sign in",
auth_heading:"LLM Rate Limit Proxy",
auth_ph_username:"Username",
auth_ph_password:"Password",
auth_btn_signin:"Sign in"
},
zh:{
lang_btn_title:"切换语言",
auth_title:"LLM Rate Limit Proxy — 登录",
auth_heading:"LLM Rate Limit Proxy",
auth_ph_username:"用户名",
auth_ph_password:"密码",
auth_btn_signin:"登录"
}};
var LANG=(function(){try{var v=localStorage.getItem("lrlp_lang");if(v==="en"||v==="zh")return v;}catch(_){}return (navigator.language||"").toLowerCase().indexOf("zh")===0?"zh":"en";})();
function t(k){var d=I18N[LANG]||I18N.en;return d[k]!=null?d[k]:(I18N.en[k]!=null?I18N.en[k]:k);}
function apply(){
document.querySelectorAll("[data-i18n]").forEach(function(el){el.textContent=t(el.getAttribute("data-i18n"));});
document.querySelectorAll("[data-i18n-placeholder]").forEach(function(el){el.setAttribute("placeholder",t(el.getAttribute("data-i18n-placeholder")));});
document.querySelectorAll("[data-i18n-title]").forEach(function(el){el.setAttribute("title",t(el.getAttribute("data-i18n-title")));});
}
var b=document.getElementById("lang-btn");
if(b)b.addEventListener("click",function(){LANG=LANG==="zh"?"en":"zh";try{localStorage.setItem("lrlp_lang",LANG);}catch(_){}apply();});
apply();
})();
</script>"#;

pub async fn login_page() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        LOGIN_HTML,
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

pub async fn login_submit(
    State(state): State<Arc<AppState>>,
    Form(form): Form<LoginForm>,
) -> Response {
    if state.admin.is_throttled() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again shortly",
        )
            .into_response();
    }
    // Capture the witness of the hash we authenticated against, so the session
    // is tied to this exact password and not merely to the username.
    let (ok, witness) = {
        let store = state.store.lock().unwrap();
        match store.users.iter().find(|u| u.username == form.username) {
            Some(u) if verify_password(&form.password, &u.pw_hash) => {
                (true, Admin::pw_witness(&u.pw_hash))
            }
            _ => (false, String::new()),
        }
    };
    if !ok {
        state.admin.record_login_failure();
        return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
    }
    state.admin.reset_login_failures();
    let token = state.admin.mint(&form.username, &witness, SESSION_TTL);
    let cookie = session_cookie(&token, state.admin.secure_cookies());
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/".to_string()),
        ],
        "",
    )
        .into_response()
}

pub async fn logout(State(state): State<Arc<AppState>>) -> Response {
    let cookie = clear_cookie(state.admin.secure_cookies());
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/login".to_string()),
        ],
        "",
    )
        .into_response()
}

// --- Client API keys ---------------------------------------------------------

/// Mint a client API key. Returns the one-time secret (`lrlp_…`) and the record to
/// persist (digest + last-4 only — the secret itself is never stored).
pub fn new_client_key(label: &str, owner: &str) -> (String, ClientKey) {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("system RNG");
    let secret = format!("lrlp_{}", b64(&bytes));
    let last4 = secret[secret.len() - 4..].to_string();
    let record = ClientKey {
        label: label.to_string(),
        digest: sha256_hex(secret.as_bytes()),
        last4,
        owner: owner.to_string(),
    };
    (secret, record)
}

/// Return the matching key's label iff `secret` hashes to a stored digest.
pub fn verify_client_key(secret: &str, keys: &[ClientKey]) -> Option<String> {
    let digest = sha256_hex(secret.as_bytes());
    keys.iter()
        .find(|k| ct_eq(digest.as_bytes(), k.digest.as_bytes()))
        .map(|k| k.label.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pw_hash_then_verify_true() {
        let h = hash_password("hunter2");
        assert!(verify_password("hunter2", &h));
    }

    #[test]
    fn pw_wrong_password_false() {
        let h = hash_password("hunter2");
        assert!(!verify_password("nope", &h));
    }

    #[test]
    fn pw_distinct_salts_distinct_hashes() {
        assert_ne!(hash_password("x"), hash_password("x"));
    }

    #[test]
    fn pw_garbage_hash_rejected() {
        assert!(!verify_password("x", "not-a-hash"));
    }

    #[test]
    fn session_mint_then_verify_roundtrips() {
        let a = Admin::new(false);
        let t = a.mint("alice", "w1", 3600);
        assert_eq!(a.verify(&t).unwrap().0, "alice");
    }

    #[test]
    fn session_forged_payload_rejected() {
        let a = Admin::new(false);
        let real = a.mint("alice", "w1", 3600);
        let (_, sig) = real.split_once('.').unwrap();
        // Keep alice's signature but swap in a forged identity/expiry.
        let forged = format!("{}.{sig}", b64(b"mallory|w1|9999999999"));
        assert!(a.verify(&forged).is_none());
    }

    #[test]
    fn session_expired_token_rejected() {
        let a = Admin::new(false);
        let expired = a.sign_token("alice", "w1", Admin::now().saturating_sub(10));
        assert!(a.verify(&expired).is_none());
    }

    #[test]
    fn pw_witness_changes_with_the_hash() {
        let a = Admin::pw_witness("pbkdf2$sha256$1$aaa$bbb");
        let b = Admin::pw_witness("pbkdf2$sha256$1$aaa$ccc");
        assert_ne!(a, b, "a new password must produce a new witness");
        assert_eq!(a.len(), 12);
        assert!(
            !"pbkdf2$sha256$1$aaa$bbb".contains(&a),
            "the hash itself is not leaked"
        );
    }

    #[test]
    fn session_carries_the_witness_it_was_minted_with() {
        let a = Admin::new(false);
        let t = a.mint("alice", "witness-1", 3600);
        let (user, witness, _) = a.verify(&t).unwrap();
        assert_eq!(user, "alice");
        assert_eq!(witness, "witness-1");
    }

    /// The production path: a key read back out of the config store must accept
    /// tokens minted by the boot before it. This is the property that makes a
    /// restart transparent to a signed-in browser.
    #[test]
    fn a_key_read_back_from_the_store_verifies_the_previous_boot_tokens() {
        let mut secret: Option<String> = None;
        let a = Admin::with_key(ensure_session_key(&mut secret), false);
        let t = a.mint("alice", "w1", 3600);
        // Second boot: the stored secret is parsed again, the throttle is fresh.
        let mut same_secret = secret.clone();
        let b = Admin::with_key(ensure_session_key(&mut same_secret), false);
        assert_eq!(b.verify(&t).unwrap().0, "alice");
        // And it really was the same key, not a regeneration that happens to
        // be called the same.
        assert_eq!(secret, same_secret);
    }

    #[test]
    fn session_foreign_key_rejected() {
        let (a, b) = (Admin::new(false), Admin::new(false));
        let t = a.mint("alice", "w1", 3600);
        assert!(b.verify(&t).is_none());
    }

    // --- properties over untrusted input ---------------------------------
    //
    // A cookie header and a session token are supplied by whoever is calling,
    // before any authentication has happened. These run on every request from
    // an anonymous caller, so a panic here is an unauthenticated denial of
    // service and a false accept is a total authentication bypass.

    proptest::proptest! {
        #[test]
        fn cookie_parsing_never_panics(raw in ".*") {
            let _ = session_from_cookies(Some(&raw));
        }

        #[test]
        fn arbitrary_tokens_never_verify(raw in ".*") {
            let a = Admin::new(false);
            // Nothing a caller can invent should verify under a key they do not
            // have. The only accepted tokens are ones this Admin signed.
            proptest::prop_assert!(a.verify(&raw).is_none());
        }

        /// Signature checking must not be fooled by the payload's own shape —
        /// usernames may contain the field separator, and the parse splits from
        /// the right so those extra separators cannot shift the boundaries.
        #[test]
        fn a_signed_token_round_trips_whatever_the_username(
            user in "[^\\.]{1,40}", witness in "[a-f0-9]{0,16}"
        ) {
            let a = Admin::new(false);
            let t0 = Admin::now();
            let t = a.mint(&user, &witness, 3600);
            let t1 = Admin::now();
            let (got_user, got_witness, expiry) = a.verify(&t).unwrap();
            proptest::prop_assert_eq!(got_user, user);
            proptest::prop_assert_eq!(got_witness, witness);
            // The mint instant is bracketed by [t0, t1], whatever the wall
            // clock did between these calls — an NTP step mid-test cannot
            // make this flake the way comparing against a third `now()` can.
            proptest::prop_assert!(expiry >= t0 + 3600, "expiry too close: {expiry}");
            proptest::prop_assert!(expiry <= t1 + 3600, "expiry too far out: {expiry}");
        }

        /// A corrupt or hostile config store must fail closed, never panic and
        /// never accept.
        #[test]
        fn password_verification_survives_a_mangled_hash(pw in ".*", stored in ".*") {
            proptest::prop_assert!(!verify_password(&pw, &stored));
        }

    }

    // Hashing is deliberately expensive — 600k PBKDF2 rounds — so this one runs
    // a handful of cases rather than proptest's default 256. At the default it
    // took five minutes on its own, and a test suite nobody wants to run is a
    // test suite that stops being run.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]
        #[test]
        fn a_real_password_still_verifies(pw in ".{1,64}") {
            let stored = hash_password(&pw);
            proptest::prop_assert!(verify_password(&pw, &stored));
            let wrong = format!("{pw}x");
            proptest::prop_assert!(!verify_password(&wrong, &stored));
        }
    }

    #[test]
    fn cookie_parse_finds_session() {
        assert_eq!(
            session_from_cookies(Some("foo=1; llm_rate_limit_proxy_session=abc.def; bar=2"))
                .as_deref(),
            Some("abc.def")
        );
        assert!(session_from_cookies(Some("foo=1")).is_none());
        assert!(session_from_cookies(None).is_none());
    }

    // --- persisted signing key -------------------------------------------

    #[test]
    fn ensure_key_generates_and_keeps() {
        let mut secret: Option<String> = None;
        let first = ensure_session_key(&mut secret);
        assert!(secret.is_some(), "a generated key is written back");
        let second = ensure_session_key(&mut secret);
        assert_eq!(first, second, "an existing key is kept, not regenerated");
    }

    #[test]
    fn ensure_key_replaces_garbage() {
        for bad in [
            None,
            Some(String::new()),
            Some("not base64!!".into()),
            // Valid base64url but the wrong length.
            Some(b64(b"short")),
            Some(b64(&[0u8; 31])),
            Some(b64(&[0u8; 33])),
        ] {
            let mut secret = bad;
            ensure_session_key(&mut secret);
            assert!(
                parse_session_secret(secret.as_deref().unwrap()).is_some(),
                "garbage input {secret:?} must come out as a usable 32-byte key"
            );
        }
    }

    #[test]
    fn ensure_key_tolerates_whitespace() {
        let mut secret = Some(format!("  {}  ", b64(&[7u8; 32])));
        let key = ensure_session_key(&mut secret);
        assert_eq!(key, [7u8; 32], "a hand-edited store may carry stray spaces");
    }

    // --- sliding renewal ---------------------------------------------------

    #[test]
    fn renewal_kicks_in_past_the_half_life() {
        let now = 1_000_000;
        assert!(!Admin::should_renew(now, now + SESSION_TTL), "fresh: no");
        assert!(
            !Admin::should_renew(now, now + SESSION_TTL / 2),
            "exactly half left: no"
        );
        assert!(
            Admin::should_renew(now, now + SESSION_TTL / 2 - 1),
            "a second past half-life: yes"
        );
        assert!(Admin::should_renew(now, now), "at expiry: yes");
        assert!(Admin::should_renew(now, now - 100), "past expiry: yes");
    }

    #[test]
    fn throttle_trips_after_max_fails() {
        let a = Admin::new(false);
        for _ in 0..MAX_LOGIN_FAILS {
            assert!(!a.is_throttled());
            a.record_login_failure();
        }
        assert!(a.is_throttled());
        a.reset_login_failures();
        assert!(!a.is_throttled());
    }

    #[test]
    fn client_key_mint_and_verify() {
        let (secret, rec) = new_client_key("bench", "admin");
        assert!(secret.starts_with("lrlp_"));
        assert_eq!(verify_client_key(&secret, &[rec]).as_deref(), Some("bench"));
    }

    #[test]
    fn client_key_unknown_rejected() {
        assert!(verify_client_key("lrlp_bogus", &[]).is_none());
        let (_, rec) = new_client_key("a", "admin");
        assert!(verify_client_key("lrlp_wrong", &[rec]).is_none());
    }
}
