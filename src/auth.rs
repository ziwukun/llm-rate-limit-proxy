//! Operator auth surface. 账号密码登录已废除（2026-12-25）：操作台凭证完全
//! 交给 credhub（见 [`crate::credhub`]），浏览器以 Bearer token 进入，与
//! git-swimlanes 同形。本文件只剩三件事：`require_operator` 闸门、/auth/status
//! 与 /auth/verify 两个公开端点、粘贴 token 的登录页，以及客户端 API key
//! （`lrlp_…`，/v1 数据面的钥匙，与操作台凭证互不相干）的铸造与核验。

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ClientKey;
use crate::AppState;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).unwrap_u8() == 1
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

/// 从 `Authorization: Bearer <token>` 取 token——scheme 大小写不敏感、scheme
/// 后任意空白（与 git-swimlanes httpd.ts bearerOf 的 `/^Bearer\s+(.+)$/i` 同形；
/// RFC 7235 允许 `BEARER`/`Bearer\t` 等写法，不该因此 401）。
pub fn bearer_of(headers: &axum::http::HeaderMap) -> Option<String> {
    let h = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let h = h.trim();
    let (scheme, rest) = h.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let t = rest.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// The authenticated operator, attached by [`require_operator`]. Carries the
/// provenance of the credential that authenticated the call — a credhub label
/// ("main", "laptop", …) or "env" for the explicit operator token — used only
/// as the owner stamp on minted client keys.
#[derive(Clone, Debug)]
pub struct OperatorId(pub String);

impl OperatorId {
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// Guard for the operator console surface. A valid credhub credential (or the
/// explicit env token) presented as a Bearer token passes; anything else is a
/// plain 401 — the dashboard shell stays public (it holds no secrets) and its
/// JS is the thing that bounces to /login, the same split git-swimlanes uses.
///
/// The accepted set is read fresh from the credhub manager on every request, so
/// a rotation or a lockout in credhub takes effect here on the next call, with
/// no restart and no window in which a dead token still opens the console.
pub async fn require_operator(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let who = bearer_of(req.headers()).and_then(|t| state.credhub.accepts(&t));
    match who {
        Some(op) => {
            let mut req = req;
            req.extensions_mut().insert(OperatorId(op));
            next.run(req).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            )],
            axum::Json(json!({
                "error": {"message": "operator token required", "code": "unauthorized"}
            })),
        )
            .into_response(),
    }
}

/// Anonymous credential diagnostics for the login page — the same contract as
/// git-swimlanes' /auth/status: coarse status, guidance material, and **never
/// any token** (not even a mask — the count is all the page needs).
pub async fn auth_status(State(state): State<Arc<AppState>>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(state.credhub.status_json()),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct VerifyForm {
    token: String,
}

/// Validate a pasted operator token before the login page persists it to
/// localStorage. Unthrottled by design: the accepted tokens are high-entropy
/// ch_/env secrets, exactly what the /v1 surface already checks per request
/// without a throttle — a rate limit here would guard nothing real.
pub async fn auth_verify(
    State(state): State<Arc<AppState>>,
    axum::Json(form): axum::Json<VerifyForm>,
) -> Response {
    match state.credhub.accepts(form.token.trim()) {
        Some(_) => (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"ok": false, "error": {
                "message": "token 不匹配或已轮换", "code": "unauthorized"
            }})),
        )
            .into_response(),
    }
}

// --- Login page ---------------------------------------------------------------

const LOGIN_HTML: &str = r#"<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title data-i18n="auth_title">LLM Rate Limit Proxy — Sign in</title>
<style>
  *{box-sizing:border-box}
  body{font-family:ui-monospace,Menlo,Consolas,monospace;margin:60px auto;max-width:480px;padding:0 16px;line-height:1.55}
  input,button{font:inherit;width:100%;padding:5px 7px;margin-top:2px}
  button{margin-top:8px;cursor:pointer}
  #status{margin-top:14px;font-size:13px;color:#555}
  #hint{white-space:pre-wrap;font-size:12px;color:#777;margin-top:4px}
  #err{color:#b00;font-size:13px;margin-top:6px;min-height:1em}
  .langbtn{position:fixed;top:12px;right:14px;width:auto;background:none;border:1px solid #888;color:#555;font-size:11px;padding:3px 9px;cursor:pointer}
</style>
<button id=lang-btn class=langbtn type=button data-i18n-title="lang_btn_title" title="Switch language">EN / 中文</button>
<h1 data-i18n="auth_heading">LLM Rate Limit Proxy</h1>
<p data-i18n="auth_intro">This console is guarded by a credhub token. Paste it below.</p>
<div id=status></div>
<div id=hint></div>
<input id=token placeholder="access token" data-i18n-placeholder="auth_ph_token">
<div id=err></div>
<button id=go type=button data-i18n="auth_btn_signin">Sign in</button>
<script>
(function(){"use strict";
var I18N={
en:{
lang_btn_title:"Switch language",
auth_title:"LLM Rate Limit Proxy — Sign in",
auth_heading:"LLM Rate Limit Proxy",
auth_intro:"This console is guarded by a credhub token. Paste it below.",
auth_ph_token:"access token",
auth_btn_signin:"Sign in",
st_probe:"probing credential status…",
st_noconn:"cannot reach the diagnostic endpoint (server may be down or old).",
st_locked:"The credential is locked in credhub — no token will pass.",
st_locked_hint:"Unlock it on the credhub admin page, then retry.",
st_revoked:"The credential is revoked (terminal; it will not rebuild itself).",
st_revoked_hint:"Recovery: reissue the credential on the credhub admin page (a new token is minted), or re-enroll the app.",
st_enrolling:"The server has requested a credential from credhub, waiting…",
st_enrolling_hint:"Retry in a moment; once delivered, read the token on the server machine.",
st_active:"This server's credentials are managed by credhub.",
st_unavailable:"credhub credentials are currently unavailable",
st_disabled:"This server is not wired to credhub.",
st_disabled_hint:"Set LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN in the server env, or install the cred CLI (LLM_RATE_LIMIT_PROXY_CRED_CLI) and restart.",
get_token:"Get the token: run the command below on the server machine and paste the output here.",
or_admin:"Or copy the token from the credhub admin page.",
multi:"Multiple devices may each hold their own credential: 'cred read-info <app>' lists them; 'cred read <app> --label <name>' reads one (lock/revoke per credential).",
err_empty:"paste the access token",
err_bad:"token rejected (wrong or rotated) — fetch a fresh one"
},
zh:{
lang_btn_title:"切换语言",
auth_title:"LLM Rate Limit Proxy — 登录",
auth_heading:"LLM Rate Limit Proxy",
auth_intro:"本控制台由 credhub 凭证守门。请粘贴 token。",
auth_ph_token:"访问令牌",
auth_btn_signin:"登录",
st_probe:"探测凭证状态…",
st_noconn:"无法连接诊断端点（服务可能未启动或版本较旧）。",
st_locked:"凭证已被 credhub 锁定——输入任何 token 都不会通过。",
st_locked_hint:"请先到 credhub 管理页解锁，解锁后重试。",
st_revoked:"凭证已吊销（终态，不会自动重建）。",
st_revoked_hint:"恢复：到 credhub 管理页对该凭证执行重新发牌（换新 token），或换 app 名重新登记。",
st_enrolling:"服务器已向 credhub 申请凭证，等待登记…",
st_enrolling_hint:"稍后重试；凭证交付后可在服务器所在机器读取 token。",
st_active:"本服务器的凭证由 credhub 管理。",
st_unavailable:"credhub 凭证暂不可用",
st_disabled:"本服务器未接 credhub。",
st_disabled_hint:"在服务 env 设置 LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN，或安装 cred CLI（LLM_RATE_LIMIT_PROXY_CRED_CLI）后重启。",
get_token:"获取 token：在服务器所在机器运行下面的命令，复制输出粘贴到这里。",
or_admin:"或在 credhub 管理页查看对应条目复制 token。",
multi:"多设备可各持一张凭证：cred read-info <app> 列出全部，cred read <app> --label <名> 取指定一张（可独立锁定/吊销）。",
err_empty:"请粘贴访问令牌",
err_bad:"token 不匹配或已轮换，请重新获取"
}};
var LANG=(function(){try{var v=localStorage.getItem("lrlp_lang");if(v==="en"||v==="zh")return v;}catch(_){}return (navigator.language||"").toLowerCase().indexOf("zh")===0?"zh":"en";})();
function t(k){var d=I18N[LANG]||I18N.en;return d[k]!=null?d[k]:(I18N.en[k]!=null?I18N.en[k]:k);}
var status=document.getElementById("status"),hint=document.getElementById("hint"),
    input=document.getElementById("token"),err=document.getElementById("err"),
    btn=document.getElementById("go");
function applyStatic(){
document.querySelectorAll("[data-i18n]").forEach(function(el){el.textContent=t(el.getAttribute("data-i18n"));});
document.querySelectorAll("[data-i18n-placeholder]").forEach(function(el){el.setAttribute("placeholder",t(el.getAttribute("data-i18n-placeholder")));});
document.querySelectorAll("[data-i18n-title]").forEach(function(el){el.setAttribute("title",t(el.getAttribute("data-i18n-title")));});
}
var b=document.getElementById("lang-btn");
if(b)b.addEventListener("click",function(){LANG=LANG==="zh"?"en":"zh";try{localStorage.setItem("lrlp_lang",LANG);}catch(_){}applyStatic();probe();});
function set(st,why,extra){
  status.textContent=why;
  hint.textContent=extra||"";
  var lock=(st==="locked");
  input.disabled=lock; btn.disabled=lock;
}
function probe(){
  status.textContent=t("st_probe"); hint.textContent="";
  fetch("/auth/status").then(function(r){return r.ok?r.json():null;}).then(function(info){
    if(!info||typeof info.status!=="string"){set("none",t("st_noconn"));return;}
    var st=info.status;
    if(st==="locked"){set(st,t("st_locked"),t("st_locked_hint"));return;}
    if(st==="revoked"){set(st,t("st_revoked"),t("st_revoked_hint"));return;}
    if(st==="enrolling"){set(st,t("st_enrolling"),t("st_enrolling_hint"));return;}
    var cmd=info.cliCommand?("  "+info.cliCommand):null;
    if(st==="active"||st==="unavailable"){
      var head=(st==="active")?t("st_active"):t("st_unavailable")+(info.message?"("+info.message+")":"")+"。";
      var parts=[];
      if(cmd)parts.push(t("get_token")+"\n"+cmd);
      parts.push(t("or_admin"));
      if(info.app)parts.push(t("multi").replace(/<app>/g,info.app));
      set(st,head,parts.join("\n"));
      return;
    }
    // disabled / unknown：带上服务器给的具体原因（URL 没配、CLI 缺失……）。
    set("disabled",t("st_disabled")+(info.message?"("+info.message+")":""),t("st_disabled_hint"));
  }).catch(function(){set("none",t("st_noconn"));});
}
function submit(){
  var v=input.value.trim();
  if(v===""){err.textContent=t("err_empty");return;}
  btn.disabled=true; err.textContent="";
  fetch("/auth/verify",{method:"POST",headers:{"content-type":"application/json"},
    body:JSON.stringify({token:v})}).then(function(r){
    if(r.ok){try{localStorage.setItem("lrlp_token",v);}catch(_){}location.href="/";return;}
    btn.disabled=false; err.textContent=t("err_bad"); input.focus();
  }).catch(function(){btn.disabled=false;err.textContent=t("st_noconn");});
}
btn.addEventListener("click",submit);
input.addEventListener("keydown",function(ev){if(ev.key==="Enter")submit();});
applyStatic();
probe();
})();
</script>"#;

pub async fn login_page() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        LOGIN_HTML,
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

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_key_mint_and_verify() {
        let (secret, rec) = new_client_key("bench", "main");
        assert!(secret.starts_with("lrlp_"));
        assert_eq!(verify_client_key(&secret, &[rec]).as_deref(), Some("bench"));
    }

    #[test]
    fn client_key_unknown_rejected() {
        assert!(verify_client_key("lrlp_bogus", &[]).is_none());
        let (_, rec) = new_client_key("a", "main");
        assert!(verify_client_key("lrlp_wrong", &[rec]).is_none());
    }

    #[test]
    fn bearer_extraction_matches_swimlanes_shape() {
        let mut h = axum::http::HeaderMap::new();
        assert!(bearer_of(&h).is_none());
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("bearer ch_abc"),
        );
        assert_eq!(bearer_of(&h).as_deref(), Some("ch_abc"));
        // 全大写 scheme 与 tab 分隔都是 RFC 7235 合法写法，必须接受。
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("BEARER ch_upper"),
        );
        assert_eq!(bearer_of(&h).as_deref(), Some("ch_upper"));
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer\tch_tab"),
        );
        assert_eq!(bearer_of(&h).as_deref(), Some("ch_tab"));
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer  ch_def "),
        );
        assert_eq!(bearer_of(&h).as_deref(), Some("ch_def"));
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Basic dXNlcjpwdw=="),
        );
        assert!(bearer_of(&h).is_none());
        h.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer "),
        );
        assert!(bearer_of(&h).is_none());
    }
}
