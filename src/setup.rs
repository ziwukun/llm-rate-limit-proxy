//! First-run wizard: the very first visitor claims the proxy by creating the
//! superuser and the first provider key. Until that happens the data plane is
//! closed and browsers are sent here; afterwards this surface is inert.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::{auth, config, AppState};

const SETUP_HTML: &str = r#"<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title data-i18n="setup_title">LLM Rate Limit Proxy — Setup</title>
<style>
  *{box-sizing:border-box}
  body{font-family:ui-monospace,Menlo,Consolas,monospace;margin:40px auto;max-width:560px;padding:0 16px;line-height:1.55}
  input,select,button{font:inherit}
  input{width:100%;padding:5px 7px;margin-top:2px}
  button{padding:5px 14px;cursor:pointer}
  .langbtn{position:fixed;top:12px;right:14px;background:none;border:1px solid #888;color:#555;font-size:11px;padding:3px 9px;cursor:pointer}
</style>
<button id=lang-btn class=langbtn type=button data-i18n-title="lang_btn_title" title="Switch language">EN / 中文</button>
<h1 data-i18n="setup_heading">Claim this LLM Rate Limit Proxy</h1>
<p data-i18n="setup_intro">The first visitor becomes the superuser. Add your admin login and one upstream provider key.</p>
<form method=post action=/setup>
  <p><input name=username placeholder="Admin username" data-i18n-placeholder="setup_ph_username" autofocus></p>
  <p><input name=password type=password placeholder="Admin password" data-i18n-placeholder="setup_ph_password"></p>
  <hr>
  <p><input name=provider_name placeholder="Provider name (e.g. nim)" data-i18n-placeholder="setup_ph_provider_name"></p>
  <p><input name=base_url placeholder="Provider base URL" data-i18n-placeholder="setup_ph_base_url"></p>
  <p><input name=api_key placeholder="Provider API key" data-i18n-placeholder="setup_ph_api_key"></p>
  <p><select name=protocol>
    <option value=openai data-i18n="setup_opt_openai">OpenAI-compatible — /v1/chat/completions</option>
    <option value=anthropic data-i18n="setup_opt_anthropic">Anthropic — /v1/messages</option>
  </select></p>
  <p><button type=submit data-i18n="setup_btn_finish">Finish setup</button></p>
</form>
<script>
(function(){"use strict";
var I18N={
en:{
lang_btn_title:"Switch language",
setup_title:"LLM Rate Limit Proxy — Setup",
setup_heading:"Claim this LLM Rate Limit Proxy",
setup_intro:"The first visitor becomes the superuser. Add your admin login and one upstream provider key.",
setup_ph_username:"Admin username",
setup_ph_password:"Admin password",
setup_ph_provider_name:"Provider name (e.g. nim)",
setup_ph_base_url:"Provider base URL",
setup_ph_api_key:"Provider API key",
setup_opt_openai:"OpenAI-compatible — /v1/chat/completions",
setup_opt_anthropic:"Anthropic — /v1/messages",
setup_btn_finish:"Finish setup"
},
zh:{
lang_btn_title:"切换语言",
setup_title:"LLM Rate Limit Proxy — 设置向导",
setup_heading:"认领这个 LLM Rate Limit Proxy 实例",
setup_intro:"第一个访问者将成为超级管理员。请设置管理员登录凭据，并填入一个上游提供商密钥。",
setup_ph_username:"管理员用户名",
setup_ph_password:"管理员密码",
setup_ph_provider_name:"提供商名称（例如 nim）",
setup_ph_base_url:"提供商基础 URL",
setup_ph_api_key:"提供商 API 密钥",
setup_opt_openai:"OpenAI 兼容 — /v1/chat/completions",
setup_opt_anthropic:"Anthropic — /v1/messages",
setup_btn_finish:"完成设置"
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

pub async fn setup_page(State(state): State<Arc<AppState>>) -> Response {
    if !state.setup_required.load(Ordering::Relaxed) {
        return Redirect::to("/login").into_response();
    }
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        SETUP_HTML,
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct SetupForm {
    username: String,
    password: String,
    provider_name: String,
    base_url: String,
    api_key: String,
    /// Absent for an OpenAI-compatible upstream, which is the common case and
    /// what the wizard's form posts when the field is left alone.
    #[serde(default)]
    protocol: Option<config::Protocol>,
}

pub async fn setup_submit(
    State(state): State<Arc<AppState>>,
    Form(form): Form<SetupForm>,
) -> Response {
    // Fail closed: only the first, one-time claim is honored.
    if !state.setup_required.load(Ordering::Relaxed) {
        return (StatusCode::CONFLICT, "setup already complete").into_response();
    }
    if form.username.trim().is_empty() || form.password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "username and password are required",
        )
            .into_response();
    }

    let (secret, client_rec) = auth::new_client_key("default", &form.username);
    {
        // Hold the store mutex across the whole build → save so a second concurrent
        // claim can't interleave.
        let mut store = state.store.lock().unwrap();
        if store.superuser().is_some() {
            return (StatusCode::CONFLICT, "setup already complete").into_response();
        }
        store.users.push(config::User {
            username: form.username.clone(),
            pw_hash: auth::hash_password(&form.password),
            role: config::Role::Superuser,
        });
        store.providers.push(config::Provider {
            name: form.provider_name.clone(),
            base_url: config::normalize_base_url(&form.base_url),
            protocol: form.protocol.unwrap_or_default(),
            keys: vec![config::ProviderKey {
                key: form.api_key.clone(),
                enabled: true,
                rpm: 40,
                owner: form.username.clone(),
            }],
        });
        store.clients.push(client_rec);
        if let Err(e) = config::save(&state.data_dir, &store) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not save config: {e}"),
            )
                .into_response();
        }
    }
    state.setup_required.store(false, Ordering::Relaxed);

    // Rebuild the live pool so the just-added provider key is usable immediately.
    let specs = crate::pool::lane_specs(&state.store.lock().unwrap());
    *state.pool.write().unwrap() = Arc::new(crate::pool::Pool::for_provider_window(
        specs,
        state.provider_window,
    ));

    Html(READY_HTML.replace("__CLIENT_KEY__", &html_escape(&secret))).into_response()
}

const READY_HTML: &str = r#"<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title data-i18n="ready_title">LLM Rate Limit Proxy — Ready</title>
<style>
  *{box-sizing:border-box}
  body{font-family:ui-monospace,Menlo,Consolas,monospace;margin:40px auto;max-width:560px;padding:0 16px;line-height:1.55}
  pre{background:#f4f4f4;padding:8px 10px;word-break:break-all;white-space:pre-wrap}
  .langbtn{position:fixed;top:12px;right:14px;background:none;border:1px solid #888;color:#555;font-size:11px;padding:3px 9px;cursor:pointer}
</style>
<button id=lang-btn class=langbtn type=button data-i18n-title="lang_btn_title" title="Switch language">EN / 中文</button>
<h1 data-i18n="ready_heading">Setup complete</h1>
<p data-i18n="ready_key_note">Your client API key (shown only once — copy it now):</p>
<pre>__CLIENT_KEY__</pre>
<p><a href="/login" data-i18n="ready_signin">Sign in to the dashboard</a></p>
<script>
(function(){"use strict";
var I18N={
en:{
lang_btn_title:"Switch language",
ready_title:"LLM Rate Limit Proxy — Ready",
ready_heading:"Setup complete",
ready_key_note:"Your client API key (shown only once — copy it now):",
ready_signin:"Sign in to the dashboard"
},
zh:{
lang_btn_title:"切换语言",
ready_title:"LLM Rate Limit Proxy — 就绪",
ready_heading:"设置完成",
ready_key_note:"你的客户端 API 密钥（仅显示这一次 — 请立即复制）：",
ready_signin:"登录控制台"
}};
var LANG=(function(){try{var v=localStorage.getItem("lrlp_lang");if(v==="en"||v==="zh")return v;}catch(_){}return (navigator.language||"").toLowerCase().indexOf("zh")===0?"zh":"en";})();
function t(k){var d=I18N[LANG]||I18N.en;return d[k]!=null?d[k]:(I18N.en[k]!=null?I18N.en[k]:k);}
function apply(){
document.querySelectorAll("[data-i18n]").forEach(function(el){el.textContent=t(el.getAttribute("data-i18n"));});
document.querySelectorAll("[data-i18n-title]").forEach(function(el){el.setAttribute("title",t(el.getAttribute("data-i18n-title")));});
}
var b=document.getElementById("lang-btn");
if(b)b.addEventListener("click",function(){LANG=LANG==="zh"?"en":"zh";try{localStorage.setItem("lrlp_lang",LANG);}catch(_){}apply();});
apply();
})();
</script>"#;

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
