//! credhub 消费端：操作台凭证完全交给家庭凭证账本 credhub（~/我的/code/credhub）。
//!
//! 边界与 git-swimlanes 相同（家族约定，2026-12-22 拍板）：与 credhub 的一切交互
//! ——登记（enroll）、枚举（read-info）、读凭证（read）、听变化（watch）——都通过
//! `cred` CLI 子进程；本服务不直读共享授权目录、不复刻解密、不复刻远程 HTTP 协议。
//! 每请求验签是内存 token 集比对（SHA-256 两侧后常量时间相等），CLI 只在启动/
//! 变化/轮询时执行——credhub 红线「CLI 不进每请求热路径」由此满足。
//!
//! 两种运行形态（同一 Manager）：
//!   ① 本地（缺省）：CLI + 本机共享目录；凭证变化感知 = `cred watch <app>` 常驻
//!      子进程，输出含「凭证变化」标记行 → 去抖 1s 后刷新接受集。
//!   ② 远程：子命令前插 `--url <url>`，凭据经 env 注入（CREDHUB_APP_TOKEN /
//!      CREDHUB_ENROLL_TOKEN，绝不进 argv）；不起 watch，改定期刷新轮询
//!      （缺省 30s，下限 5s）——cred CLI 远程 watch 对 locked/网络失败不发变化
//!      标记、对 revoked 直接退出，轮询才是权威信号。
//!
//! 多凭证并集：一个 app 可持多张独立凭证（多设备/多浏览器各一张），接受集 =
//! 全部 active 凭证的并集（read 仅返回 active，锁定/吊销的下一轮自然消失）。
//! 瞬态全失败保留上一轮接受集，不给远程部署制造轮询周期的 401 抖动。
//!
//! 红线：token 绝不进任何响应体/日志（日志只打掩码）；enroll 的 ce_ 令牌一次性，
//! 已有持久化凭证的重启绝不重放 enroll；revoked 是终态（停止轮询与重试）。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

/// cred CLI watch 输出的变化标记行片段（cred.mjs 打印 `[时间] 凭证变化:`）。
const CHANGE_MARKER: &str = "凭证变化";

/// 单次 cred 子命令超时（enroll 内部自轮询 30s，留余量）。
const RUN_TIMEOUT: Duration = Duration::from_secs(45);

/// enroll 失败后的重试间隔（locked/revoked/终态文案之外都重试）。
const ENROLL_RETRY: Duration = Duration::from_secs(60);

/// watch 子进程意外退出后的重启间隔。
const WATCH_RESPAWN: Duration = Duration::from_secs(5);

/// watch「凭证变化」标记的去抖。
const DEBOUNCE: Duration = Duration::from_secs(1);

/// 远程模式 read 轮询间隔下限（credhub 侧限速 120 次/分）。
const POLL_MIN: u64 = 5_000;

/// credhub 侧凭证状态（与 /auth/status 一一对应）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Locked,
    Revoked,
    Enrolling,
    Unavailable,
    Disabled,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::Locked => "locked",
            Status::Revoked => "revoked",
            Status::Enrolling => "enrolling",
            Status::Unavailable => "unavailable",
            Status::Disabled => "disabled",
        }
    }
}

/// 一条可执行的 cred 命令（程序 + 固定前参 + 给人看的完整形态）。
#[derive(Clone, Debug)]
pub struct CredCommand {
    pub program: String,
    pub base_args: Vec<String>,
    pub display: String,
}

/// 在 PATH 里找可执行的 cred（纯文件探测，不 spawn；PATH 可注入供测试）。
fn which_cred(path_env: &str) -> Option<String> {
    for dir in path_env.split(':') {
        if dir.is_empty() {
            continue;
        }
        let p = std::path::Path::new(dir).join("cred");
        if let Ok(md) = std::fs::metadata(&p) {
            if md.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if md.permissions().mode() & 0o111 != 0 {
                        return p.to_str().map(str::to_string);
                    }
                }
                #[cfg(not(unix))]
                {
                    return p.to_str().map(str::to_string);
                }
            }
        }
    }
    None
}

/// CLI 定位：显式 env（整条命令行，空格分段）> PATH 里的 cred；都找不到 → None
/// （转禁用，见 [`resolve_mode`]）。
pub fn resolve_cred_command(env_override: Option<&str>, path_env: &str) -> Option<CredCommand> {
    if let Some(raw) = env_override {
        let raw = raw.trim();
        if !raw.is_empty() {
            let seg: Vec<&str> = raw.split_whitespace().collect();
            return Some(CredCommand {
                program: seg[0].to_string(),
                base_args: seg[1..].iter().map(|s| s.to_string()).collect(),
                display: raw.to_string(),
            });
        }
    }
    which_cred(path_env).map(|p| CredCommand {
        program: p,
        base_args: Vec::new(),
        display: "cred".to_string(),
    })
}

/// 接入模式（`LLM_RATE_LIMIT_PROXY_CREDHUB_MODE`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeSel {
    Auto,
    Local,
    Remote,
}

/// 运行期实际生效的形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Local,
    Remote,
    Disabled,
}

/// 模式判定（auto = 缺省，与 git-swimlanes 同形）：
///   remote（强制远程）：有 CLI 即远程，不看本地预检；无 CLI → 禁用。
///   local（强制本地）：有 CLI 即本地，配了 URL 也不转远程。
///   auto：无 CLI → 禁用（CLI 文件是远程模式的前提）；有 CLI → read-info 预检：
///     退出码 0（有凭证）/ 2（目录可读，app 未登记，enroll 可自愈）→ 本地；
///     1（共享目录钥匙等基础设施坏）→ 配了 URL 转远程，否则禁用。
pub fn resolve_mode(
    has_cmd: bool,
    url: Option<&str>,
    preflight_code: Option<i32>,
    sel: ModeSel,
) -> Mode {
    match sel {
        ModeSel::Remote => {
            if !has_cmd {
                Mode::Disabled
            } else {
                Mode::Remote
            }
        }
        ModeSel::Local => {
            if has_cmd {
                Mode::Local
            } else {
                Mode::Disabled
            }
        }
        ModeSel::Auto => {
            if !has_cmd {
                Mode::Disabled
            } else if preflight_code == Some(1) {
                if url.is_some() {
                    Mode::Remote
                } else {
                    Mode::Disabled
                }
            } else {
                Mode::Local
            }
        }
    }
}

/// cred 家族字符集的 label（`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`，不含 `..`）——
/// label 会进 `cred read --label <l>` 的 argv，防线就是这道过滤。
pub fn valid_label(label: &str) -> bool {
    let mut chars = label.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    let rest: usize = chars.clone().count();
    if rest > 63 {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        && !label.contains("..")
}

#[derive(Debug)]
pub struct CredRun {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// 跑一次 cred 子命令。stdin 一律 null；env 给定时在继承的本进程 env 基础上
/// 合并注入（绝不整体替换——PATH 必须留给 shebang `#!/usr/bin/env node` 用）。
/// 超时 SIGKILL（kill_on_drop），spawn 失败按 code -1 报。
pub async fn run_cred(
    cmd: &CredCommand,
    args: &[&str],
    timeout: Duration,
    env: Option<&[(String, String)]>,
) -> CredRun {
    let mut c = Command::new(&cmd.program);
    c.args(&cmd.base_args)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(env) = env {
        for (k, v) in env {
            c.env(k, v);
        }
    }
    let child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            return CredRun {
                code: -1,
                stdout: String::new(),
                stderr: format!("spawn {}: {e}", cmd.program),
                timed_out: false,
            }
        }
    };
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => CredRun {
            code: -1,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: true,
        },
        Ok(Err(e)) => CredRun {
            code: -1,
            stdout: String::new(),
            stderr: format!("wait {}: {e}", cmd.program),
            timed_out: false,
        },
        Ok(Ok(out)) => CredRun {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            timed_out: false,
        },
    }
}

/// cred CLI 的 stderr 是给用户看的中文文案：locked/revoked 关键字判别，其余归
/// unavailable。
pub fn parse_cred_failure(stderr: &str) -> (Status, String) {
    let message = stderr.trim().to_string();
    if message.contains("locked") {
        (Status::Locked, message)
    } else if message.contains("revoked") {
        (Status::Revoked, message)
    } else {
        (Status::Unavailable, message)
    }
}

/// read-info 里单张凭证的状态（`状态=active(有效)` / `状态=locked(…)` 形态）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelInfo {
    pub label: String,
    pub active: bool,
    pub status: Status,
}

/// 解析 `cred read-info <app>` 的凭证行（本地/远程同一形态）：
/// ```text
/// app: swimlanes · 共 2 个凭证            ← 头行，忽略
///   [main] 状态=active(有效) token=ch_…xxxx 授权=… 轮换=…
///   [laptop-2] 状态=locked(已锁定…) token=…
/// 完整 token:cred read swimlanes [--label <l>]   ← 尾行，忽略
/// ```
/// 状态按前缀归一；只认 credhub 家族字符集的 label（防怪名进 argv）。
pub fn parse_read_info(stdout: &str) -> Vec<LabelInfo> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix('[') else {
            continue;
        };
        let Some((label, tail)) = rest.split_once(']') else {
            continue;
        };
        let Some((_, status_raw)) = tail.trim_start().split_once("状态=") else {
            continue;
        };
        let status_word = status_raw.split('(').next().unwrap_or("").trim();
        if !valid_label(label) {
            continue;
        }
        let status = match status_word {
            "active" => Status::Active,
            "locked" => Status::Locked,
            "revoked" => Status::Revoked,
            _ => Status::Unavailable,
        };
        out.push(LabelInfo {
            label: label.to_string(),
            active: status == Status::Active,
            status,
        });
    }
    out
}

/// 多凭证聚合（无任何 active 时的整体系；credhub 语义：locked 可解锁自愈，
/// revoked 终态）：有 locked 报 locked，否则有 revoked 报 revoked，否则
/// unavailable。message 为各失败原文合并（去重、截断，不含 token）。
pub fn aggregate_cred_failure(failures: &[String]) -> (Status, String) {
    let mut seen: Vec<&str> = Vec::new();
    for f in failures {
        let t = f.trim();
        if !t.is_empty() && !seen.contains(&t) {
            seen.push(t);
        }
    }
    // 状态判定先在**完整**合并文本上做，再截断：截断可能恰好把 locked/revoked
    // 的状态词切掉，判成 unavailable 会误导登录页的恢复指引。
    let joined = seen.join("; ");
    let status = if joined.contains("locked") {
        Status::Locked
    } else if joined.contains("revoked") {
        Status::Revoked
    } else {
        Status::Unavailable
    };
    let mut message = joined;
    if message.chars().count() > 600 {
        let cut: String = message.chars().take(600).collect();
        message = format!("{cut}…(截断)");
    }
    (status, message)
}

/// 打码（照抄 cred.mjs mask；日志/横幅绝不出现完整 token）。
pub fn mask(t: &str) -> String {
    let n = t.chars().count();
    if n <= 8 {
        let head: String = t.chars().take(2).collect();
        format!("{head}…")
    } else {
        let head: String = t.chars().take(3).collect();
        let tail: String = t.chars().skip(n - 4).collect();
        format!("{head}…{tail}")
    }
}

/// 日志红线兜底：把文本里任何长得像 credhub token 的子串（`ch_` + ≥6 个
/// `[A-Za-z0-9_-]`）替换成掩码。cred 子进程的诊断输出理论不含 token，但
/// stderr 直通日志，兜一道不花什么。
pub fn redact_tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("ch_") {
        let after = &rest[pos + 3..];
        // take_while 消费的全是 ASCII，字符数即字节数，切片安全。
        let tok_len = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if tok_len >= 6 {
            out.push_str(&rest[..pos]);
            out.push_str(&mask(&rest[pos..pos + 3 + tok_len]));
            rest = &after[tok_len..];
        } else {
            // 短得不像 token：原样放行，从 "ch_" 之后继续找。
            out.push_str(&rest[..pos + 3]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// 常量时间 token 比对：两侧先 SHA-256（等长后再 `ct_eq`，长度差也不泄密）。
/// 与 git-swimlanes httpd.ts tokenOk 同形。
pub fn token_ok(expected: &str, provided: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    a.ct_eq(&b).unwrap_u8() == 1
}

/// 接受集快照：`tokens` 是 (label, token) 对，label 供客户端 key 归属展示。
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub status: Status,
    pub tokens: Vec<(String, String)>,
    pub message: String,
}

/// 远程形态的持久化状态（DATA_DIR/credhub_tokens.json，0600）。
/// primary 是「fetch 主选提示」（failover 换张后随动，可属任意 label），
/// **不是 main 凭证的值**。
#[derive(Default)]
struct Persisted {
    primary: Option<String>,
    tokens: BTreeMap<String, String>,
}

fn persisted_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("credhub_tokens.json")
}

fn load_persisted(data_dir: &std::path::Path) -> Persisted {
    let Ok(bytes) = std::fs::read(persisted_path(data_dir)) else {
        return Persisted::default();
    };
    // 损坏的状态文件按空集处理（与 git-swimlanes readStateFile 同语义），
    // 绝不为一个缓存拒绝启动。
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Persisted::default();
    };
    let mut out = Persisted::default();
    if let Some(p) = v.get("primary").and_then(|p| p.as_str()) {
        if !p.is_empty() {
            out.primary = Some(p.to_string());
        }
    }
    if let Some(map) = v.get("tokens").and_then(|t| t.as_object()) {
        for (label, token) in map {
            if let Some(t) = token.as_str() {
                if valid_label(label) && !t.is_empty() {
                    out.tokens.insert(label.clone(), t.to_string());
                }
            }
        }
    }
    out
}

fn save_persisted(data_dir: &std::path::Path, p: &Persisted) -> Result<(), String> {
    let path = persisted_path(data_dir);
    let body = serde_json::json!({
        "version": 1,
        "primary": p.primary,
        "tokens": p.tokens,
    });
    let json = serde_json::to_string_pretty(&body).map_err(|e| format!("serializing: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{json}\n"))
        .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("renaming into {}: {e}", path.display()))?;
    Ok(())
}

/// 启动配置；`from_env` 供生产，测试直接构造。
#[derive(Clone)]
pub struct BootCfg {
    pub cli_override: Option<String>,
    pub path_env: String,
    pub app: String,
    pub mode_sel: ModeSel,
    pub url: Option<String>,
    pub poll_ms: u64,
    pub disable: bool,
    pub explicit_token: Option<String>,
    /// 远程形态凭据（CREDHUB_APP_TOKEN / CREDHUB_ENROLL_TOKEN）。
    pub app_token: Option<String>,
    pub enroll_token: Option<String>,
    pub data_dir: PathBuf,
    /// 测试钩子：收走日志行（None → eprintln）。
    pub log_sink: Option<Arc<Mutex<Vec<String>>>>,
    /// 测试钩子：缩短节奏。
    pub enroll_retry: Duration,
    pub poll_interval: Duration,
    pub debounce: Duration,
}

impl BootCfg {
    pub fn from_env() -> Self {
        let ev = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let poll_ms = ev("LLM_RATE_LIMIT_PROXY_CREDHUB_POLL_MS")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30_000)
            .max(POLL_MIN);
        let mode_sel = match ev("LLM_RATE_LIMIT_PROXY_CREDHUB_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "local" => ModeSel::Local,
            "remote" => ModeSel::Remote,
            _ => ModeSel::Auto,
        };
        let url = ev("LLM_RATE_LIMIT_PROXY_CREDHUB_URL").or_else(|| ev("CREDHUB_URL"));
        BootCfg {
            cli_override: ev("LLM_RATE_LIMIT_PROXY_CRED_CLI"),
            path_env: std::env::var("PATH").unwrap_or_default(),
            app: ev("LLM_RATE_LIMIT_PROXY_CREDHUB_APP")
                .unwrap_or_else(|| "llm-rate-limit-proxy".to_string()),
            mode_sel,
            url,
            poll_ms,
            disable: ev("LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE")
                .map(|v| v == "1")
                .unwrap_or(false),
            explicit_token: ev("LLM_RATE_LIMIT_PROXY_OPERATOR_TOKEN"),
            app_token: ev("CREDHUB_APP_TOKEN"),
            enroll_token: ev("CREDHUB_ENROLL_TOKEN"),
            data_dir: std::path::PathBuf::from(
                std::env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string()),
            ),
            log_sink: None,
            enroll_retry: ENROLL_RETRY,
            poll_interval: Duration::from_millis(poll_ms),
            debounce: DEBOUNCE,
        }
    }
}

/// 唯一可变运行态：接受集快照 + 远程 fetch/持久化候选。只在编排任务里写，
/// 请求热路径只读。
struct Inner {
    snap: Snapshot,
    known: BTreeMap<String, String>,
    fetch_token: Option<String>,
    watch_spawned: bool,
    poll_spawned: bool,
}

enum Event {
    Refresh,
}

/// 远程形态的定案配置（Boot 时解析一次）。
#[derive(Clone)]
struct Resolved {
    cmd: CredCommand,
    mode: Mode,
    url: Option<String>,
    enroll_token: Option<String>,
    poll_interval: Duration,
    enroll_retry: Duration,
    debounce: Duration,
    data_dir: PathBuf,
    app: String,
}

fn log_to(sink: &Option<Arc<Mutex<Vec<String>>>>, line: String) {
    match sink {
        Some(s) => s.lock().unwrap().push(line),
        None => eprintln!("[credhub] {line}"),
    }
}

/// credhub 凭证编排（本地/远程同一套状态机）。请求热路径只调
/// [`Manager::accepts`]（一次互斥锁读 + 常量时间比对），子进程全部住在后台任务。
pub struct Manager {
    explicit: Option<String>,
    app: String,
    inner: Mutex<Inner>,
    /// None = 已禁用（无 CLI / 总开关 / 模式判定失败）。
    resolved: Option<Resolved>,
    /// watch/poll 任务往编排任务投递刷新请求的通道发送端。
    events: mpsc::Sender<Event>,
    shutdown: watch::Sender<bool>,
    log_sink: Option<Arc<Mutex<Vec<String>>>>,
}

impl Manager {
    /// 解析配置并（除非禁用）启动后台编排。禁用时仍构造一个可用 Manager：
    /// 显式 env token 照常接受，/auth/status 报 disabled + 原因。
    pub fn boot(cfg: BootCfg) -> Arc<Manager> {
        let cmd = if cfg.disable {
            None
        } else {
            resolve_cred_command(cfg.cli_override.as_deref(), &cfg.path_env)
        };
        let disabled_reason = if cfg.disable {
            Some("LLM_RATE_LIMIT_PROXY_CREDHUB_DISABLE=1".to_string())
        } else if cmd.is_none() {
            Some(
                "PATH 上没有 cred CLI（用 LLM_RATE_LIMIT_PROXY_CRED_CLI 指路，credhub 仓里有正本）"
                    .to_string(),
            )
        } else if !valid_label(&cfg.app) {
            // app 名进 cred argv（cred read <app>）：与 label 同一字符白名单，
            // 非法直接禁用而非把垃圾喂给子进程。
            Some(format!(
                "LLM_RATE_LIMIT_PROXY_CREDHUB_APP 含非法字符（{:?}）：只允许 [A-Za-z0-9._-] 且不以 . 或 - 开头",
                cfg.app
            ))
        } else if cfg.mode_sel == ModeSel::Remote && cfg.url.is_none() {
            Some("强制远程但未配 LLM_RATE_LIMIT_PROXY_CREDHUB_URL".to_string())
        } else {
            None
        };
        // 禁用必须响亮：不打的后果是操作台静默锁死，谁都不知道为什么。
        if let Some(reason) = &disabled_reason {
            log_to(&cfg.log_sink, format!("credhub 接入已禁用：{reason}"));
        }

        let (ev_tx, ev_rx) = mpsc::channel::<Event>(64);
        let (shut_tx, shut_rx) = watch::channel(false);
        let resolved = cmd.map(|cmd| Resolved {
            cmd,
            // Auto 的本地预检在编排任务里做；这里先占 Local，任务内定案。
            mode: match cfg.mode_sel {
                ModeSel::Remote => Mode::Remote,
                ModeSel::Local | ModeSel::Auto => Mode::Local,
            },
            url: cfg.url.clone(),
            enroll_token: cfg.enroll_token.clone(),
            poll_interval: cfg.poll_interval,
            enroll_retry: cfg.enroll_retry,
            debounce: cfg.debounce,
            data_dir: cfg.data_dir.clone(),
            app: cfg.app.clone(),
        });

        let (init_status, init_msg) = match &disabled_reason {
            Some(reason) => (Status::Disabled, reason.clone()),
            None => (Status::Enrolling, String::new()),
        };
        let m = Arc::new(Manager {
            explicit: cfg.explicit_token.clone().filter(|t| !t.is_empty()),
            app: cfg.app.clone(),
            inner: Mutex::new(Inner {
                snap: Snapshot {
                    status: init_status,
                    tokens: Vec::new(),
                    message: init_msg,
                },
                known: BTreeMap::new(),
                fetch_token: None,
                watch_spawned: false,
                poll_spawned: false,
            }),
            resolved: resolved.clone(),
            events: ev_tx,
            shutdown: shut_tx,
            log_sink: cfg.log_sink.clone(),
        });
        if let (Some(r), None) = (resolved, disabled_reason) {
            let app_token = cfg.app_token.clone().filter(|t| !t.is_empty());
            let self_ref = m.clone();
            tokio::spawn(async move {
                orchestrate(self_ref, r, app_token, cfg.mode_sel, ev_rx, shut_rx).await;
            });
        }
        m
    }

    fn log(&self, line: String) {
        log_to(&self.log_sink, line);
    }

    /// 热路径：presented Bearer 是否在接受集内。命中返回归属（credhub label
    /// 或 "env"），供客户端 key 的 owner 戳记。空集一律 None。
    pub fn accepts(&self, presented: &str) -> Option<String> {
        if presented.is_empty() {
            return None;
        }
        if let Some(tok) = &self.explicit {
            if token_ok(tok, presented) {
                return Some("env".to_string());
            }
        }
        let inner = self.inner.lock().unwrap();
        for (label, tok) in &inner.snap.tokens {
            if token_ok(tok, presented) {
                return Some(label.clone());
            }
        }
        None
    }

    /// /auth/status 载荷：只含状态名与指引原料，绝不含任何 token。
    pub fn status_json(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        let snap = &inner.snap;
        // "Where could a working token come from right now": the env token
        // always; the credhub channel only while the manager is actually
        // alive (a disabled resolution must not claim credhub works).
        let source = if self.explicit.is_some() {
            "explicit"
        } else if self.resolved.is_some() && snap.status != Status::Disabled {
            "credhub"
        } else {
            "none"
        };
        let mut v = serde_json::json!({
            "status": snap.status.as_str(),
            "message": snap.message,
            "tokenSource": source,
            "app": self.app,
            "credentials": snap.tokens.len(),
        });
        if let Some(r) = &self.resolved {
            let cli = if r.mode == Mode::Remote {
                format!(
                    "CREDHUB_URL={} cred read {}（远程模式，需 CREDHUB_APP_TOKEN）",
                    r.url.clone().unwrap_or_default(),
                    r.app
                )
            } else {
                format!("{} read {}", r.cmd.display, r.app)
            };
            v["cliCommand"] = serde_json::json!(cli);
        }
        v
    }

    /// 停后台任务并杀 watch 子进程（优雅停机路径调用）。
    pub fn stop(&self) {
        let _ = self.shutdown.send(true);
    }
}

/// 编排任务：唯一改写快照与 known 集的执行体（单消费者，天然串行化；
/// watch/poll 只投递 Refresh 事件）。
async fn orchestrate(
    m: Arc<Manager>,
    mut r: Resolved,
    app_token: Option<String>,
    mode_sel: ModeSel,
    mut ev_rx: mpsc::Receiver<Event>,
    mut shut_rx: watch::Receiver<bool>,
) {
    // --- Auto 模式定案：read-info 预检（0/2 本地；1 → 有 URL 转远程）---
    if mode_sel == ModeSel::Auto {
        let app = r.app.clone();
        let pre = run_cred(&r.cmd, &["read-info", &app], RUN_TIMEOUT, None).await;
        match resolve_mode(true, r.url.as_deref(), Some(pre.code), ModeSel::Auto) {
            Mode::Local => r.mode = Mode::Local,
            Mode::Remote => r.mode = Mode::Remote,
            Mode::Disabled => {
                let msg = if pre.timed_out {
                    "read-info 预检超时且未配远程 URL".to_string()
                } else {
                    format!("本地共享目录不可用且未配远程 URL：{}", pre.stderr.trim())
                };
                set_snap(&m, Status::Disabled, Vec::new(), msg);
                return;
            }
        }
    }
    m.log(format!(
        "credhub 接入就绪：mode={} app={}{}",
        match r.mode {
            Mode::Local => "local",
            Mode::Remote => "remote",
            Mode::Disabled => "disabled",
        },
        r.app,
        r.url
            .as_ref()
            .map(|u| format!(" url={u}"))
            .unwrap_or_default()
    ));

    // --- 远程形态：组装已知集（持久化状态文件 + env app token）---
    if r.mode == Mode::Remote {
        let p = load_persisted(&r.data_dir);
        let mut known = p.tokens.clone();
        let mut fetch: Option<String> = None;
        if let Some(primary) = &p.primary {
            // primary 只是 fetch 主选提示：仅当已知集没有 main 条目时才补作
            // main 候选——绝不覆盖真实 main 值（覆盖会丢有效候选：唯一活
            // token 死后全灭 → 强制远程永久 401）。
            known
                .entry("main".to_string())
                .or_insert_with(|| primary.clone());
            fetch = Some(primary.clone());
        }
        if let Some(tok) = &app_token {
            // env 优先于状态文件作 fetch；值不在已知集时才补作 main 候选。
            if !known.values().any(|v| v == tok) {
                known
                    .entry("main".to_string())
                    .or_insert_with(|| tok.clone());
            }
            fetch = Some(tok.clone());
        }
        let mut inner = m.inner.lock().unwrap();
        inner.known = known;
        inner.fetch_token = fetch;
    }

    // --- start() 三分支（远程已有持久化凭证时绝不重放 enroll：ce_ 一次性）---
    let known_count = m.inner.lock().unwrap().known.len();
    let mut want_enroll_retry = if r.mode == Mode::Remote && known_count > 0 {
        let listing = {
            let inner = m.inner.lock().unwrap();
            inner
                .known
                .iter()
                .map(|(l, t)| format!("{l}={}", mask(t)))
                .collect::<Vec<_>>()
                .join(" ")
        };
        m.log(format!(
            "远程模式已有持久化凭证 {known_count} 张（{listing}）：先 read 再轮询，不重放 enroll"
        ));
        refresh(&m, &r).await;
        spawn_poll(&m, &r);
        false
    } else if r.mode == Mode::Local {
        // 本地：先枚举（共享目录直读无需凭据）；枚举不到（未登记）时 refresh
        // 内部转 enroll 自愈。
        refresh(&m, &r).await
    } else {
        enroll(&m, &r).await
    };

    // --- 事件循环：刷新请求 + enroll 重试闹钟 ---
    let mut enroll_deadline = Box::pin(tokio::time::sleep(r.enroll_retry));
    let mut enroll_armed = false;
    loop {
        if want_enroll_retry && !enroll_armed {
            enroll_armed = true;
            enroll_deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + r.enroll_retry);
        }
        want_enroll_retry = false;
        tokio::select! {
            _ = shut_rx.changed() => {
                if *shut_rx.borrow() {
                    break;
                }
            }
            ev = ev_rx.recv() => match ev {
                Some(Event::Refresh) => {
                    // 刷新期间再入队的信号不丢弃：链尾补跑一次并复查，直到队列
                    // 清空——接受集收敛到最新信号（git-swimlanes refreshQueued
                    // 的补跑契约；仍是单消费者串行，不叠跑）。此前直接 drain
                    // 会在「刷新进行中轮换/锁定」时丢信号，死 token 一直可用。
                    loop {
                        want_enroll_retry = refresh(&m, &r).await;
                        if ev_rx.try_recv().is_err() {
                            break;
                        }
                    }
                    // 刷新已交付凭证则作废 enroll 重试闹钟：闹钟再响会跑 enroll，
                    // 把多张并集降级成 enroll 返回的 main 单张。
                    if !m.inner.lock().unwrap().snap.tokens.is_empty() {
                        enroll_armed = false;
                    }
                }
                None => break,
            },
            _ = &mut enroll_deadline, if enroll_armed => {
                enroll_armed = false;
                want_enroll_retry = enroll(&m, &r).await;
            }
        }
    }
}

/// 远程形态：子命令前插 `--url <url>`（cred CLI 认可任意位置）。
fn cred_args<'a>(r: &'a Resolved, mut args: Vec<&'a str>) -> Vec<&'a str> {
    if r.mode == Mode::Remote {
        args.insert(0, "--url");
        args.insert(1, r.url.as_deref().unwrap_or(""));
    }
    args
}

/// 远程模式凭据 env（token 绝不进 argv）。read_token = 本次 fetch 台账用的
/// 凭证 token（failover 时逐张换）；with_enroll = 是否同时注入 ce_ 登记令牌。
fn cred_env(
    r: &Resolved,
    read_token: Option<&str>,
    with_enroll: bool,
) -> Option<Vec<(String, String)>> {
    if r.mode != Mode::Remote {
        return None;
    }
    let mut env: Vec<(String, String)> = Vec::new();
    if let Some(t) = read_token.filter(|t| !t.is_empty()) {
        env.push(("CREDHUB_APP_TOKEN".to_string(), t.to_string()));
    }
    if with_enroll {
        if let Some(t) = r.enroll_token.as_deref().filter(|t| !t.is_empty()) {
            env.push(("CREDHUB_ENROLL_TOKEN".to_string(), t.to_string()));
        }
    }
    Some(env)
}

/// 已知集收缩：revoked（终态）与已消失的 label 移除；locked/unknown/枚举里
/// active 但本次没读到新值的，保留旧值（locked 可解锁且 token 值不变）。
fn merge_known(
    known: &mut BTreeMap<String, String>,
    by_label: &[(String, String)],
    labels: &[LabelInfo],
) {
    let fresh: std::collections::HashSet<&str> = by_label.iter().map(|(l, _)| l.as_str()).collect();
    let mut next: BTreeMap<String, String> = BTreeMap::new();
    for (label, token) in known.iter() {
        let st = labels.iter().find(|l| l.label == *label).map(|l| l.status);
        match st {
            // revoked 终态、或 label 已出台账：删。
            Some(Status::Revoked) | None => continue,
            // active 且本轮读到了新值：由 by_label 覆盖。
            Some(Status::Active) if fresh.contains(label.as_str()) => continue,
            // locked/unavailable，或 active 但本轮没读到：保留旧值。
            _ => {
                next.insert(label.clone(), token.clone());
            }
        }
    }
    for (l, t) in by_label {
        next.insert(l.clone(), t.clone());
    }
    *known = next;
}

/// 刷新链：枚举 read-info（远程带 fetch failover）→ 逐张 read active →
/// 接受集 = 并集。返回值 = 内部 enroll 是否请求按节拍重试。
async fn refresh(m: &Arc<Manager>, r: &Resolved) -> bool {
    // ① 枚举。远程 fetch 验签接受任一 active token，主 token 失效逐张换。
    let candidates: Vec<Option<String>> = if r.mode == Mode::Remote {
        let inner = m.inner.lock().unwrap();
        let mut toks: Vec<String> = Vec::new();
        if let Some(f) = &inner.fetch_token {
            toks.push(f.clone());
        }
        for t in inner.known.values() {
            if !toks.contains(t) {
                toks.push(t.clone());
            }
        }
        drop(inner);
        toks.into_iter().map(Some).collect()
    } else {
        vec![None]
    };

    let mut enum_ok: Option<(String, String)> = None; // (stdout, used fetch token)
    let mut enum_failures: Vec<String> = Vec::new();
    let mut any_timed_out = false;
    for cand in &candidates {
        let env = cred_env(r, cand.as_deref(), false);
        let env_ref = env.as_deref();
        let run = run_cred(
            &r.cmd,
            &cred_args(r, vec!["read-info", r.app.as_str()]),
            RUN_TIMEOUT,
            env_ref,
        )
        .await;
        if run.code == 0 {
            enum_ok = Some((run.stdout, cand.clone().unwrap_or_default()));
            break;
        }
        if run.timed_out {
            any_timed_out = true;
        } else {
            enum_failures.push(run.stderr.trim().to_string());
        }
    }
    let Some((stdout, used_token)) = enum_ok else {
        if any_timed_out {
            m.log("read-info 超时，保留当前接受集".into());
            return false;
        }
        if r.mode != Mode::Remote {
            // 本地：枚举失败 = 未登记（enroll 立即自愈）或基础设施坏
            // （enroll 会以同一 stderr 失败并按节拍重试）——交给它定状态。
            return enroll(m, r).await;
        }
        // 远程：绝不投 enroll（ce_ 一次性）；聚合状态，轮询即重试。
        let (st, msg) = aggregate_cred_failure(&enum_failures);
        if st == Status::Revoked && !m.inner.lock().unwrap().known.is_empty() {
            // 已知候选全部终态（吊销/出台账的 token 永不回来）：清空已知集并
            // 落盘空集（primary 一并清，否则重启仍拿死 token 走 refresh，
            // 永远到不了 enroll）。
            {
                let mut inner = m.inner.lock().unwrap();
                inner.known.clear();
                inner.fetch_token = None;
            }
            match save_persisted(&r.data_dir, &Persisted::default()) {
                Ok(()) => m.log(
                    "已知凭证全部终态：已知集已清空并落盘；重启可重新登记，或注入新的有效 CREDHUB_APP_TOKEN 后重启自愈"
                        .into(),
                ),
                Err(e) => m.log(format!("已知集清空后落盘失败：{e}")),
            }
        }
        set_snap(m, st, Vec::new(), msg);
        return false;
    };

    let labels = parse_read_info(&stdout);
    if labels.is_empty() {
        if r.mode != Mode::Remote {
            // 老版本 CLI/异常输出兜不到 label：当作未登记，enroll 自愈。
            return enroll(m, r).await;
        }
        set_snap(
            m,
            Status::Unavailable,
            Vec::new(),
            "read-info 未列出任何凭证（全部吊销/删除，或 CLI 版本过旧）".to_string(),
        );
        return false;
    }
    if r.mode == Mode::Remote {
        let mut inner = m.inner.lock().unwrap();
        if !used_token.is_empty() && inner.fetch_token.as_deref() != Some(used_token.as_str()) {
            let lbl = inner
                .known
                .iter()
                .find(|(_, t)| **t == used_token)
                .map(|(l, _)| l.clone())
                .unwrap_or_else(|| "?".to_string());
            inner.fetch_token = Some(used_token.clone());
            drop(inner);
            m.log(format!(
                "主 fetch token 失效，改用已知凭证 {lbl} 的 token（{}）",
                mask(&used_token)
            ));
        }
    }

    // ② 逐张取 active token（read 仅返回 active；锁定/吊销在枚举里已可见，
    //    不必再 read）。单张失败不影响其他张。
    let mut by_label: Vec<(String, String)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for li in labels.iter().filter(|l| l.active) {
        let env = cred_env(r, Some(used_token.as_str()), false);
        let env_ref = env.as_deref();
        let run = run_cred(
            &r.cmd,
            &cred_args(
                r,
                vec!["read", r.app.as_str(), "--label", li.label.as_str()],
            ),
            RUN_TIMEOUT,
            env_ref,
        )
        .await;
        let token = run.stdout.trim().to_string();
        if run.code == 0 && !token.is_empty() {
            by_label.push((li.label.clone(), token));
        } else if run.timed_out {
            failures.push(format!("{}: read 超时", li.label));
        } else {
            failures.push(format!("{}: {}", li.label, run.stderr.trim()));
        }
    }
    for li in labels.iter().filter(|l| !l.active) {
        failures.push(format!("{}: {}(read-info)", li.label, li.status.as_str()));
    }

    // ③ 接受集（按枚举顺序去重）与已知集更新、远程持久化。
    let mut tokens: Vec<(String, String)> = Vec::new();
    for (label, token) in &by_label {
        if !tokens.iter().any(|(_, t)| t == token) {
            tokens.push((label.clone(), token.clone()));
        }
    }
    if !tokens.is_empty() {
        let msg = if failures.is_empty() {
            String::new()
        } else {
            aggregate_cred_failure(&failures).1
        };
        let (before, prev_fetch) = {
            let mut inner = m.inner.lock().unwrap();
            let before = inner.known.clone();
            let prev_fetch = inner.fetch_token.clone();
            merge_known(&mut inner.known, &by_label, &labels);
            // fetch token 被轮换（旧值掉出集合）→ 跟进同 label 新值；credhub
            // 轮换保留 label，只换 token 值，宽限一代后旧值即死。
            if let Some(pf) = &prev_fetch {
                if !inner.known.values().any(|v| v == pf) {
                    let lbl = before
                        .iter()
                        .find(|(_, t)| *t == pf)
                        .map(|(l, _)| l.clone());
                    inner.fetch_token = match lbl.and_then(|l| inner.known.get(&l).cloned()) {
                        Some(t) => Some(t),
                        None => inner.known.values().next().cloned(),
                    };
                }
            }
            (before, prev_fetch)
        };
        set_snap(m, Status::Active, tokens, msg);
        if r.mode == Mode::Remote {
            let inner = m.inner.lock().unwrap();
            let p = Persisted {
                primary: inner.fetch_token.clone(),
                tokens: inner.known.clone(),
            };
            let changed = p.tokens != before || p.primary != prev_fetch;
            drop(inner);
            if changed {
                match save_persisted(&r.data_dir, &p) {
                    Ok(()) => m.log("远程凭证集已更新；已持久化".into()),
                    Err(e) => m.log(format!("远程凭证集已更新；落盘失败（本次会话仍可用）：{e}")),
                }
            }
        } else {
            // 本地：枚举成功 = 共享目录可读 → 补拉 watch（幂等；枚举失败路径
            // 不拉——目录可能不存在，watch 会空转重启，enroll 自愈后再经此拉起）。
            spawn_watch(m, r);
        }
        return false;
    }

    // ④ 枚举成功但零 active：聚合整体系（locked 等解锁；全 revoked 终态）。
    // 瞬态失败（聚合 unavailable）时上一轮接受集大概率仍有效：保留待下轮
    // 收敛，不给强制远程部署制造一个轮询周期的 401 抖动。
    let (st, msg) = aggregate_cred_failure(&failures);
    if st == Status::Unavailable && !m.inner.lock().unwrap().snap.tokens.is_empty() {
        let kept = m.inner.lock().unwrap().snap.tokens.clone();
        set_snap(m, Status::Unavailable, kept, msg);
    } else {
        set_snap(m, st, Vec::new(), msg);
    }
    {
        let mut inner = m.inner.lock().unwrap();
        let before = inner.known.clone();
        merge_known(&mut inner.known, &[], &labels);
        let changed = before != inner.known;
        if r.mode == Mode::Remote && changed {
            let p = Persisted {
                primary: if inner.known.is_empty() {
                    None
                } else {
                    inner.fetch_token.clone()
                },
                tokens: inner.known.clone(),
            };
            drop(inner);
            if let Err(e) = save_persisted(&r.data_dir, &p) {
                m.log(format!("已知集收缩后落盘失败：{e}"));
            }
        }
    }
    if r.mode == Mode::Local {
        // 本地零 active（如全锁定）：目录存在（watch 可监听），拉起等解锁信号。
        spawn_watch(m, r);
    }
    false
}

/// 首次登记（幂等 get-or-create）。返回值 = 是否请求按 enroll_retry 重试；
/// 终态（revoked / ce_ 不被认可 / ce_ 缺失）不重试。
async fn enroll(m: &Arc<Manager>, r: &Resolved) -> bool {
    let env = cred_env(r, None, true);
    let env_ref = env.as_deref();
    let run = run_cred(
        &r.cmd,
        &cred_args(r, vec!["enroll", r.app.as_str()]),
        RUN_TIMEOUT,
        env_ref,
    )
    .await;
    let token = run.stdout.trim().to_string();
    if run.code == 0 && !token.is_empty() {
        // 登记交付 main 一张；其余张（其他设备登记的）由下次刷新枚举补齐。
        // 这里不级联 refresh：read-info 万一异常会退化成 enroll 循环；并集
        // 扩充交给 watch 标记/轮询（本地 watch 启动即扫全目录，远程下一轮）。
        {
            let mut inner = m.inner.lock().unwrap();
            inner.known.insert("main".to_string(), token.clone());
            inner.fetch_token = Some(token.clone());
        }
        set_snap(
            m,
            Status::Active,
            vec![("main".to_string(), token.clone())],
            String::new(),
        );
        if r.mode == Mode::Remote {
            let p = Persisted {
                primary: Some(token.clone()),
                tokens: m.inner.lock().unwrap().known.clone(),
            };
            match save_persisted(&r.data_dir, &p) {
                Ok(()) => m.log(format!(
                    "远程登记成功（token={}；已持久化到 {}）",
                    mask(&token),
                    persisted_path(&r.data_dir).display()
                )),
                Err(e) => m.log(format!(
                    "远程登记成功（token={}；落盘失败，本次会话仍可用）：{e}",
                    mask(&token)
                )),
            }
            spawn_poll(m, r);
        } else {
            spawn_watch(m, r);
        }
        return false;
    }
    if run.timed_out {
        // enroll 内部轮询 30s 没等到 credhub 消化：请求文件保留，定期再试。
        let msg = if run.stderr.trim().is_empty() {
            "等待 credhub 登记超时".to_string()
        } else {
            run.stderr.trim().to_string()
        };
        set_snap(m, Status::Enrolling, Vec::new(), msg);
        return true;
    }
    let (st, msg) = parse_cred_failure(&run.stderr);
    let st = match st {
        Status::Locked | Status::Revoked => st,
        _ => Status::Unavailable,
    };
    set_snap(m, st, Vec::new(), msg);
    if st == Status::Revoked {
        m.log(
            "凭证已吊销（终态）：换 app 名重新登记，或到 credhub 管理页处理；不再自动重试".into(),
        );
        return false;
    }
    if run.stderr.contains("enrollToken 不被认可") {
        m.log("ENROLL_TOKEN 不被认可（一次性令牌已消费或不匹配）：到 credhub 页面重新生成后更新 CREDHUB_ENROLL_TOKEN；不再自动重试".into());
        return false;
    }
    if run
        .stderr
        .contains("远程模式需要环境变量 CREDHUB_ENROLL_TOKEN")
    {
        m.log("远程首次登记需要 CREDHUB_ENROLL_TOKEN（ce_，在 credhub 页面生成后注入 env 并重启）；不再自动重试".into());
        return false;
    }
    true
}

fn set_snap(m: &Arc<Manager>, status: Status, tokens: Vec<(String, String)>, message: String) {
    let (changed, n, shown, why, status_str) = {
        let mut inner = m.inner.lock().unwrap();
        let changed = inner.snap.status != status
            || inner.snap.tokens != tokens
            || inner.snap.message != message;
        if changed {
            inner.snap = Snapshot {
                status,
                tokens: tokens.clone(),
                message: message.clone(),
            };
        }
        let snap = &inner.snap;
        let shown = snap
            .tokens
            .iter()
            .take(4)
            .map(|(l, t)| format!("{l}={}", mask(t)))
            .collect::<Vec<_>>()
            .join(",");
        (
            changed,
            snap.tokens.len(),
            shown,
            snap.message.clone(),
            snap.status.as_str(),
        )
    };
    if changed {
        let extra = if n > 4 {
            format!(",…共{n}张")
        } else {
            String::new()
        };
        let tok = if n > 0 {
            format!(" token×{n}=[{shown}{extra}]")
        } else {
            String::new()
        };
        let why = if why.is_empty() {
            String::new()
        } else {
            format!("（{why}）")
        };
        m.log(format!("凭证状态：{status_str}{tok}{why}"));
    }
}

/// 本地 watch 任务：常驻 `cred watch <app>`，「凭证变化」标记去抖后请求刷新；
/// 子进程退出按 WATCH_RESPAWN 重启（任务不退出——解锁/轮换全靠它报点）。
fn spawn_watch(m: &Arc<Manager>, r: &Resolved) {
    if r.mode != Mode::Local {
        return;
    }
    {
        let mut inner = m.inner.lock().unwrap();
        if inner.watch_spawned {
            return;
        }
        inner.watch_spawned = true;
    }
    let m = m.clone();
    let r = r.clone();
    tokio::spawn(async move {
        let mut shut_rx = m.shutdown.subscribe();
        // stop() 可能先于本任务被调度：已关停就绝不再拉子进程。
        if *shut_rx.borrow_and_update() {
            return;
        }
        loop {
            let mut child = match Command::new(&r.cmd.program)
                .args(&r.cmd.base_args)
                .args(["watch", r.app.as_str()])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    m.log(format!("watch 进程错误：spawn {}: {e}", r.cmd.program));
                    tokio::time::sleep(WATCH_RESPAWN).await;
                    continue;
                }
            };
            let stdout = child.stdout.take().expect("piped stdout");
            let mut reader = BufReader::new(stdout).lines();
            // stderr 必须有人排空（git-swimlanes 同款）：cred 的监听诊断全在这条
            // 管道里，无人读时堆满 ~64KB 内核缓冲会把 watch 卡死；打日志前打码。
            let stderr = child.stderr.take().expect("piped stderr");
            let m_err = m.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    m_err.log(format!("watch stderr：{}", redact_tokens(&l)));
                }
            });
            let mut deadline = Box::pin(tokio::time::sleep(r.debounce));
            let mut armed = false;
            'read: loop {
                tokio::select! {
                    _ = shut_rx.changed() => {
                        if *shut_rx.borrow() {
                            let _ = child.kill().await;
                            return;
                        }
                    }
                    line = reader.next_line() => match line {
                        Ok(Some(l)) if l.contains(CHANGE_MARKER) => {
                            armed = true;
                            deadline.as_mut().reset(tokio::time::Instant::now() + r.debounce);
                        }
                        Ok(Some(_)) => {}
                        _ => break 'read,
                    },
                    _ = &mut deadline, if armed => {
                        armed = false;
                        let _ = m.events.send(Event::Refresh).await;
                    },
                }
            }
            // 子进程结束：先冲掉已武装的去抖（变化不该因退出而丢），再退避重启。
            if armed {
                deadline.await;
                let _ = m.events.send(Event::Refresh).await;
            }
            m.log(format!(
                "watch 进程退出，{}ms 后重启",
                WATCH_RESPAWN.as_millis()
            ));
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        let _ = child.kill().await;
                        return;
                    }
                }
                _ = tokio::time::sleep(WATCH_RESPAWN) => {}
            }
        }
    });
}

/// 远程轮询任务：每 poll_interval 请求一次刷新；观察到 revoked（终态）即停。
fn spawn_poll(m: &Arc<Manager>, r: &Resolved) {
    if r.mode != Mode::Remote {
        return;
    }
    {
        let mut inner = m.inner.lock().unwrap();
        if inner.poll_spawned {
            return;
        }
        inner.poll_spawned = true;
    }
    let m = m.clone();
    let interval = r.poll_interval;
    tokio::spawn(async move {
        let mut shut_rx = m.shutdown.subscribe();
        // stop() 可能先于本任务被调度：已关停就不要再轮询。
        if *shut_rx.borrow_and_update() {
            return;
        }
        loop {
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(interval) => {
                    // 吊销是 credhub 终态（不可解锁）：停轮询；其余状态
                    // （active/locked/unavailable）继续——解锁/网络恢复即自愈。
                    if m.inner.lock().unwrap().snap.status == Status::Revoked {
                        return;
                    }
                    let _ = m.events.send(Event::Refresh).await;
                }
            }
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_label_family_charset() {
        assert!(valid_label("main"));
        assert!(valid_label("a"));
        assert!(valid_label("laptop-2"));
        assert!(valid_label("a.b_c-d"));
        assert!(!valid_label(""));
        assert!(!valid_label("-lead"));
        assert!(!valid_label("has space"));
        assert!(!valid_label("../escape"));
        assert!(!valid_label("a..b"));
        assert!(!valid_label(&"x".repeat(65)));
    }

    #[test]
    fn read_info_parses_the_real_shape() {
        let stdout = "app: swimlanes · 共 2 个凭证\n  [main] 状态=active(有效) token=ch_…vdoU 授权=2026-12-22T12:47:41.881Z 轮换=从未\n  [laptop-2] 状态=locked(已锁定,解锁后恢复) token=ch_…ab12 授权=… 轮换=…\n完整 token:cred read swimlanes [--label <l>]\n";
        let labels = parse_read_info(stdout);
        assert_eq!(labels.len(), 2);
        assert_eq!(labels[0].label, "main");
        assert!(labels[0].active);
        assert_eq!(labels[1].label, "laptop-2");
        assert_eq!(labels[1].status, Status::Locked);
    }

    #[test]
    fn read_info_rejects_hostile_labels() {
        let stdout = "app: x · 共 1 个凭证\n  [../evil] 状态=active(有效) token=ch_…zz\n";
        assert!(parse_read_info(stdout).is_empty());
    }

    #[test]
    fn failure_classification() {
        // cred CLI 的 stderr 带中文文案，但状态词本身是英文（STATUS_TEXT 形如
        // "locked(已锁定——credhub 页面可解锁)"），关键词判别靠它。
        assert_eq!(
            parse_cred_failure("「app/main」凭证状态:locked(已锁定——credhub 页面可解锁)").0,
            Status::Locked
        );
        assert_eq!(
            parse_cred_failure("「app/main」凭证状态:revoked(已吊销)").0,
            Status::Revoked
        );
        assert_eq!(parse_cred_failure("网络抖动").0, Status::Unavailable);
        let (s, msg) = aggregate_cred_failure(&[
            "a: locked(已锁定)".into(),
            "a: locked(已锁定)".into(),
            "b: 网络失败".into(),
        ]);
        assert_eq!(s, Status::Locked);
        assert_eq!(msg, "a: locked(已锁定); b: 网络失败");
        let (s, _) = aggregate_cred_failure(&["x: revoked".into(), "y: locked".into()]);
        assert_eq!(s, Status::Locked, "locked 优先于 revoked（可解锁自愈）");
        // 状态词必须从**完整**文本判定：截断恰好切掉 locked 也不能误判。
        let long_tail = "x".repeat(700);
        let (s, msg) = aggregate_cred_failure(&[format!("locked(已锁定) 后跟长文本 {long_tail}")]);
        assert_eq!(s, Status::Locked);
        assert!(msg.chars().count() < 700, "message 仍要截断");
    }

    #[test]
    fn redact_logs_mask_token_shaped_substrings() {
        let line = "监听错误 token=ch_Abc123Xyz456 继续重试";
        let out = redact_tokens(line);
        assert!(!out.contains("ch_Abc123Xyz456"));
        assert!(out.contains("ch_…"), "打码形态 {out}");
        assert!(out.contains("监听错误"), "其余文本保留");
        // 短得不像 token 的不动；无关行原样通过。
        assert_eq!(redact_tokens("ch_短"), "ch_短");
        assert_eq!(redact_tokens("watch 凭证变化"), "watch 凭证变化");
    }

    #[test]
    fn mode_resolution_matrix() {
        let url = Some("http://100.1.2.3:7395");
        assert_eq!(
            resolve_mode(false, url, None, ModeSel::Auto),
            Mode::Disabled
        );
        assert_eq!(
            resolve_mode(true, None, Some(0), ModeSel::Auto),
            Mode::Local
        );
        assert_eq!(
            resolve_mode(true, None, Some(2), ModeSel::Auto),
            Mode::Local
        );
        assert_eq!(
            resolve_mode(true, url, Some(1), ModeSel::Auto),
            Mode::Remote
        );
        assert_eq!(
            resolve_mode(true, None, Some(1), ModeSel::Auto),
            Mode::Disabled
        );
        assert_eq!(resolve_mode(true, None, None, ModeSel::Auto), Mode::Local);
        assert_eq!(resolve_mode(true, None, None, ModeSel::Local), Mode::Local);
        assert_eq!(
            resolve_mode(true, None, None, ModeSel::Remote),
            Mode::Remote
        );
        assert_eq!(
            resolve_mode(false, None, None, ModeSel::Remote),
            Mode::Disabled
        );
    }

    #[test]
    fn masking_never_shows_the_middle() {
        let t = "ch_abcdefghijklmnopqrstuvwxyz";
        let masked = mask(t);
        assert!(!masked.contains("middle"));
        assert!(masked.starts_with("ch_"));
        assert!(masked.ends_with("wxyz"));
        assert!(!masked.contains(&t[5..20]));
        assert_eq!(mask("short"), "sh…");
    }

    #[test]
    fn token_compare_is_byte_exact_and_length_blind() {
        assert!(token_ok("ch_abc", "ch_abc"));
        assert!(!token_ok("ch_abc", "ch_abd"));
        assert!(!token_ok("ch_abc", "ch_abc "));
        assert!(!token_ok("", "x"));
        assert!(!token_ok("x", ""));
    }
}

#[cfg(test)]
#[cfg(unix)]
mod subprocess_tests {
    use super::*;
    use std::time::Duration;

    /// A fake `cred` driven by files in a control directory, the way swimlanes'
    /// credcli tests work: every invocation appends its argv (and whether
    /// CREDHUB_APP_TOKEN was injected) to calls.log, then answers from
    /// read-info.out/.err/.code, read.out (or read.<label>.out), enroll.out,
    /// or streams watch.lines for `watch`.
    fn fake_cred(dir: &std::path::Path) -> std::path::PathBuf {
        let p = dir.join("cred");
        std::fs::write(
            &p,
            r#"#!/bin/sh
D="$(dirname "$0")"
printf '%s' "$*" >> "$D/calls.log"
if [ -n "$CREDHUB_APP_TOKEN" ]; then printf ' [app-token]' >> "$D/calls.log"; fi
printf '\n' >> "$D/calls.log"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--url" ]; then shift 2; continue; fi
  break
done
cmd="${1:-}"
case "$cmd" in
  read-info)
    [ -f "$D/read-info.err" ] && cat "$D/read-info.err" >&2
    [ -f "$D/read-info.out" ] && cat "$D/read-info.out"
    exit "$(cat "$D/read-info.code" 2>/dev/null || echo 0)"
    ;;
  read)
    out="$D/read.out"
    if [ "$3" = "--label" ] && [ -n "$4" ] && [ -f "$D/read.$4.out" ]; then out="$D/read.$4.out"; fi
    [ -f "$out" ] && cat "$out"
    exit "$(cat "$D/read.code" 2>/dev/null || echo 0)"
    ;;
  enroll)
    [ -f "$D/enroll.err" ] && cat "$D/enroll.err" >&2
    [ -f "$D/enroll.out" ] && cat "$D/enroll.out"
    exit "$(cat "$D/enroll.code" 2>/dev/null || echo 0)"
    ;;
  watch)
    while [ ! -f "$D/watch.stop" ]; do
      if [ -f "$D/watch.lines" ]; then
        cat "$D/watch.lines"
        : > "$D/watch.lines"
      fi
      sleep 0.05
    done
    exit 0
    ;;
  *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    struct Fixture {
        dir: tempfile::TempDir,
        mgr: Arc<Manager>,
        logs: Arc<Mutex<Vec<String>>>,
    }

    impl Fixture {
        fn ctl(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }
        fn write(&self, name: &str, contents: &str) {
            std::fs::write(self.ctl(name), contents).unwrap();
        }
        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.ctl("calls.log"))
                .map(|s| s.lines().map(str::to_string).collect())
                .unwrap_or_default()
        }
        /// The private state file (not part of the public API surface).
        fn persisted(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("state/credhub_tokens.json"))
                .unwrap_or_default()
        }
        fn status(&self) -> String {
            self.mgr.status_json()["status"]
                .as_str()
                .unwrap()
                .to_string()
        }
    }

    fn fixture(mode_sel: ModeSel, url: Option<&str>, extra: impl FnOnce(&mut BootCfg)) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let cred = fake_cred(dir.path());
        std::fs::create_dir(dir.path().join("state")).unwrap();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let mut cfg = BootCfg {
            cli_override: Some(cred.to_str().unwrap().to_string()),
            path_env: String::new(),
            app: "app".into(),
            mode_sel,
            url: url.map(str::to_string),
            poll_ms: 30_000,
            disable: false,
            explicit_token: None,
            app_token: None,
            enroll_token: None,
            data_dir: dir.path().join("state"),
            log_sink: Some(logs.clone()),
            enroll_retry: Duration::from_secs(60),
            poll_interval: Duration::from_millis(150),
            debounce: Duration::from_millis(50),
        };
        extra(&mut cfg);
        let mgr = Manager::boot(cfg);
        Fixture { dir, mgr, logs }
    }

    async fn until(timeout: Duration, f: impl Fn() -> bool) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        f()
    }

    fn read_info_out(labels: &[(&str, &str)]) -> String {
        let mut s = format!("app: app · 共 {} 个凭证\n", labels.len());
        for (l, st) in labels {
            s.push_str(&format!("  [{l}] 状态={st} token=ch_…xxxx 授权=… 轮换=…\n"));
        }
        s.push_str("完整 token:cred read app [--label <l>]\n");
        s
    }

    /// Local boot with no registration self-heals through enroll, exactly the
    /// swimlanes flow: read-info exit 2 → `cred enroll app` → token active.
    #[tokio::test]
    async fn local_boot_enrolls_then_accepts() {
        let f = fixture(ModeSel::Local, None, |_| {});
        f.write("read-info.code", "2");
        f.write("enroll.out", "ch_tok_main\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_main").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert_eq!(f.mgr.accepts("ch_tok_main").as_deref(), Some("main"));
        let st = f.mgr.status_json();
        assert_eq!(st["status"], "active");
        assert_eq!(st["credentials"], 1);
        assert_eq!(st["app"], "app");
        assert!(
            st.to_string().contains("read"),
            "status carries the fetch command: {st}"
        );
        assert!(!st.to_string().contains("ch_tok_main"), "token-free status");
        f.mgr.stop();
    }

    /// A watch marker line triggers a debounced refresh, and the refreshed
    /// union is live: the rotated token opens, the old one is gone.
    #[tokio::test]
    async fn watch_marker_rotates_the_accepted_set() {
        let f = fixture(ModeSel::Local, None, |_| {});
        f.write("read-info.out", &read_info_out(&[("main", "active(有效)")]));
        f.write("read.out", "ch_tok_v1\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_v1").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );

        // Rotate upstream: same label, new value. The watch marker must carry
        // the refresh within the (shortened) debounce.
        f.write("read.out", "ch_tok_v2\n");
        f.write("watch.lines", "[12:00:00] 凭证变化:\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_v2").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert!(
            f.mgr.accepts("ch_tok_v1").is_none(),
            "the rotated-out token must stop verifying without a restart"
        );
        f.mgr.stop();
    }

    /// Multi-credential union: two active labels both verify, and a label that
    /// goes locked drops out of the set on the next refresh.
    #[tokio::test]
    async fn the_union_spans_labels_and_locked_drops_out() {
        let f = fixture(ModeSel::Local, None, |_| {});
        f.write(
            "read-info.out",
            &read_info_out(&[("main", "active(有效)"), ("laptop", "active(有效)")]),
        );
        f.write("read.out", "ch_tok_main\n");
        f.write("read.laptop.out", "ch_tok_laptop\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_laptop").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert_eq!(f.mgr.accepts("ch_tok_main").as_deref(), Some("main"));
        assert_eq!(f.mgr.accepts("ch_tok_laptop").as_deref(), Some("laptop"));
        assert_eq!(f.mgr.status_json()["credentials"], 2);

        // Lock the laptop credential: next watch marker drains it.
        f.write(
            "read-info.out",
            &read_info_out(&[("main", "active(有效)"), ("laptop", "locked(已锁定)")]),
        );
        f.write("watch.lines", "[12:00:01] 凭证变化:\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_laptop").is_none()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert!(f.mgr.accepts("ch_tok_main").is_some());
        f.mgr.stop();
    }

    /// Remote mode: enroll once (with --url and the ce_ token), then poll for
    /// changes — never a second enroll (the ce_ is one-shot).
    #[tokio::test]
    async fn remote_enrolls_once_then_polls_without_replay() {
        let f = fixture(ModeSel::Remote, Some("http://100.1.2.3:7395"), |cfg| {
            cfg.enroll_token = Some("ce_oneshot".into());
        });
        f.write("enroll.out", "ch_tok_r1\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_r1").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );

        // Rotation arrives via polling (no watch in remote mode).
        f.write("read-info.out", &read_info_out(&[("main", "active(有效)")]));
        f.write("read.out", "ch_tok_r2\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_r2").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );

        let calls = f.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("--url http://100.1.2.3:7395 enroll app")),
            "remote enroll carries --url: {calls:?}"
        );
        assert!(
            calls.iter().any(
                |c| c.starts_with("--url http://100.1.2.3:7395 read-info app")
                    && c.contains("[app-token]")
            ),
            "remote fetches inject CREDHUB_APP_TOKEN via env: {calls:?}"
        );
        assert_eq!(
            calls.iter().filter(|c| c.contains(" enroll app")).count(),
            1,
            "enroll must never replay after success: {calls:?}"
        );
        // The live (rotated) token was persisted for the next boot.
        assert!(
            f.persisted().contains("ch_tok_r2"),
            "state: {}",
            f.persisted()
        );
        f.mgr.stop();
    }

    /// A restart with persisted tokens goes straight to read — the one-shot
    /// enroll token is never replayed, and a dead ce_ cannot brick the boot.
    #[tokio::test]
    async fn remote_restart_reads_and_never_enrolls() {
        let f = fixture(ModeSel::Remote, Some("http://100.1.2.3:7395"), |cfg| {
            cfg.app_token = Some("ch_tok_kept".into());
        });
        f.write("read-info.out", &read_info_out(&[("main", "active(有效)")]));
        f.write("read.out", "ch_tok_kept\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_kept").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        let calls = f.calls();
        assert!(
            !calls.iter().any(|c| c.contains(" enroll ")),
            "restart must not enroll: {calls:?}"
        );
        f.mgr.stop();
    }

    /// All credentials terminal (revoked): the known set collapses to empty
    /// AND the persisted state is emptied — a restart then re-enrolls instead
    /// of forever refreshing with a dead token.
    #[tokio::test]
    async fn remote_all_revoked_empties_the_persisted_state() {
        let f = fixture(ModeSel::Remote, Some("http://100.1.2.3:7395"), |cfg| {
            cfg.app_token = Some("ch_tok_dead".into());
        });
        f.write("read-info.err", "「app/main」凭证状态:revoked(已吊销)");
        f.write("read-info.code", "2");
        assert!(
            until(Duration::from_secs(5), || f.status() == "revoked").await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert!(f.mgr.accepts("ch_tok_dead").is_none());
        let persisted = f.persisted();
        assert!(
            persisted.contains(r#""tokens": {}"#) && persisted.contains(r#""primary": null"#),
            "state must be emptied for the next boot: {persisted}"
        );
        f.mgr.stop();
    }

    /// Auto mode: a broken local share (read-info exit 1) with no remote URL
    /// lands in disabled, with the reason surfaced to /auth/status.
    #[tokio::test]
    async fn auto_mode_local_failure_without_url_disables() {
        let f = fixture(ModeSel::Auto, None, |_| {});
        f.write("read-info.err", "共享目录钥匙不可读");
        f.write("read-info.code", "1");
        assert!(
            until(Duration::from_secs(5), || f.status() == "disabled").await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        let st = f.mgr.status_json();
        assert_eq!(st["tokenSource"], "none");
        assert!(st["message"].as_str().unwrap().contains("URL"), "{}", st);
        f.mgr.stop();
    }

    /// Auto mode with a URL fails over to remote on exit 1.
    #[tokio::test]
    async fn auto_mode_local_failure_with_url_goes_remote() {
        let f = fixture(ModeSel::Auto, Some("http://100.1.2.3:7395"), |cfg| {
            cfg.enroll_token = Some("ce_x".into());
        });
        f.write("read-info.err", "共享目录钥匙不可读");
        f.write("read-info.code", "1");
        f.write("enroll.out", "ch_tok_failover\n");
        assert!(
            until(Duration::from_secs(5), || {
                f.mgr.accepts("ch_tok_failover").is_some()
            })
            .await,
            "logs: {:?}",
            f.logs.lock().unwrap()
        );
        assert!(
            f.calls()
                .iter()
                .any(|c| c.contains("--url http://100.1.2.3:7395 enroll app")),
            "calls: {:?}",
            f.calls()
        );
        f.mgr.stop();
    }
}
