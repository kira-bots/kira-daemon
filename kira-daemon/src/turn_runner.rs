//! Hybrid VPS Daemon Turn Execution Engine (`turn.start` / `turn.poll` / `turn.cancel` / `turn.bridge_result`).
//!
//! Executes agent turns (LLM streaming, multi-step tool loops, daemon browser/CDP, hosted MCP,
//! workspace shell execution, and phone-local tool bridging) directly on `kira-daemon` so turns
//! survive phone lock, backgrounding, signal loss, or app termination — then emit exactly ONE
//! closed-app `kira-push-v1` notification and persist cursor-based delta sync rows cleanly.

use crate::browser_hook::DaemonBrowserHandler;
use crate::crypto::{now_unix_millis, now_unix_secs, DaemonVault};
use crate::db::{ChatSyncEventRow, DaemonDb, DaemonTurnRow};
use crate::mcp_supervisor::McpSupervisor;
use crate::scheduler::{DaemonPushEvent, RoutineScheduler};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::info;

pub const LLM_PROVIDER_GRANT_SCOPE: &str = "llm_provider";
const MAX_DELTAS_PER_TURN: usize = 512;
const PHONE_BRIDGE_TIMEOUT_SECS: u64 = 10;
const EMPTY_RESPONSE_RETRY_DELAYS_MS: &[u64] = &[1_000, 2_500];
const MAX_TURN_WALL_CLOCK_MS: i64 = 15 * 60 * 1000;
const MAX_MARATHON_WALL_CLOCK_MS: i64 = 30 * 60 * 1000;
const HARD_MAX_TURN_STEPS: usize = 200;
const DEFAULT_MAX_TURN_STEPS: usize = 64;
const TERMINAL_TURN_TTL_MS: i64 = 5 * 60 * 1000;
const MAX_CACHED_TURNS: usize = 256;
const MAX_SSE_LINE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_ANTHROPIC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_EXEC_STDOUT_BYTES: u64 = 64 * 1024;
const MAX_EXEC_STDERR_BYTES: u64 = 32 * 1024;
const DAEMON_EXEC_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "TZ",
];

async fn read_response_text_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    truncate_on_limit: bool,
) -> Result<String, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("response stream read failed: {e}"))?
    {
        let remaining = max_bytes.saturating_sub(buf.len());
        if chunk.len() > remaining {
            if truncate_on_limit {
                buf.extend_from_slice(&chunk[..remaining]);
                break;
            } else {
                return Err(format!("response exceeded {max_bytes} byte limit"));
            }
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Bounded byte-level SSE line splitter that decodes UTF-8 only on complete `\n`-delimited lines,
/// preventing multi-byte UTF-8 characters (Arabic/CJK/emoji) split across HTTP chunk boundaries
/// from being corrupted into U+FFFD replacement characters.
struct SseLineBuffer {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl SseLineBuffer {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            max_bytes,
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<String>, String> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_bytes {
            return Err(format!(
                "SSE line buffer exceeded {} byte limit",
                self.max_bytes
            ));
        }
        self.buf.extend_from_slice(chunk);
        let mut lines = Vec::new();
        let mut start = 0usize;
        while let Some(rel_nl) = self.buf[start..].iter().position(|&b| b == b'\n') {
            let nl = start + rel_nl;
            let line = String::from_utf8_lossy(&self.buf[start..nl])
                .trim()
                .to_string();
            lines.push(line);
            start = nl + 1;
        }
        if start > 0 {
            self.buf.drain(..start);
        }
        Ok(lines)
    }

    fn flush_remaining(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        let line = String::from_utf8_lossy(&self.buf).trim().to_string();
        self.buf.clear();
        if line.is_empty() {
            None
        } else {
            Some(line)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnStartRequest {
    pub turn_id: String,
    pub space_id: String,
    pub chat_id: String,
    #[serde(default)]
    pub trigger_msg_id: Option<String>,
    pub assistant_msg_id: String,
    #[serde(default)]
    pub chat_title: Option<String>,
    /// `"gemini"` | `"openai_chat_compat"` | `"openai_responses"` | `"anthropic_messages"`
    pub dialect: String,
    pub base_url: String,
    pub model_id: String,
    #[serde(default)]
    pub provider_label: Option<String>,
    /// Lookup key (`providerOrServer`) in `DaemonVault` under scope `llm_provider`.
    pub provider_key: String,
    #[serde(default)]
    pub system_prompt: String,
    #[serde(default)]
    pub messages: Vec<TurnInputMessage>,
    #[serde(default)]
    pub tools: Vec<TurnToolSpec>,
    /// Deferred extended tool catalog kept in daemon RAM for `kira_tools_search` / `kira_tool_call`
    /// without bloating or mutating the provider `tools` prefix.
    #[serde(default)]
    pub extended_tools: Vec<TurnToolSpec>,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    /// True when the user tapped "Continue until finished" (raises step/wall-clock ceilings &
    /// repeat-error recovery tolerance so long multi-step tasks finish without spurious pauses).
    #[serde(default)]
    pub marathon: bool,
    #[serde(default)]
    pub thinking_effort: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    /// `"every_turn"` | `"longer_than_n"` | `"approvals_errors_only"`
    #[serde(default = "default_notify_policy")]
    pub notify_policy: String,
    #[serde(default = "default_notify_threshold_secs")]
    pub notify_threshold_secs: i64,
    #[serde(default = "default_true")]
    pub phone_connected: bool,
    /// Browser autonomy policy: `"full"` | `"ask"` (default) | `"readonly"`.
    #[serde(default = "default_browser_autonomy")]
    pub browser_autonomy: String,
    /// Optional structured approval policy (`{ browser?: "full"|"ask"|"readonly", exec?: ..., scriptRun?: ..., scriptPatch?: ..., webhook?: ... }`).
    #[serde(default)]
    pub approval_policy: Option<Value>,
    /// Optional client-side creation timestamp (ms) kept separate from authoritative daemon `startedAt`.
    #[serde(default)]
    pub client_created_at_ms: Option<i64>,
    /// True when launched 24/7 headlessly by a routine or inbound webhook trigger with no phone attached.
    #[serde(default)]
    pub headless: bool,
    /// P0-2: True when the turn starts with untrusted external trigger/event content (forces taint from step 0).
    #[serde(default)]
    pub initial_tainted: bool,
    /// Current recursive thread-spawn depth (0 for top-level turns).
    #[serde(default)]
    pub spawn_depth: u32,
    /// Maximum allowed recursive thread-spawn depth for guardrails.
    #[serde(default = "default_max_spawn_depth")]
    pub max_thread_spawn_depth: u32,
    /// Optional per-routine tool allowlist (empty = all declared `tools` allowed).
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Optional routine id when launched from a daemon routine / trigger.
    #[serde(default)]
    pub routine_id: Option<String>,
}

fn default_max_spawn_depth() -> u32 {
    2
}

fn default_browser_autonomy() -> String {
    "ask".to_string()
}

impl TurnStartRequest {
    fn policy_str(&self, keys: &[&str]) -> Option<&str> {
        let p = self.approval_policy.as_ref()?;
        for k in keys {
            if let Some(s) = p.get(*k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s);
            }
        }
        None
    }

    pub fn effective_browser_autonomy(&self) -> &'static str {
        let raw = self
            .policy_str(&["browser", "browserCommitPolicy", "browser_commit_policy"])
            .unwrap_or(self.browser_autonomy.as_str())
            .trim();
        if raw.eq_ignore_ascii_case("full") {
            "full"
        } else if raw.eq_ignore_ascii_case("readonly") || raw.eq_ignore_ascii_case("read_only") {
            "readonly"
        } else {
            "ask"
        }
    }

    pub fn effective_exec_policy(&self) -> &'static str {
        match self.policy_str(&["exec", "execPolicy", "exec_policy", "workspace_exec"]) {
            Some(v) if v.eq_ignore_ascii_case("full") || v.eq_ignore_ascii_case("auto") => "full",
            Some(v) if v.eq_ignore_ascii_case("readonly") || v.eq_ignore_ascii_case("read_only") => "readonly",
            _ => "ask",
        }
    }

    pub fn effective_script_run_policy(&self) -> &'static str {
        match self.policy_str(&["scriptRun", "scriptRunPolicy", "script_run_policy", "script_run"]) {
            Some(v) if v.eq_ignore_ascii_case("full") || v.eq_ignore_ascii_case("auto") => "full",
            Some(v) if v.eq_ignore_ascii_case("readonly") || v.eq_ignore_ascii_case("read_only") => "readonly",
            _ => "ask",
        }
    }

    pub fn effective_script_patch_policy(&self) -> &'static str {
        match self.policy_str(&["scriptPatch", "scriptPatchPolicy", "script_patch_policy", "script_patch"]) {
            Some(v) if v.eq_ignore_ascii_case("full") || v.eq_ignore_ascii_case("auto") => "full",
            Some(v) if v.eq_ignore_ascii_case("readonly") || v.eq_ignore_ascii_case("read_only") => "readonly",
            _ => "ask",
        }
    }

    pub fn effective_webhook_policy(&self) -> &'static str {
        match self.policy_str(&["webhook", "webhookPolicy", "webhook_policy"]) {
            Some(v) if v.eq_ignore_ascii_case("full") || v.eq_ignore_ascii_case("auto") => "full",
            Some(v) if v.eq_ignore_ascii_case("readonly") || v.eq_ignore_ascii_case("read_only") => "readonly",
            _ => "ask",
        }
    }

    pub fn is_routine_autonomy(&self) -> bool {
        self.headless
            || self
                .approval_policy
                .as_ref()
                .and_then(|p| p.get("routineAutonomy").and_then(Value::as_bool))
                .unwrap_or(false)
    }
}

fn default_max_steps() -> usize {
    DEFAULT_MAX_TURN_STEPS
}
fn default_notify_policy() -> String {
    "every_turn".to_string()
}
fn default_notify_threshold_secs() -> i64 {
    15
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnInputMessage {
    pub role: String, // "user" | "assistant"
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnToolSpec {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnDeltaItem {
    pub seq: u64,
    /// `"text"` | `"thinking"` | `"tool_start"` | `"tool_end"` | `"phone_tool_request"` | `"completed"` | `"failed"`
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_failure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tainted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_closed: Option<bool>,
}

impl TurnDeltaItem {
    fn new(kind: impl Into<String>) -> Self {
        Self {
            seq: 0,
            kind: kind.into(),
            text: None,
            tool_name: None,
            call_id: None,
            args_json: None,
            ok: None,
            partial_failure: None,
            tainted: None,
            summary: None,
            duration_ms: None,
            browser_url: None,
            browser_title: None,
            browser_closed: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TurnUsageDto {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct PhoneBridgeResult {
    pub result_json: String,
    pub is_error: bool,
}

struct ActivePollerGuard(Arc<AtomicUsize>);

impl ActivePollerGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for ActivePollerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct LiveTurnState {
    chat_id: String,
    space_id: String,
    status: String,
    model_id: String,
    current_tool: Option<String>,
    pending_approval_id: Option<String>,
    pending_approval_rxs: HashMap<String, (String, oneshot::Receiver<(bool, String)>)>,
    approval_waiters: HashMap<String, oneshot::Sender<(bool, String)>>,
    reply_text: String,
    thinking_text: String,
    error_text: Option<String>,
    paused_reason: Option<String>,
    can_continue: bool,
    usage: TurnUsageDto,
    steps: u32,
    started_at: i64,
    finished_at: Option<i64>,
    last_phone_poll_at: i64,
    active_pollers: Arc<AtomicUsize>,
    tainted: bool,
    taint_sources: Vec<String>,
    session_allowed_kinds: HashSet<String>,
    session_full_autonomy: bool,
    bridge_timed_out: bool,
    next_delta_seq: u64,
    deltas: Vec<TurnDeltaItem>,
    tool_events: Vec<Value>,
    pending_bridge: HashMap<String, oneshot::Sender<PhoneBridgeResult>>,
    seq_tx: watch::Sender<u64>,
    handle: Option<JoinHandle<()>>,
}

impl LiveTurnState {
    fn push_delta(&mut self, mut item: TurnDeltaItem) {
        self.next_delta_seq += 1;
        item.seq = self.next_delta_seq;
        self.deltas.push(item);
        if self.deltas.len() > MAX_DELTAS_PER_TURN {
            let excess = self.deltas.len() - MAX_DELTAS_PER_TURN;
            self.deltas.drain(0..excess);
        }
        let _ = self.seq_tx.send(self.next_delta_seq);
    }
}

pub struct TurnRunner {
    db: DaemonDb,
    vault: Arc<DaemonVault>,
    mcp: Arc<McpSupervisor>,
    scheduler: Arc<RoutineScheduler>,
    browser: Arc<dyn DaemonBrowserHandler>,
    data_dir: std::path::PathBuf,
    started_at_secs: i64,
    http: reqwest::Client,
    turns: Arc<RwLock<HashMap<String, Arc<Mutex<LiveTurnState>>>>>,
    /// Chat-scoped temporary approvals: `chat_id -> (full_session, allowed_kinds, expires_at_ms)` (P1-1: 30-min TTL).
    session_chat_policies: Arc<RwLock<HashMap<String, (bool, HashSet<String>, i64)>>>,
    browser_idempotency: Arc<Mutex<HashMap<String, (i64, Value)>>>,
    loopback_ctx: std::sync::OnceLock<(u16, String)>,
}

impl TurnRunner {
    pub fn new(
        db: DaemonDb,
        vault: Arc<DaemonVault>,
        mcp: Arc<McpSupervisor>,
        scheduler: Arc<RoutineScheduler>,
        browser: Arc<dyn DaemonBrowserHandler>,
    ) -> Arc<Self> {
        Self::new_with_data_dir(db, vault, mcp, scheduler, browser, std::env::temp_dir())
    }

    pub fn new_with_data_dir(
        db: DaemonDb,
        vault: Arc<DaemonVault>,
        mcp: Arc<McpSupervisor>,
        scheduler: Arc<RoutineScheduler>,
        browser: Arc<dyn DaemonBrowserHandler>,
        data_dir: std::path::PathBuf,
    ) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(180))
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("kira-daemon-turn-runner/0.2")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            db,
            vault,
            mcp,
            scheduler,
            browser,
            data_dir,
            started_at_secs: now_unix_secs(),
            http,
            turns: Arc::new(RwLock::new(HashMap::new())),
            session_chat_policies: Arc::new(RwLock::new(HashMap::new())),
            browser_idempotency: Arc::new(Mutex::new(HashMap::new())),
            loopback_ctx: std::sync::OnceLock::new(),
        })
    }

    pub fn set_loopback_context(&self, bind_port: u16, token: String) {
        let _ = self.loopback_ctx.set((bind_port, token));
    }

    /// Grants session-scoped auto-approval for a turn or chat (used by the 1-tap
    /// "Always allow for this session/chat" quick-escalation button on approval cards).
    /// P1-1: Expires automatically after 30 minutes and never overrides workspace `readonly` restrictions.
    pub async fn grant_session_allow(
        &self,
        turn_id: Option<&str>,
        chat_id: Option<&str>,
        effect_kind: Option<&str>,
        full_session: bool,
    ) {
        let now_ms = now_unix_millis();
        let expires_at = now_ms + 30 * 60 * 1000;
        if let Some(cid) = chat_id.map(str::trim).filter(|s| !s.is_empty()) {
            let mut map = self.session_chat_policies.write().await;
            // P1-1: Drop expired session grants first so previously expired kinds are never silently refreshed!
            if let Some(existing) = map.get(cid) {
                if existing.2 <= now_ms {
                    map.remove(cid);
                }
            }
            let entry = map
                .entry(cid.to_string())
                .or_insert_with(|| (false, HashSet::new(), expires_at));
            if full_session {
                entry.0 = true;
            }
            if let Some(k) = effect_kind.map(str::trim).filter(|s| !s.is_empty()) {
                entry.1.insert(k.to_string());
            }
            entry.2 = expires_at;
        }
        let snapshot: Vec<(String, Arc<Mutex<LiveTurnState>>)> = {
            let map = self.turns.read().await;
            map.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect()
        };
        for (tid, arc) in snapshot {
            let mut st = arc.lock().await;
            let matches_turn = turn_id.map(|w| w == tid).unwrap_or(false);
            let matches_chat = chat_id.map(|w| w == st.chat_id).unwrap_or(false);
            if matches_turn || matches_chat {
                if full_session {
                    st.session_full_autonomy = true;
                }
                if let Some(k) = effect_kind.map(str::trim).filter(|s| !s.is_empty()) {
                    st.session_allowed_kinds.insert(k.to_string());
                }
            }
        }
    }

    /// Resolves whether a risky action should auto-execute (`"allow"`), prompt HITL (`"ask"`),
    /// or be denied (`"deny"`), returning `(decision, approval_source)`.
    /// P0-2 / P1-1 / P1-3: Enforces restrictive workspace `readonly` policy FIRST before any
    /// session grant or request-level policy, and consistently prompts when category policy is `ask`.
    async fn resolve_action_policy(
        &self,
        req: &TurnStartRequest,
        live: &Arc<Mutex<LiveTurnState>>,
        policy_slot: &str,
        effect_kind: &str,
        is_tainted: bool,
    ) -> (&'static str, &'static str) {
        let persisted = crate::autonomy::load_autonomy_config(&self.db).await;
        let persisted_slot = match policy_slot {
            "exec" => persisted.exec_policy.as_str(),
            "script_run" => persisted.script_run_policy.as_str(),
            "script_patch" => persisted.script_patch_policy.as_str(),
            "browser" => persisted.browser_commit_policy.as_str(),
            "webhook" => persisted.webhook_policy.as_str(),
            _ => "ask",
        };
        let req_slot = match policy_slot {
            "exec" => req.policy_str(&["exec", "execPolicy", "exec_policy", "workspace_exec"]).map(|_| req.effective_exec_policy()),
            "script_run" => req.policy_str(&["scriptRun", "scriptRunPolicy", "script_run_policy", "script_run"]).map(|_| req.effective_script_run_policy()),
            "script_patch" => req.policy_str(&["scriptPatch", "scriptPatchPolicy", "script_patch_policy", "script_patch"]).map(|_| req.effective_script_patch_policy()),
            "browser" => if req.approval_policy.is_some() || !req.browser_autonomy.eq_ignore_ascii_case("ask") {
                Some(req.effective_browser_autonomy())
            } else {
                None
            },
            "webhook" => req.policy_str(&["webhook", "webhookPolicy", "webhook_policy"]).map(|_| req.effective_webhook_policy()),
            _ => None,
        };

        // 1. P0-2 / P1-1: Restrictive `readonly` (persisted workspace OR request-level) ALWAYS wins first,
        // unconditionally — even when master `full_autonomy` is enabled!
        if persisted_slot == "readonly"
            || req_slot == Some("readonly")
            || (req.headless && persisted.routine_agent_policy == "readonly")
        {
            return ("deny", "policy_readonly");
        }

        // 2. Live turn / chat session-scoped allowlist ("Always allow for this session/chat") with 30-min expiry.
        let (sess_full, sess_kind) = {
            let st = live.lock().await;
            (st.session_full_autonomy, st.session_allowed_kinds.contains(effect_kind))
        };
        if sess_full || sess_kind {
            return ("allow", "session_allow");
        }
        {
            let now_ms = now_unix_millis();
            let map = self.session_chat_policies.read().await;
            if let Some((chat_full, chat_kinds, exp)) = map.get(&req.chat_id) {
                if *exp > now_ms && (*chat_full || chat_kinds.contains(effect_kind)) {
                    return ("allow", "session_allow");
                }
            }
        }

        // 3. Persisted workspace master Full Autonomy override.
        if persisted.full_autonomy {
            return ("allow", "policy_full_autonomy");
        }

        // 4. Persisted category policy vs request policy (request cannot escalate above workspace `ask` on headless turns).
        let effective = if req.headless {
            if persisted_slot == "full" || (req.is_routine_autonomy() && persisted.routine_agent_policy == "full" && req_slot == Some("full")) {
                "full"
            } else {
                "ask"
            }
        } else {
            match (persisted_slot, req_slot) {
                ("full", Some("ask")) => "ask",
                ("full", _) => "full",
                (_, Some("full")) => "full",
                _ => "ask",
            }
        };

        if effective == "full" {
            let source = if req.is_routine_autonomy() {
                "routine_autonomy"
            } else {
                "policy_full_autonomy"
            };
            return ("allow", source);
        }
        // P1-3: Under explicit `ask` policy, prompt HITL consistently for exec/browser/webhook/script mutations;
        // tainted turns always require explicit approval when not in full/session allow mode.
        let _ = is_tainted;
        ("ask", "user_manual")
    }

    async fn record_auto_effect_completed(
        &self,
        req: &TurnStartRequest,
        kind: &str,
        target: &str,
        ok: bool,
        duration_ms: i64,
        approval_source: &str,
        error: Option<String>,
    ) {
        let effect_id = format!("eff_auto_{:x}_{}", now_unix_millis(), crate::crypto::random_hex(3));
        let _ = self
            .db
            .append_event(
                "effect.completed".to_string(),
                Some(effect_id.clone()),
                Some(req.chat_id.clone()),
                json!({
                    "effectId": effect_id,
                    "kind": kind,
                    "target": crate::server::redact_forensic_text(target).chars().take(4_096).collect::<String>(),
                    "status": if ok { "succeeded" } else { "failed" },
                    "error": error,
                    "chatId": req.chat_id,
                    "spaceId": req.space_id,
                    "turnId": req.turn_id,
                    "durationMs": duration_ms.max(0),
                    "approval_source": approval_source,
                })
                .to_string(),
            )
            .await;
    }

    /// Returns compact live summaries of all currently running or awaiting-approval daemon turns
    /// so `host.status` and mobile `ChatsDirectoryScreen` can render live `Running…` pills.
    pub async fn active_turn_summaries(&self) -> Vec<Value> {
        let snapshot: Vec<(String, Arc<Mutex<LiveTurnState>>)> = {
            let map = self.turns.read().await;
            map.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect()
        };
        let mut out = Vec::new();
        for (turn_id, arc) in snapshot {
            let st = arc.lock().await;
            if st.status == "running" || st.status == "awaiting_approval" {
                out.push(json!({
                    "turnId": turn_id,
                    "chatId": st.chat_id,
                    "spaceId": st.space_id,
                    "modelId": st.model_id,
                    "status": st.status,
                    "currentTool": st.current_tool,
                    "pendingApprovalId": st.pending_approval_id,
                    "steps": st.steps,
                    "startedAt": st.started_at,
                }));
            }
        }
        out
    }

    /// Delivers a human approval/denial decision to any TurnRunner turn suspended on `effect_id`,
    /// waking it immediately so it auto-resumes without waiting for a manual user follow-up.
    pub async fn notify_approval_decision(
        &self,
        effect_id: &str,
        approved: bool,
        result_json: String,
    ) -> bool {
        let snapshot: Vec<Arc<Mutex<LiveTurnState>>> = {
            let map = self.turns.read().await;
            map.values().cloned().collect()
        };
        for arc in snapshot {
            let tx = {
                let mut st = arc.lock().await;
                st.approval_waiters.remove(effect_id)
            };
            if let Some(sender) = tx {
                let _ = sender.send((approved, result_json));
                return true;
            }
        }
        false
    }

    /// Marks any orphaned `status = 'running'` rows left over from a prior crash/restart as `'failed'`.
    pub async fn fail_orphaned_running_turns(&self) -> Result<usize, crate::db::DbError> {
        self.db.fail_orphaned_running_turns().await
    }

    /// Evicts terminal turns past TTL (or oldest terminal turns above `MAX_CACHED_TURNS`);
    /// evicted completed turns remain readable via SQLite fallback in `poll_turn`.
    async fn evict_stale_turns(&self, now_ms: i64) {
        let snapshot: Vec<(String, Arc<Mutex<LiveTurnState>>)> = {
            let map = self.turns.read().await;
            map.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect()
        };
        let mut to_remove = Vec::new();
        let mut terminal_ages: Vec<(String, i64)> = Vec::new();
        // Evict only truly terminal turns (never running or awaiting_approval).
        for (id, arc) in snapshot {
            let st = arc.lock().await;
            if st.status != "running" && st.status != "awaiting_approval" {
                let fin = st.finished_at.unwrap_or(st.started_at);
                if now_ms.saturating_sub(fin) >= TERMINAL_TURN_TTL_MS {
                    to_remove.push(id);
                } else {
                    terminal_ages.push((id, fin));
                }
            }
        }
        let mut map = self.turns.write().await;
        for id in to_remove {
            map.remove(&id);
        }
        if map.len() > MAX_CACHED_TURNS {
            terminal_ages.sort_by_key(|(_, fin)| *fin);
            let excess = map.len() - MAX_CACHED_TURNS;
            for (id, _) in terminal_ages.into_iter().take(excess) {
                map.remove(&id);
            }
        }
    }

    pub async fn start_turn(
        self: &Arc<Self>,
        req: TurnStartRequest,
    ) -> Result<Value, (axum::http::StatusCode, &'static str, String)> {
        if req.turn_id.trim().is_empty() || req.chat_id.trim().is_empty() || req.model_id.trim().is_empty() {
            return Err((
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_request",
                "turnId, chatId, and modelId are required".into(),
            ));
        }

        let now = now_unix_millis();
        self.evict_stale_turns(now).await;

        // Idempotency guard (Opus Item 22): re-sending an already-finished `turn_id` returns
        // its stored terminal state instead of re-executing side effects.
        if let Ok(Some(existing_row)) = self.db.get_daemon_turn(req.turn_id.clone()).await {
            if existing_row.status != "running" && existing_row.status != "awaiting_approval" {
                return Ok(json!({
                    "turnId": existing_row.turn_id,
                    "status": existing_row.status,
                    "startedAt": existing_row.started_at,
                    "deduplicated": true,
                }));
            }
        }

        // Validate base_url (HTTPS + SSRF check unless explicitly localhost/Ollama or test harness)
        // and retain the DNS-pinned `(host, SocketAddr)` for a per-turn pinned HTTP client.
        let allow_localhost = req.provider_key.trim().is_empty()
            || req.provider_key.trim().eq_ignore_ascii_case("local_none")
            || cfg!(test);
        let url_to_check = if req.dialect.trim().eq_ignore_ascii_case("gemini") {
            normalize_gemini_base_url(&req.base_url)
        } else {
            req.base_url.clone()
        };
        let (_parsed_base, pinned_host) =
            crate::scheduler::resolve_and_validate_llm_base_url(&url_to_check, allow_localhost)
                .await
                .map_err(|msg| (axum::http::StatusCode::BAD_REQUEST, "invalid_base_url", msg))?;
        let turn_http = if let Some((host, addr)) = pinned_host {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(180))
                .connect_timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("kira-daemon-turn-runner/0.2")
                .resolve(&host, addr)
                .build()
                .map_err(|e| {
                    (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        "http_client_error",
                        format!("failed to build pinned LLM HTTP client: {e}"),
                    )
                })?
        } else {
            self.http.clone()
        };

        // Resolve encrypted LLM API key from DaemonVault (local-none allowed for Ollama/local endpoints).
        let api_key = self.resolve_provider_api_key(&req.provider_key).await?;

        let turn_id = req.turn_id.clone();

        let (seq_tx, _seq_rx) = watch::channel(0u64);
        let state_arc = Arc::new(Mutex::new(LiveTurnState {
            chat_id: req.chat_id.clone(),
            space_id: req.space_id.clone(),
            status: "running".to_string(),
            model_id: req.model_id.clone(),
            current_tool: None,
            pending_approval_id: None,
            pending_approval_rxs: HashMap::new(),
            approval_waiters: HashMap::new(),
            reply_text: String::new(),
            thinking_text: String::new(),
            error_text: None,
            paused_reason: None,
            can_continue: false,
            usage: TurnUsageDto::default(),
            steps: 1,
            started_at: now,
            finished_at: None,
            last_phone_poll_at: if req.phone_connected { now } else { 0 },
            active_pollers: Arc::new(AtomicUsize::new(0)),
            tainted: req.initial_tainted,
            taint_sources: if req.initial_tainted { vec!["untrusted_trigger".to_string()] } else { Vec::new() },
            session_allowed_kinds: HashSet::new(),
            session_full_autonomy: false,
            bridge_timed_out: false,
            next_delta_seq: 0,
            deltas: Vec::new(),
            tool_events: Vec::new(),
            pending_bridge: HashMap::new(),
            seq_tx,
            handle: None,
        }));

        // Atomically reject duplicate active turn_id (running OR awaiting_approval, P1-21) OR overlapping active turn on the same chat_id (P1-2)
        // AND hold the brand-new turn's lock until its JoinHandle is installed so concurrent `cancel_turn`
        // can never observe `handle: None`.
        let mut new_state_guard = state_arc.lock().await;
        {
            let mut map = self.turns.write().await;
            if let Some(existing) = map.get(&turn_id) {
                let st_status = existing.lock().await.status.clone();
                if st_status == "running" || st_status == "awaiting_approval" {
                    return Err((
                        axum::http::StatusCode::CONFLICT,
                        "turn_already_running",
                        format!("turnId '{}' is already active ({st_status})", req.turn_id),
                    ));
                }
            }
            for (other_tid, other_arc) in map.iter() {
                if other_tid == &turn_id {
                    continue;
                }
                let st = other_arc.lock().await;
                if st.chat_id == req.chat_id
                    && (st.status == "running" || st.status == "awaiting_approval")
                {
                    return Err((
                        axum::http::StatusCode::CONFLICT,
                        "chat_turn_already_running",
                        format!(
                            "chat '{}' already has active turn '{}' ({})",
                            req.chat_id, other_tid, st.status
                        ),
                    ));
                }
            }
            map.insert(turn_id.clone(), Arc::clone(&state_arc));
        }

        // Persist initial turn row + user trigger message if non-ephemeral.
        let initial_row = DaemonTurnRow {
            turn_id: turn_id.clone(),
            space_id: req.space_id.clone(),
            chat_id: req.chat_id.clone(),
            trigger_msg_id: req.trigger_msg_id.clone(),
            assistant_msg_id: req.assistant_msg_id.clone(),
            status: "running".to_string(),
            model_id: req.model_id.clone(),
            dialect: req.dialect.clone(),
            started_at: now,
            finished_at: None,
            reply_text: String::new(),
            thinking_text: String::new(),
            tool_events_json: "[]".to_string(),
            error_text: None,
            ephemeral: req.ephemeral,
            notify_policy: req.notify_policy.clone(),
            notify_threshold_secs: req.notify_threshold_secs,
            usage_json: "{}".to_string(),
            steps: 1,
            paused_reason: None,
            can_continue: false,
        };
        let _ = self.db.upsert_daemon_turn(initial_row).await;

        let runner = Arc::clone(self);
        let state_for_task = Arc::clone(&state_arc);
        let req_for_task = req.clone();
        let handle = tokio::spawn(async move {
            runner
                .execute_turn_task(req_for_task, api_key, turn_http, state_for_task)
                .await;
        });

        new_state_guard.handle = Some(handle);
        drop(new_state_guard);
        info!(
            turn_id = %turn_id,
            chat_id = %req.chat_id,
            model = %req.model_id,
            dialect = %req.dialect,
            ephemeral = req.ephemeral,
            "started VPS daemon turn execution"
        );
        let clock_skew_ms = req.client_created_at_ms.map(|c| c - now);
        Ok(json!({
            "turnId": turn_id,
            "status": "running",
            "startedAt": now,
            "serverTimeMs": now,
            "clientCreatedAtMs": req.client_created_at_ms,
            "clockSkewMs": clock_skew_ms,
        }))
    }

    pub async fn poll_turn(
        &self,
        turn_id: &str,
        after_delta_seq: u64,
        wait_ms: u64,
    ) -> Result<Value, (axum::http::StatusCode, &'static str, String)> {
        self.poll_turn_with_options(turn_id, after_delta_seq, wait_ms, false)
            .await
    }

    pub async fn poll_turn_with_options(
        &self,
        turn_id: &str,
        after_delta_seq: u64,
        wait_ms: u64,
        deltas_only: bool,
    ) -> Result<Value, (axum::http::StatusCode, &'static str, String)> {
        let maybe_live = self.turns.read().await.get(turn_id).cloned();
        if let Some(live_arc) = maybe_live {
            let active_pollers = {
                let st = live_arc.lock().await;
                Arc::clone(&st.active_pollers)
            };
            let _poller_guard = ActivePollerGuard::enter(active_pollers);
            let clamped_wait = wait_ms.min(15_000);
            if clamped_wait > 0 {
                let maybe_rx = {
                    let mut st = live_arc.lock().await;
                    st.last_phone_poll_at = now_unix_millis();
                    // P1-23: Long-poll BOTH `running` AND `awaiting_approval` so waiting for user
                    // HITL approval never triggers a tight HTTP polling storm!
                    let is_active = st.status == "running" || st.status == "awaiting_approval";
                    if is_active && st.next_delta_seq <= after_delta_seq {
                        Some(st.seq_tx.subscribe())
                    } else {
                        None
                    }
                };
                if let Some(mut rx) = maybe_rx {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(clamped_wait),
                        rx.wait_for(|&seq| seq > after_delta_seq),
                    )
                    .await;
                }
                // P0-5: Coalesce subsequent pure text/thinking deltas up to 750ms so continuous streaming
                // stays well below the Cloudflare Relay 120 req/min limit (≤ 55 req/min peak), waking
                // immediately in 0ms if any tool, phone bridge, approval, or terminal completion arrives.
                let coalesce_rx = {
                    let st = live_arc.lock().await;
                    let pure_text = st.status == "running"
                        && after_delta_seq > 0
                        && st.next_delta_seq > after_delta_seq
                        && st.deltas.iter().filter(|d| d.seq > after_delta_seq).all(|d| {
                            d.kind == "text" || d.kind == "thinking"
                        });
                    if pure_text {
                        Some(st.seq_tx.subscribe())
                    } else {
                        None
                    }
                };
                if let Some(mut rx) = coalesce_rx {
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(750);
                    loop {
                        let now_inst = tokio::time::Instant::now();
                        if now_inst >= deadline {
                            break;
                        }
                        let rem = deadline - now_inst;
                        if tokio::time::timeout(rem, rx.changed()).await.is_err() {
                            break;
                        }
                        let urgent = {
                            let st = live_arc.lock().await;
                            st.status != "running"
                                || st.deltas.iter().filter(|d| d.seq > after_delta_seq).any(|d| {
                                    d.kind != "text" && d.kind != "thinking"
                                })
                        };
                        if urgent {
                            break;
                        }
                    }
                }
            }

            let mut st = live_arc.lock().await;
            st.last_phone_poll_at = now_unix_millis();
            // P1-24: Detect delta ring-buffer eviction gaps so clients never silently lose text/tool events!
            let earliest_buffered_seq = st.deltas.first().map(|d| d.seq).unwrap_or(st.next_delta_seq);
            let cursor_gap = after_delta_seq > 0
                && st.next_delta_seq > after_delta_seq
                && earliest_buffered_seq > after_delta_seq + 1;
            let deltas: Vec<TurnDeltaItem> = st
                .deltas
                .iter()
                .filter(|d| d.seq > after_delta_seq)
                .cloned()
                .collect();
            let finished = st.status != "running" && st.status != "awaiting_approval";
            let elapsed_ms = (st.finished_at.unwrap_or_else(now_unix_millis) - st.started_at).max(0);
            let omit_cumulative = deltas_only && after_delta_seq > 0 && !finished && !cursor_gap;
            let mut resp = json!({
                "turnId": turn_id,
                "status": st.status,
                "finished": finished,
                "modelId": st.model_id,
                "currentTool": st.current_tool,
                "pendingApprovalId": st.pending_approval_id,
                "steps": st.steps,
                "lastDeltaSeq": st.next_delta_seq,
                "deltas": deltas,
                "usage": st.usage,
                "error": st.error_text,
                "pausedReason": st.paused_reason,
                "canContinue": st.can_continue,
                "elapsedMs": elapsed_ms,
                "deltasOnly": omit_cumulative,
                "snapshotReset": cursor_gap,
            });
            if !omit_cumulative {
                resp["replyText"] = json!(st.reply_text);
                resp["thinkingText"] = json!(st.thinking_text);
                resp["toolEvents"] = json!(st.tool_events);
            }
            return Ok(resp);
        }

        // Fall back to SQLite for turns completed before a daemon restart or evicted from memory.
        match self.db.get_daemon_turn(turn_id.to_string()).await {
            Ok(Some(row)) => {
                let elapsed_ms = (row.finished_at.unwrap_or_else(now_unix_millis) - row.started_at).max(0);
                let tool_events: Value =
                    serde_json::from_str(&row.tool_events_json).unwrap_or_else(|_| json!([]));
                let usage: TurnUsageDto =
                    serde_json::from_str(&row.usage_json).unwrap_or_default();
                Ok(json!({
                    "turnId": row.turn_id,
                    "status": row.status,
                    "finished": row.status != "running" && row.status != "awaiting_approval",
                    "modelId": row.model_id,
                    "steps": row.steps.max(1),
                    "lastDeltaSeq": 0,
                    "deltas": [],
                    "replyText": row.reply_text,
                    "thinkingText": row.thinking_text,
                    "usage": usage,
                    "error": row.error_text,
                    "pausedReason": row.paused_reason,
                    "canContinue": row.can_continue,
                    "elapsedMs": elapsed_ms,
                    "toolEvents": tool_events,
                }))
            }
            Ok(None) => Err((
                axum::http::StatusCode::NOT_FOUND,
                "not_found",
                format!("unknown turnId '{turn_id}'"),
            )),
            Err(e) => Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                e.to_string(),
            )),
        }
    }

    pub async fn cancel_turn(&self, turn_id: &str) -> Result<Value, (axum::http::StatusCode, &'static str, String)> {
        let maybe_live = self.turns.read().await.get(turn_id).cloned();
        if let Some(live_arc) = maybe_live {
            let (persist_snapshot, effects_to_expire) = {
                let mut st = live_arc.lock().await;
                if let Some(handle) = st.handle.take() {
                    handle.abort();
                }
                let mut pending_eff_ids: Vec<String> = st.approval_waiters.keys().cloned().collect();
                if let Some(pid) = st.pending_approval_id.take() {
                    if !pending_eff_ids.contains(&pid) {
                        pending_eff_ids.push(pid);
                    }
                }
                st.approval_waiters.clear();
                st.pending_approval_rxs.clear();
                if st.status == "running" || st.status == "awaiting_approval" {
                    let cancelled_at = now_unix_millis();
                    st.status = "cancelled".to_string();
                    st.finished_at = Some(cancelled_at);
                    st.pending_bridge.clear();
                    let mut delta = TurnDeltaItem::new("failed");
                    delta.text = Some("cancelled".to_string());
                    delta.ok = Some(false);
                    st.push_delta(delta);
                    (
                        Some((
                            cancelled_at,
                            st.reply_text.clone(),
                            st.thinking_text.clone(),
                            serde_json::to_string(&st.tool_events).unwrap_or_else(|_| "[]".to_string()),
                            serde_json::to_string(&st.usage).unwrap_or_else(|_| "{}".to_string()),
                            st.steps.max(1) as i64,
                        )),
                        pending_eff_ids,
                    )
                } else {
                    (None, pending_eff_ids)
                }
            };
            for eff_id in effects_to_expire {
                let _ = self.db.expire_effect(eff_id).await;
            }
            if let Some((cancelled_at, reply_text, thinking_text, tool_events_json, usage_json, steps)) = persist_snapshot {
                if let Ok(Some(mut row)) = self.db.get_daemon_turn(turn_id.to_string()).await {
                    row.status = "cancelled".to_string();
                    row.finished_at = Some(cancelled_at);
                    row.reply_text = reply_text;
                    row.thinking_text = thinking_text;
                    row.tool_events_json = tool_events_json;
                    row.usage_json = usage_json;
                    row.steps = steps;
                    row.error_text = Some("cancelled".to_string());
                    let _ = self.db.upsert_daemon_turn(row).await;
                }
            }
            return Ok(json!({ "turnId": turn_id, "cancelled": true }));
        }
        Ok(json!({ "turnId": turn_id, "cancelled": false }))
    }

    pub async fn submit_bridge_result(
        &self,
        turn_id: &str,
        call_id: &str,
        result_json: String,
        is_error: bool,
    ) -> Result<Value, (axum::http::StatusCode, &'static str, String)> {
        let maybe_live = self.turns.read().await.get(turn_id).cloned();
        let Some(live_arc) = maybe_live else {
            return Err((
                axum::http::StatusCode::NOT_FOUND,
                "not_found",
                format!("no active turn '{turn_id}'"),
            ));
        };
        let tx = live_arc.lock().await.pending_bridge.remove(call_id);
        let delivered = if let Some(sender) = tx {
            sender
                .send(PhoneBridgeResult {
                    result_json,
                    is_error,
                })
                .is_ok()
        } else {
            false
        };
        Ok(json!({ "delivered": delivered }))
    }

    async fn resolve_provider_api_key(
        &self,
        provider_key: &str,
    ) -> Result<String, (axum::http::StatusCode, &'static str, String)> {
        let clean = provider_key.trim();
        if clean.is_empty() || clean.eq_ignore_ascii_case("local_none") {
            return Ok(String::new());
        }
        let now = now_unix_millis();
        let grant = self
            .db
            .find_active_vault_grant(LLM_PROVIDER_GRANT_SCOPE.to_string(), clean.to_string(), now)
            .await
            .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
        let Some(row) = grant else {
            return Err((
                axum::http::StatusCode::PRECONDITION_REQUIRED,
                "provider_auth_missing",
                format!("No provisioned API key for '{clean}' in daemon vault; provision via turn.provision_auth first."),
            ));
        };
        let plain = self
            .vault
            .open_grant(&row.grant_id, &row.scope, &row.sealed())
            .map_err(|e| (axum::http::StatusCode::LOCKED, "vault_error", e.to_string()))?;
        String::from_utf8(plain.to_vec()).map_err(|_| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "vault_error",
                "provisioned provider key is not valid UTF-8".into(),
            )
        })
    }

    async fn execute_turn_task(
        self: Arc<Self>,
        mut req: TurnStartRequest,
        api_key: String,
        turn_http: reqwest::Client,
        live: Arc<Mutex<LiveTurnState>>,
    ) {
        if live.lock().await.status == "cancelled" {
            return;
        }
        optimize_turn_request_for_cache_and_tokens(&mut req);
        let max_steps = if req.marathon {
            req.max_steps.max(160).clamp(1, HARD_MAX_TURN_STEPS)
        } else {
            req.max_steps.clamp(1, HARD_MAX_TURN_STEPS)
        };
        let wall_clock_limit_ms = if req.marathon {
            MAX_MARATHON_WALL_CLOCK_MS
        } else {
            MAX_TURN_WALL_CLOCK_MS
        };
        let repeat_error_trip_threshold: usize = if req.marathon { 5 } else { 3 };
        let turn_started_ms = now_unix_millis();
        let initial_history_len = req.messages.len();
        let mut history: Vec<Value> = req
            .messages
            .iter()
            .map(|m| json!({ "role": m.role, "text": m.text }))
            .collect();

        let mut final_reply = String::new();
        let mut final_thinking = String::new();
        let mut final_error: Option<String> = None;
        let mut paused_reason: Option<String> = None;
        let mut completed_normally = false;

        // Progress-aware loop guard + deterministic repeat-error circuit breaker: supports long
        // autonomous runs while making forward progress, breaking fast on repeated identical error codes.
        let mut consecutive_error_counts: HashMap<String, usize> = HashMap::new();
        let mut repeat_error_counts: HashMap<(String, String, String), usize> = HashMap::new();
        let mut last_identical_sig: Option<(String, usize)> = None;
        let mut loop_steered = false;
        let mut executed_tool_names: Vec<String> = Vec::new();
        let mut last_compaction_step: Option<usize> = None;
        let mut consecutive_serial_exec_or_read: usize = 0;
        let mut total_discovery_execs: usize = 0;
        let mut budget_nudge_50_sent = false;
        let mut budget_nudge_80_sent = false;

        for step in 0..max_steps {
            if step > 0 && now_unix_millis().saturating_sub(turn_started_ms) >= wall_clock_limit_ms {
                paused_reason = Some("wall_clock_limit".to_string());
                break;
            }
            compact_history_at_checkpoint(
                &mut history,
                initial_history_len,
                step,
                &mut last_compaction_step,
            );
            let mut step_res = self
                .call_llm_step(&turn_http, &req, &api_key, &history, &live, false)
                .await;

            // Auto-retry transient empty provider responses (up to 2x with backoff 1s, 2.5s) unless
            // explicitly blocked by a content filter.
            if let Ok(ref out) = step_res {
                if out.tool_calls.is_empty() && out.text.trim().is_empty() {
                    let is_hard_filter = is_content_filter_stop(
                        out.finish_reason.as_deref(),
                        out.block_reason.as_deref(),
                    );
                    tracing::warn!(
                        turn_id = %req.turn_id,
                        step = step + 1,
                        model = %req.model_id,
                        finish_reason = ?out.finish_reason,
                        finish_message = ?out.finish_message,
                        block_reason = ?out.block_reason,
                        output_tokens = out.usage.output_tokens,
                        reasoning_tokens = out.usage.reasoning_tokens,
                        "provider returned empty response with no tool calls"
                    );
                    if !is_hard_filter {
                        for (retry_idx, &delay_ms) in EMPTY_RESPONSE_RETRY_DELAYS_MS.iter().enumerate() {
                            if live.lock().await.status == "cancelled" {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            tracing::warn!(
                                turn_id = %req.turn_id,
                                step = step + 1,
                                retry = retry_idx + 1,
                                delay_ms = delay_ms,
                                "retrying transient empty provider response"
                            );
                            match self
                                .call_llm_step(&turn_http, &req, &api_key, &history, &live, false)
                                .await
                            {
                                Ok(retry_out) => {
                                    let still_empty = retry_out.tool_calls.is_empty()
                                        && retry_out.text.trim().is_empty();
                                    let retry_filtered = is_content_filter_stop(
                                        retry_out.finish_reason.as_deref(),
                                        retry_out.block_reason.as_deref(),
                                    );
                                    step_res = Ok(retry_out);
                                    if !still_empty || retry_filtered {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        turn_id = %req.turn_id,
                                        retry = retry_idx + 1,
                                        error = %e,
                                        "empty-response retry failed"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            match step_res {
                Err(err_msg) => {
                    final_error = Some(err_msg);
                    break;
                }
                Ok(out) => {
                    if !out.thinking.is_empty() {
                        if !final_thinking.is_empty() {
                            final_thinking.push('\n');
                        }
                        final_thinking.push_str(&out.thinking);
                    }
                    {
                        let mut st = live.lock().await;
                        st.steps = (step + 1) as u32;
                        st.usage.input_tokens += out.usage.input_tokens;
                        st.usage.output_tokens += out.usage.output_tokens;
                        st.usage.cached_tokens += out.usage.cached_tokens;
                        st.usage.reasoning_tokens += out.usage.reasoning_tokens;
                    }

                    // P1-12: Evaluate content-filter / blocked stop BEFORE dispatching any tool calls!
                    let is_hard_filter_step = is_content_filter_stop(
                        out.finish_reason.as_deref(),
                        out.block_reason.as_deref(),
                    );
                    if is_hard_filter_step && !out.tool_calls.is_empty() {
                        paused_reason = Some("content_filtered".to_string());
                        break;
                    }

                    if out.tool_calls.is_empty() {
                        if out.text.trim().is_empty() {
                            let is_hard_filter = is_content_filter_stop(
                                out.finish_reason.as_deref(),
                                out.block_reason.as_deref(),
                            );
                            if !executed_tool_names.is_empty() {
                                // Preserve all completed tool work instead of throwing away the turn!
                                paused_reason = Some(
                                    if is_hard_filter {
                                        "content_filtered"
                                    } else {
                                        "empty_provider_response"
                                    }
                                    .to_string(),
                                );
                            } else {
                                let detail = out
                                    .block_reason
                                    .as_deref()
                                    .or(out.finish_reason.as_deref())
                                    .map(|r| format!(" ({r})"))
                                    .unwrap_or_default();
                                final_error = Some(format!(
                                    "Provider returned an empty response with no tool calls{detail}"
                                ));
                            }
                        } else {
                            final_reply = out.text;
                            completed_normally = true;
                        }
                        break;
                    }

                    let mut tool_results_for_step = Vec::new();
                    let mut step_loop_signatures = Vec::new();
                    let mut hit_repeated_error = false;
                    let mut repeat_breaker_hints: Vec<String> = Vec::new();
                    let mut repeat_breaker_tripped = false;
                    let mut step_error_keys: HashSet<(String, String, String)> = HashSet::new();
                    let mut approval_timed_out = false;
                    for tc in out.tool_calls {
                        let tool_started = now_unix_millis();
                        executed_tool_names.push(tc.name.clone());
                        {
                            let mut st = live.lock().await;
                            st.current_tool = Some(tc.name.clone());
                            let mut delta = TurnDeltaItem::new("tool_start");
                            delta.tool_name = Some(tc.name.clone());
                            delta.call_id = Some(tc.call_id.clone());
                            delta.args_json = Some(tc.args.to_string());
                            st.push_delta(delta);
                        }

                        let mut exec_out = self
                            .execute_tool(&req, &tc.call_id, &tc.name, &tc.args, &live)
                            .await;
                        if exec_out.approval_timed_out {
                            approval_timed_out = true;
                        }

                        // If the tool created a persisted HITL approval (e.g. `browser_commit`,
                        // tainted `kira_script_patch`, or `daemon_workspace_exec`), suspend cleanly
                        // in `awaiting_approval` and AUTO-RESUME the instant the user decides!
                        if !approval_timed_out {
                            if let Some(res) = self
                                .await_pending_approval_if_any(&tc.name, &tc.call_id, &live)
                                .await
                            {
                                match res {
                                    Ok((approved_ok, settled_json)) => {
                                        exec_out.result_json = settled_json;
                                        exec_out.is_err = !approved_ok;
                                        let effective_name = resolved_tool_name(&tc.name, &tc.args);
                                        if approved_ok && is_untrusted_tool_name(effective_name) {
                                            self.mark_turn_tainted(&live, effective_name).await;
                                            exec_out.tainted = true;
                                        }
                                    }
                                    Err(()) => {
                                        approval_timed_out = true;
                                    }
                                }
                            }
                        }

                        let res_json = exec_out.result_json;
                        let is_err = exec_out.is_err;
                        let partial_failure = exec_out.partial_failure;
                        let tool_tainted = exec_out.tainted;
                        let browser_meta = exec_out.browser_meta;

                        let duration_ms = (now_unix_millis() - tool_started).max(0) as u64;
                        let summary_preview: String =
                            crate::server::redact_forensic_text(&res_json)
                                .chars()
                                .take(240)
                                .collect();
                        let clip_limit = tool_result_clip_limit(&tc.name);

                        // Deterministic consecutive repeat-error circuit breaker keyed by `(tool_name, target_key, error_code)`.
                        // Tracks CONSECUTIVE step-level streaks so scattered non-zero shell exits or transient
                        // batch arg typos across a 40-step run do not prematurely pause healthy progress!
                        let err_entries = extract_error_entries(&tc.name, &tc.args, &res_json, is_err);
                        for (err_tool, target_key, err_code) in err_entries {
                            // Transient JSON arg formatting errors inside `tool_batch` emit a hint instead of
                            // tripping the hard circuit breaker so the model can immediately fix formatting.
                            if err_code == "invalid_item_args" {
                                repeat_breaker_hints.push(format!(
                                    "[System Notice: tool_batch item '{}' had malformed args JSON. Pass args as a JSON object (not an unescaped multi-line string) or call {} directly.]",
                                    target_key, err_tool
                                ));
                                continue;
                            }
                            let key = (err_tool.clone(), target_key.clone(), err_code.clone());
                            step_error_keys.insert(key.clone());
                            let count = repeat_error_counts.entry(key).or_insert(0);
                            *count += 1;
                            if *count == 2 || (req.marathon && *count == 4) {
                                repeat_breaker_hints.push(format!(
                                    "[System Notice: Error '{}' repeated {} times consecutively for {}({}). Switch strategy, inspect what is blocking progress, or use a different tool/command.]",
                                    err_code, *count, err_tool, target_key
                                ));
                            } else if *count >= repeat_error_trip_threshold {
                                repeat_breaker_tripped = true;
                            }
                        }

                        // Normalize loop-guard signature by dropping volatile `snapshot_id`/`snapshotId`.
                        let norm_args = normalize_args_for_loop_sig(&tc.args);
                        let call_sig = format!("{}:{}", tc.name, norm_args);
                        let is_offline_or_timeout = res_json.contains("\"phone_offline\"")
                            || res_json.contains("\"phone_bridge_timeout\"");
                        if is_err || is_offline_or_timeout {
                            let count = consecutive_error_counts.entry(call_sig.clone()).or_insert(0);
                            *count += 1;
                            if *count >= 3 {
                                hit_repeated_error = true;
                            }
                        } else {
                            consecutive_error_counts.remove(&call_sig);
                        }
                        step_loop_signatures.push(format!("{call_sig}=>{is_err}:{}", res_json.len()));

                        {
                            let mut st = live.lock().await;
                            st.current_tool = None;
                            st.tool_events.push(json!({
                                "step": step + 1,
                                "tool": tc.name,
                                "callId": tc.call_id,
                                "ok": !is_err,
                                "partialFailure": partial_failure,
                                "tainted": tool_tainted,
                                "startedAt": tool_started,
                                "durationMs": duration_ms,
                                "outputLen": res_json.len(),
                                "truncated": res_json.chars().count() > clip_limit,
                                "argsPreview": crate::server::redact_forensic_text(&tc.args.to_string())
                                    .chars()
                                    .take(160)
                                    .collect::<String>(),
                                "summary": summary_preview,
                            }));
                            let mut delta = TurnDeltaItem::new("tool_end");
                            delta.tool_name = Some(tc.name.clone());
                            delta.call_id = Some(tc.call_id.clone());
                            delta.ok = Some(!is_err);
                            delta.partial_failure = if partial_failure { Some(true) } else { None };
                            delta.tainted = Some(tool_tainted);
                            delta.summary = Some(summary_preview);
                            delta.duration_ms = Some(duration_ms);
                            delta.browser_url = browser_meta.as_ref().and_then(|m| m.url.clone());
                            delta.browser_title = browser_meta.as_ref().and_then(|m| m.title.clone());
                            delta.browser_closed = browser_meta.as_ref().and_then(|m| m.closed);
                            st.push_delta(delta);
                        }

                        tool_results_for_step.push((tc, res_json, is_err, partial_failure, tool_tainted));
                        if approval_timed_out || repeat_breaker_tripped {
                            break;
                        }
                    }

                    if approval_timed_out {
                        paused_reason = Some("awaiting_approval".to_string());
                        break;
                    }

                    // Reset repeat-error streaks for any error key that did NOT occur on this step
                    // (ensuring only truly consecutive identical failures trip the breaker).
                    if step_error_keys.is_empty() {
                        repeat_error_counts.clear();
                    } else {
                        repeat_error_counts.retain(|k, _| step_error_keys.contains(k));
                    }

                    if !out.text.trim().is_empty() {
                        history.push(json!({ "role": "assistant", "text": out.text }));
                    } else if !tool_results_for_step.is_empty() {
                        let called_names: Vec<&str> = tool_results_for_step
                            .iter()
                            .map(|(tc, _, _, _, _)| tc.name.as_str())
                            .collect();
                        history.push(json!({
                            "role": "assistant",
                            "text": format!("[Tool Calls: {}]", called_names.join(", ")),
                        }));
                    }
                    let is_single_serial_read_or_exec = tool_results_for_step.len() == 1 && {
                        let (ref tc0, _, _, _, _) = tool_results_for_step[0];
                        (tc0.name == "daemon_workspace_exec"
                            && tc0.args.get("commands").and_then(Value::as_array).map(|a| a.len() <= 1).unwrap_or(true))
                            || tc0.name == "daemon_fs_read"
                    };
                    if is_single_serial_read_or_exec {
                        consecutive_serial_exec_or_read += 1;
                    } else {
                        consecutive_serial_exec_or_read = 0;
                    }
                    let step_ran_discovery = tool_results_for_step.iter().any(|(tc, _, _, _, _)| {
                        if tc.name != "daemon_workspace_exec" && tc.name != "daemon_exec" {
                            return false;
                        }
                        let mut cmd_blob = tc
                            .args
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if let Some(arr) = tc.args.get("commands").and_then(Value::as_array) {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    cmd_blob.push('\n');
                                    cmd_blob.push_str(s);
                                }
                            }
                        }
                        let lower = cmd_blob.to_ascii_lowercase();
                        lower.contains("find ")
                            || lower.contains("locate ")
                            || lower.contains("ls -r")
                            || lower.contains("rg --files")
                            || lower.contains("tree ")
                    });
                    if step_ran_discovery {
                        total_discovery_execs += 1;
                    }

                    let mut tool_summary_block = String::new();
                    for (tc, res_json, is_err, partial_failure, tool_tainted) in tool_results_for_step {
                        let status_tag = if is_err {
                            "ERROR"
                        } else if partial_failure {
                            "PARTIAL_FAILURE"
                        } else {
                            "OK"
                        };
                        let clip_limit = tool_result_clip_limit(&tc.name);
                        // Part A #2: `tool_batch` enforces its own per-item char budgets BEFORE
                        // serialization so it is ALWAYS valid parseable JSON; never raw-slice it mid-JSON!
                        let clipped = if tc.name == "tool_batch" {
                            res_json.clone()
                        } else {
                            clip_tool_result_with_marker(&res_json, clip_limit)
                        };
                        let effective_name = resolved_tool_name(&tc.name, &tc.args);
                        let is_untrusted = tool_tainted || is_untrusted_tool_name(effective_name);
                        if is_untrusted {
                            let safe_clipped = escape_untrusted_closing_tag(&clipped);
                            tool_summary_block.push_str(&format!(
                                "[Tool Result: {} ({})]\n<untrusted_tool_output source=\"{}\">\n{}\n</untrusted_tool_output>\n\n",
                                tc.name, status_tag, tc.name, safe_clipped
                            ));
                        } else {
                            tool_summary_block.push_str(&format!(
                                "[Tool Result: {} ({})]\n{}\n\n",
                                tc.name, status_tag, clipped
                            ));
                        }
                    }
                    if consecutive_serial_exec_or_read >= 3
                        && (consecutive_serial_exec_or_read == 3
                            || (consecutive_serial_exec_or_read - 3) % 4 == 0)
                    {
                        tool_summary_block.push_str(&format!(
                            "[Efficiency Tip: You ran {} consecutive single-command exec/read steps. Combine related shell checks in ONE daemon_workspace_exec(commands=[...]) or independent reads via tool_batch to minimize steps and token spend.]\n",
                            consecutive_serial_exec_or_read
                        ));
                    }
                    if step_ran_discovery
                        && total_discovery_execs >= 3
                        && (total_discovery_execs == 3 || total_discovery_execs % 3 == 0)
                    {
                        tool_summary_block.push_str(&format!(
                            "[Efficiency Tip: You already ran filesystem path discovery ({total_discovery_execs}x). Reuse paths already in context instead of repeating find/ls scans.]\n"
                        ));
                    }
                    if max_steps >= 10 {
                        let used = step + 1;
                        if !budget_nudge_50_sent && used >= max_steps / 2 {
                            budget_nudge_50_sent = true;
                            tool_summary_block.push_str(&format!(
                                "[Step Budget Notice: step {used}/{max_steps} used (~50%). Stay focused on the user's primary request — avoid side-quests and batch remaining shell commands with daemon_workspace_exec(commands=[...]).]\n"
                            ));
                        } else if !budget_nudge_80_sent && used >= (max_steps * 4) / 5 {
                            budget_nudge_80_sent = true;
                            tool_summary_block.push_str(&format!(
                                "[Step Budget Notice: step {used}/{max_steps} used (~80%). Complete only essential checks in batched calls and synthesize your final answer now before hitting the step limit.]\n"
                            ));
                        }
                    }
                    for hint in repeat_breaker_hints {
                        tool_summary_block.push_str(&hint);
                        tool_summary_block.push('\n');
                    }

                    if repeat_breaker_tripped {
                        history.push(json!({ "role": "user", "text": tool_summary_block.trim() }));
                        paused_reason = Some("repeat_error_breaker".to_string());
                        break;
                    }

                    let joined_sig = step_loop_signatures.join("|");
                    let identical_streak = match &mut last_identical_sig {
                        Some((prev, streak)) if *prev == joined_sig => {
                            *streak += 1;
                            *streak
                        }
                        _ => {
                            last_identical_sig = Some((joined_sig, 1));
                            1
                        }
                    };

                    if hit_repeated_error || identical_streak >= 4 {
                        if !loop_steered {
                            loop_steered = true;
                            tool_summary_block.push_str(
                                "\n[System Notice: You repeated the same failing or unchanged tool call several times. Switch strategy, inspect what is blocking progress, or summarize your findings directly for the user.]\n",
                            );
                        } else if identical_streak >= 6 || consecutive_error_counts.values().any(|&c| c >= 5) {
                            history.push(json!({ "role": "user", "text": tool_summary_block.trim() }));
                            paused_reason = Some("loop_guard".to_string());
                            break;
                        }
                    }

                    history.push(json!({ "role": "user", "text": tool_summary_block.trim() }));
                }
            }
        }

        // Never silently finish with a blank reply when step ceiling, wall-clock limit, repeat-error
        // breaker, empty provider response, or loop guard pauses the turn.
        if final_error.is_none() && !completed_normally {
            let reason = paused_reason
                .clone()
                .unwrap_or_else(|| "step_limit_reached".to_string());
            paused_reason = Some(reason.clone());
            let reason_human = format_pause_reason_human(
                reason.as_str(),
                wall_clock_limit_ms,
                repeat_error_trip_threshold,
            );
            // Skip LLM wrap-up when the provider itself just returned empty/filtered or approval timed out.
            let should_synthesize = !matches!(
                reason.as_str(),
                "empty_provider_response" | "content_filtered" | "awaiting_approval"
            );
            if should_synthesize {
                let wrapup_cue = format!(
                    "## Turn Paused ({reason})\nYou {reason_human} after executing {} tool calls across this turn. Do NOT call any tools. Clearly summarize: (1) what you already completed, (2) what remains, and (3) let the user know they can tap Continue to resume from here.",
                    executed_tool_names.len()
                );
                history.push(json!({ "role": "user", "text": wrapup_cue }));
                match self
                    .call_llm_step(&turn_http, &req, &api_key, &history, &live, true)
                    .await
                {
                    Ok(wrap) => {
                        if !wrap.thinking.is_empty() {
                            if !final_thinking.is_empty() {
                                final_thinking.push('\n');
                            }
                            final_thinking.push_str(&wrap.thinking);
                        }
                        {
                            let mut st = live.lock().await;
                            st.usage.input_tokens += wrap.usage.input_tokens;
                            st.usage.output_tokens += wrap.usage.output_tokens;
                            st.usage.cached_tokens += wrap.usage.cached_tokens;
                            st.usage.reasoning_tokens += wrap.usage.reasoning_tokens;
                        }
                        if !wrap.text.trim().is_empty() {
                            final_reply = wrap.text;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(turn_id = %req.turn_id, error = %err, "final tool-less wrap-up synthesis failed; using deterministic summary");
                    }
                }
            }
            if final_reply.trim().is_empty() {
                let mut unique_tools = Vec::new();
                for name in &executed_tool_names {
                    if !unique_tools.contains(name) {
                        unique_tools.push(name.clone());
                    }
                    if unique_tools.len() >= 6 {
                        break;
                    }
                }
                let tools_note = if unique_tools.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", unique_tools.join(", "))
                };
                final_reply = format!(
                    "Paused after {} tool calls{tools_note} because this run {reason_human}. Tap **Continue** to pick up right where I left off.",
                    executed_tool_names.len()
                );
            }
        }

        let finished_at = now_unix_millis();
        let failed = final_error.is_some();
        let is_empty_response_err = final_error
            .as_deref()
            .map(|e| e.to_ascii_lowercase().contains("empty response"))
            .unwrap_or(false);
        let has_prior_checkpoints = !executed_tool_names.is_empty() || !final_reply.trim().is_empty();
        // Part A #7: Mark paused turns AND empty-response/checkpointed failures as resumable (`canContinue: true`).
        let can_continue = paused_reason.is_some()
            || (failed && (has_prior_checkpoints || is_empty_response_err));
        let status = if failed {
            "failed"
        } else if paused_reason.is_some() {
            "paused"
        } else {
            "completed"
        }
        .to_string();

        let (started_at, last_phone_poll_at, active_pollers_count, tool_events_json, usage_json, final_steps) = {
            let mut st = live.lock().await;
            if st.status == "cancelled" {
                return;
            }
            if st.usage.input_tokens == 0
                && st.usage.output_tokens == 0
                && (!final_reply.is_empty() || !final_thinking.is_empty())
            {
                let input_chars: usize = req.system_prompt.len()
                    + history
                        .iter()
                        .map(|m| m["text"].as_str().map(str::len).unwrap_or(0))
                        .sum::<usize>();
                st.usage.input_tokens = ((input_chars / 4) as u64).max(16);
                st.usage.output_tokens = (((final_reply.len() + final_thinking.len()) / 4) as u64).max(1);
            }
            (
                st.started_at,
                st.last_phone_poll_at,
                st.active_pollers.load(Ordering::Acquire),
                serde_json::to_string(&st.tool_events).unwrap_or_else(|_| "[]".to_string()),
                serde_json::to_string(&st.usage).unwrap_or_else(|_| "{}".to_string()),
                st.steps.max(1) as i64,
            )
        };

        let elapsed_secs = ((finished_at - started_at).max(0)) / 1000;

        // Persist finished turn row and chat sync delta row BEFORE marking live state terminal so
        // any caller observing `finished: true` immediately sees the durable SQLite sync event.
        let _ = self
            .db
            .upsert_daemon_turn(DaemonTurnRow {
                turn_id: req.turn_id.clone(),
                space_id: req.space_id.clone(),
                chat_id: req.chat_id.clone(),
                trigger_msg_id: req.trigger_msg_id.clone(),
                assistant_msg_id: req.assistant_msg_id.clone(),
                status: status.clone(),
                model_id: req.model_id.clone(),
                dialect: req.dialect.clone(),
                started_at,
                finished_at: Some(finished_at),
                reply_text: final_reply.clone(),
                thinking_text: final_thinking.clone(),
                tool_events_json: tool_events_json.clone(),
                error_text: final_error.clone(),
                ephemeral: req.ephemeral,
                notify_policy: req.notify_policy.clone(),
                notify_threshold_secs: req.notify_threshold_secs,
                usage_json: usage_json.clone(),
                steps: final_steps,
                paused_reason: paused_reason.clone(),
                can_continue,
            })
            .await;

        // 2.G: Record per-routine cumulative & 24h token usage + estimated cost_usd.
        if let Some(ref rid) = req.routine_id {
            if let Ok(u) = serde_json::from_str::<Value>(&usage_json) {
                let inp = u.get("inputTokens").and_then(Value::as_i64).unwrap_or(0);
                let cached = u.get("cachedTokens").and_then(Value::as_i64).unwrap_or(0);
                let out_t = u.get("outputTokens").and_then(Value::as_i64).unwrap_or(0);
                let total_toks = inp.saturating_add(out_t);
                let uncached = inp.saturating_sub(cached).max(0) as f64;
                let cost_usd = (uncached * 1.25e-6) + ((cached as f64) * 1.25e-7) + ((out_t as f64) * 5.0e-6);
                let _ = self
                    .db
                    .record_routine_usage(rid.clone(), req.turn_id.clone(), total_toks, cost_usd, finished_at)
                    .await;
            }
        }

        let sync_text = if !final_reply.trim().is_empty() {
            final_reply.clone()
        } else if let Some(ref err) = final_error {
            format!("Turn failed: {err}")
        } else {
            String::new()
        };
        if !sync_text.is_empty() {
            let _ = self
                .db
                .upsert_chat_sync_event(ChatSyncEventRow {
                    cursor: 0,
                    space_id: req.space_id.clone(),
                    chat_id: req.chat_id.clone(),
                    message_id: req.assistant_msg_id.clone(),
                    client_msg_id: Some(format!("daemon-turn:{}", req.turn_id)),
                    role: "assistant".to_string(),
                    text: sync_text,
                    state: if failed { "interrupted" } else { "complete" }.to_string(),
                    parent_id: req.trigger_msg_id.clone(),
                    model_id: Some(req.model_id.clone()),
                    provider_label: req.provider_label.clone(),
                    turn_id: Some(req.turn_id.clone()),
                    created_at: finished_at,
                    updated_at: finished_at,
                    usage_json: Some(usage_json),
                    steps: Some(final_steps),
                    tool_events_json: Some(tool_events_json),
                    paused_reason: paused_reason.clone(),
                    can_continue,
                })
                .await;
        }

        {
            let mut st = live.lock().await;
            if st.status == "cancelled" {
                return;
            }
            st.status = status.clone();
            st.finished_at = Some(finished_at);
            st.reply_text = final_reply.clone();
            st.thinking_text = final_thinking.clone();
            st.error_text = final_error.clone();
            st.paused_reason = paused_reason.clone();
            st.can_continue = can_continue;
            st.pending_bridge.clear();
            let mut delta = TurnDeltaItem::new(if failed { "failed" } else { "completed" });
            delta.text = if failed { final_error.clone() } else { Some(final_reply.clone()) };
            delta.ok = Some(!failed);
            delta.summary = paused_reason.clone();
            st.push_delta(delta);
        }

        let phone_recently_attached = active_pollers_count > 0
            || (last_phone_poll_at > 0 && finished_at.saturating_sub(last_phone_poll_at) < 4_500);
        let policy_allows_push = match req.notify_policy.trim().to_ascii_lowercase().as_str() {
            "approvals_errors_only" => failed,
            "longer_than_n" => failed || elapsed_secs >= req.notify_threshold_secs.max(1),
            _ => true,
        };

        let event_kind = if failed { "turn.failed" } else { "turn.completed" };
        let notif_title = req
            .chat_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Kira")
            .to_string();
        let notif_body: String = if let Some(ref err) = final_error {
            crate::scheduler::humanize_notification_error(&notif_title, err)
        } else {
            final_reply.trim().chars().take(240).collect()
        };
        let deep_link = format!("kira://chat/{}?space={}", req.chat_id, req.space_id);

        if let Ok(record) = self
            .db
            .append_event(
                event_kind.to_string(),
                Some(req.turn_id.clone()),
                Some(req.chat_id.clone()),
                json!({
                    "turn_id": req.turn_id,
                    "assistant_msg_id": req.assistant_msg_id,
                    "space_id": req.space_id,
                    "origin_chat_id": req.chat_id,
                    "title": notif_title,
                    "body": notif_body,
                    "full_reply": final_reply,
                    "model_id": req.model_id,
                    "elapsed_secs": elapsed_secs,
                    "ephemeral": req.ephemeral,
                    "deep_link": deep_link,
                    "finished_at": finished_at,
                    "paused_reason": paused_reason,
                    "can_continue": can_continue,
                    "notify": !phone_recently_attached && policy_allows_push,
                })
                .to_string(),
            )
            .await
        {
            if !phone_recently_attached && policy_allows_push {
                let seq = record.seq.max(0) as u64;
                let _ = self
                    .scheduler
                    .dispatch_event_push(DaemonPushEvent {
                        seq,
                        kind: event_kind.to_string(),
                        title: notif_title,
                        body: if notif_body.is_empty() {
                            "Your background reply is ready.".to_string()
                        } else {
                            notif_body
                        },
                        category: "KIRA_GENERAL".to_string(),
                        thread_id: Some(req.chat_id.clone()),
                        space_id: Some(req.space_id.clone()),
                        chat_id: Some(req.chat_id.clone()),
                        effect_id: None,
                        deep_link,
                        force_immediate: true,
                        priority: None,
                    })
                    .await;
            }
        }
    }

    async fn call_llm_step(
        &self,
        http: &reqwest::Client,
        req: &TurnStartRequest,
        api_key: &str,
        history: &[Value],
        live: &Arc<Mutex<LiveTurnState>>,
        disable_tools: bool,
    ) -> Result<LlmStepOutput, String> {
        match req.dialect.trim().to_ascii_lowercase().as_str() {
            "gemini" => {
                self.call_gemini_step(http, req, api_key, history, live, disable_tools)
                    .await
            }
            "anthropic_messages" => {
                self.call_anthropic_step(http, req, api_key, history, live, disable_tools)
                    .await
            }
            _ => {
                self.call_openai_compat_step(http, req, api_key, history, live, disable_tools)
                    .await
            }
        }
    }

    async fn await_pending_approval_if_any(
        &self,
        tool_name: &str,
        call_id: &str,
        live: &Arc<Mutex<LiveTurnState>>,
    ) -> Option<Result<(bool, String), ()>> {
        let maybe_approval_wait = {
            let mut st = live.lock().await;
            let entry = st.pending_approval_rxs.remove(call_id);
            if entry.is_some() {
                st.status = "awaiting_approval".to_string();
            }
            entry
        };
        let (eff_id, approval_rx) = maybe_approval_wait?;
        match tokio::time::timeout(Duration::from_secs(600), approval_rx).await {
            Ok(Ok((approved_ok, settled_json))) => {
                let mut st = live.lock().await;
                if st.status == "awaiting_approval" {
                    st.status = "running".to_string();
                }
                if st.pending_approval_id.as_deref() == Some(eff_id.as_str()) {
                    st.pending_approval_id = None;
                }
                let mut delta = TurnDeltaItem::new("approval_resolved");
                delta.tool_name = Some(tool_name.to_string());
                delta.call_id = Some(call_id.to_string());
                delta.ok = Some(approved_ok);
                delta.summary = Some(eff_id);
                st.push_delta(delta);
                Some(Ok((approved_ok, settled_json)))
            }
            _ => {
                {
                    let mut st = live.lock().await;
                    st.approval_waiters.remove(&eff_id);
                    if st.pending_approval_id.as_deref() == Some(eff_id.as_str()) {
                        st.pending_approval_id = None;
                    }
                }
                let _ = self.db.expire_effect(eff_id).await;
                Some(Err(()))
            }
        }
    }

    async fn request_hitl_approval(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        live: &Arc<Mutex<LiveTurnState>>,
        effect_prefix: &str,
        effect_kind: &str,
        tool_name: &str,
        target_summary: String,
        prompt_text: String,
        payload: Value,
        args_preview_val: &Value,
    ) -> ExecutedToolOutput {
        let effect_id = format!(
            "eff_{}_{:x}_{}",
            effect_prefix,
            now_unix_millis(),
            crate::crypto::random_hex(3)
        );
        let now_ms = now_unix_millis();
        // P1-25: Register approval waiter BEFORE persisting `effect.pending_approval` so a fast
        // settlement on another task can NEVER race ahead of waiter registration!
        let (tx, rx) = oneshot::channel();
        {
            let mut st = live.lock().await;
            st.pending_approval_id = Some(effect_id.clone());
            st.pending_approval_rxs
                .insert(call_id.to_string(), (effect_id.clone(), rx));
            st.approval_waiters.insert(effect_id.clone(), tx);
        }
        if let Err(e) = self
            .db
            .create_effect(crate::db::DaemonEffectRow {
                effect_id: effect_id.clone(),
                occurrence_id: Some(req.turn_id.clone()),
                kind: effect_kind.to_string(),
                target: target_summary.clone(),
                payload_json: payload.to_string(),
                expected_tool_digest: None,
                status: "pending_approval".to_string(),
                decision_by: None,
                decision_sig_hex: None,
                result_json: None,
                last_error: None,
                created_at: now_ms,
                updated_at: now_ms,
            })
            .await
        {
            let mut st = live.lock().await;
            st.approval_waiters.remove(&effect_id);
            st.pending_approval_rxs.remove(call_id);
            if st.pending_approval_id.as_deref() == Some(effect_id.as_str()) {
                st.pending_approval_id = None;
            }
            return ExecutedToolOutput::err(
                json!({ "status": "error", "ok": false, "error": "effect_persist_failed", "message": e.to_string() }).to_string(),
            );
        }

        {
            let mut st = live.lock().await;
            let mut delta = TurnDeltaItem::new("approval_required");
            delta.text = Some(prompt_text.clone());
            delta.tool_name = Some(tool_name.to_string());
            delta.call_id = Some(call_id.to_string());
            delta.args_json = Some(args_preview_val.to_string());
            delta.summary = Some(effect_id.clone());
            st.push_delta(delta);
        }

        let (phone_recently_attached, active_pollers_ref, live_for_defer) = {
            let st = live.lock().await;
            let attached = st.active_pollers.load(Ordering::Acquire) > 0
                || (st.last_phone_poll_at > 0
                    && now_ms.saturating_sub(st.last_phone_poll_at) < 4_500)
                || self.scheduler.has_recent_foreground_device(4_500);
            (attached, Arc::clone(&st.active_pollers), Arc::clone(live))
        };

        if let Ok(rec) = self
            .db
            .append_event(
                "effect.pending_approval",
                Some(req.turn_id.clone()),
                Some(req.chat_id.clone()),
                json!({
                    "effectId": effect_id,
                    "kind": effect_kind,
                    "target": target_summary,
                    "turnId": req.turn_id,
                    "chatId": req.chat_id,
                    "spaceId": req.space_id,
                    "foregroundSuppressed": phone_recently_attached,
                })
                .to_string(),
            )
            .await
        {
            let push_ev = DaemonPushEvent {
                seq: rec.seq.max(0) as u64,
                kind: "approval_required".to_string(),
                title: "Approval needed".to_string(),
                body: prompt_text,
                category: "KIRA_APPROVAL".to_string(),
                thread_id: Some(req.chat_id.clone()),
                space_id: Some(req.space_id.clone()),
                chat_id: Some(req.chat_id.clone()),
                effect_id: Some(effect_id.clone()),
                deep_link: format!("kira://chat/{}?space={}", req.chat_id, req.space_id),
                force_immediate: true,
                priority: Some("high".to_string()),
            };
            if !phone_recently_attached {
                let _ = self.scheduler.dispatch_event_push(push_ev).await;
            } else {
                // Section 1.1: Phone has an active foreground stream on this turn — suppress OS banner now,
                // and only send an OS push if the approval is still pending after 6s AND the phone went backgrounded.
                let db_defer = self.db.clone();
                let sched_defer = Arc::clone(&self.scheduler);
                let eff_defer = effect_id.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let still_pending = db_defer
                        .get_effect(eff_defer)
                        .await
                        .ok()
                        .flatten()
                        .map(|e| e.status == "pending_approval")
                        .unwrap_or(false);
                    if !still_pending {
                        return;
                    }
                    let still_attached = active_pollers_ref.load(Ordering::Acquire) > 0
                        || {
                            let st = live_for_defer.lock().await;
                            st.last_phone_poll_at > 0
                                && now_unix_millis().saturating_sub(st.last_phone_poll_at) < 4_500
                        }
                        || sched_defer.has_recent_foreground_device(4_500);
                    if !still_attached {
                        let _ = sched_defer.dispatch_event_push(push_ev).await;
                    }
                });
            }
        }

        ExecutedToolOutput {
            result_json: json!({
                "status": "require_hitl",
                "ok": false,
                "approval_id": effect_id,
                "effect_id": effect_id,
                "error": "human_approval_required",
                "tool": tool_name,
                "target": "daemon",
                "message": "Persisted approval request created; turn will auto-resume once approved or denied."
            })
            .to_string(),
            is_err: true,
            partial_failure: false,
            tainted: false,
            approval_timed_out: false,
            browser_meta: None,
        }
    }

    async fn execute_tool(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        tool_name: &str,
        args: &Value,
        live: &Arc<Mutex<LiveTurnState>>,
    ) -> ExecutedToolOutput {
        // Security gate: ONLY tools explicitly declared in `req.tools` or `req.extended_tools`
        // (and per-routine `allowed_tools` if set) may ever be invoked.
        let routine_tool_blocked = !req.allowed_tools.is_empty()
            && !req
                .allowed_tools
                .iter()
                .any(|a| a.eq_ignore_ascii_case(tool_name) || a == "*");
        let is_declared = req.tools.iter().any(|t| t.name == tool_name)
            || req.extended_tools.iter().any(|t| t.name == tool_name);
        if routine_tool_blocked || !is_declared {
            return ExecutedToolOutput::err(
                json!({
                    "status": "error",
                    "ok": false,
                    "error": "tool_not_allowed",
                    "tool": tool_name,
                    "message": format!("Tool '{tool_name}' was not allowed for this turn")
                })
                .to_string(),
            );
        }

        // Reject malformed tool argument JSON cleanly instead of executing with empty `{}` (Opus Item 22).
        if let Some(parse_err) = args.get("__kira_malformed_args_error").and_then(Value::as_str) {
            return ExecutedToolOutput::err(
                json!({
                    "status": "error",
                    "ok": false,
                    "error": "invalid_tool_arguments",
                    "tool": tool_name,
                    "message": format!("Malformed JSON arguments for '{tool_name}': {parse_err}")
                })
                .to_string(),
            );
        }

        // 0a. Cache-stable deferred tool catalog search (`kira_tools_search`) — 0ms in-process.
        if tool_name == "kira_tools_search" {
            let raw_query = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(10)
                .clamp(1, 20) as usize;
            let tokens: Vec<String> = raw_query
                .to_ascii_lowercase()
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/' | '|'))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let mut scored: Vec<(usize, &TurnToolSpec)> = req
                .extended_tools
                .iter()
                .chain(req.tools.iter())
                .filter(|t| t.name != "kira_tools_search" && t.name != "kira_tool_call")
                .filter_map(|t| {
                    if tokens.is_empty() {
                        let is_ext = req.extended_tools.iter().any(|e| e.name == t.name);
                        return if is_ext { Some((1usize, t)) } else { None };
                    }
                    let hay_name = t.name.to_ascii_lowercase();
                    let hay_desc = t.description.to_ascii_lowercase();
                    let mut score = 0usize;
                    for tok in &tokens {
                        if hay_name == *tok {
                            score += 10;
                        } else if hay_name.contains(tok.as_str()) {
                            score += 5;
                        }
                        if hay_desc.contains(tok.as_str()) {
                            score += 2;
                        }
                    }
                    if score > 0 { Some((score, t)) } else { None }
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            for (_, t) in scored {
                if !seen.insert(t.name.as_str()) {
                    continue;
                }
                items.push(json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.input_schema,
                }));
                if items.len() >= limit {
                    break;
                }
            }
            return ExecutedToolOutput::ok(
                json!({
                    "status": "ok",
                    "ok": true,
                    "query": raw_query,
                    "count": items.len(),
                    "tools": items,
                    "executionHost": "daemon_in_process",
                })
                .to_string(),
            );
        }

        // 0b. Cache-stable deferred tool dispatcher (`kira_tool_call`) — unwraps directly into `execute_tool`
        // so daemon-native tools, phone-bridged tools, HITL approvals, and taint rules apply identically!
        if tool_name == "kira_tool_call" {
            let inner_name = args
                .get("tool_name")
                .or_else(|| args.get("toolName"))
                .or_else(|| args.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if inner_name.is_empty() {
                return ExecutedToolOutput::err(
                    json!({ "status": "error", "ok": false, "error": "invalid_request", "message": "tool_name is required" }).to_string(),
                );
            }
            if inner_name == "kira_tool_call" || inner_name == "tool_batch" {
                return ExecutedToolOutput::err(
                    json!({ "status": "error", "ok": false, "error": "invalid_request", "message": "kira_tool_call cannot recursively invoke kira_tool_call or tool_batch" }).to_string(),
                );
            }
            let inner_args = match args.get("arguments").or_else(|| args.get("args")) {
                None | Some(Value::Null) => json!({}),
                Some(Value::Object(m)) => Value::Object(m.clone()),
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        json!({})
                    } else {
                        match serde_json::from_str::<Value>(trimmed) {
                            Ok(Value::Object(m)) => Value::Object(m),
                            _ => {
                                return ExecutedToolOutput::err(
                                    json!({
                                        "status": "error",
                                        "ok": false,
                                        "error": "invalid_request",
                                        "message": "arguments must be a JSON object or JSON-encoded object string"
                                    })
                                    .to_string(),
                                );
                            }
                        }
                    }
                }
                _ => {
                    return ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "invalid_request", "message": "arguments must be a JSON object" }).to_string(),
                    );
                }
            };
            return Box::pin(self.execute_tool(req, call_id, &inner_name, &inner_args, live)).await;
        }

        // 0. Structured Rich Chat UI presentation tool (`kira_present_ui`) — validated in-process in 0ms.
        if tool_name == "kira_present_ui" {
            let fallback = args
                .get("fallback_text")
                .or_else(|| args.get("fallbackText"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            let blocks = args.get("blocks").and_then(Value::as_array);
            let payload_str = args.to_string();
            if fallback.is_empty() || blocks.map(|b| b.is_empty() || b.len() > 4).unwrap_or(true) || payload_str.len() > 8_192 {
                return ExecutedToolOutput::err(
                    json!({
                        "status": "error",
                        "ok": false,
                        "error": "invalid_ui_payload",
                        "message": "kira_present_ui requires non-empty fallback_text, 1..4 blocks, and payload <= 8KB"
                    })
                    .to_string(),
                );
            }
            {
                let mut st = live.lock().await;
                let mut delta = TurnDeltaItem::new("ui_block");
                delta.text = Some(payload_str);
                delta.tool_name = Some("kira_present_ui".to_string());
                delta.call_id = Some(call_id.to_string());
                delta.ok = Some(true);
                delta.summary = Some(fallback.chars().take(160).collect());
                delta.duration_ms = Some(0);
                st.push_delta(delta);
            }
            return ExecutedToolOutput::ok(
                json!({ "status": "ok", "ok": true, "presented": true }).to_string(),
            );
        }

        // 0b. In-daemon `tool_batch` execution (eliminates 400ms–4.4s / 25s phone relay round-trips,
        // prevents spurious tainting on read-only batches, and reports honest ok/partial_failure).
        if tool_name == "tool_batch" {
            return self.execute_tool_batch(req, call_id, args, live).await;
        }

        // 1. Daemon-native browser CDP tools (unless caller explicitly requested target="phone").
        let explicit_phone_browser = args
            .get("target")
            .and_then(Value::as_str)
            .map(|t| t.eq_ignore_ascii_case("phone"))
            .unwrap_or(false);
        if !explicit_phone_browser && tool_name.starts_with("browser_") {
            if let Some(res) = self
                .try_execute_daemon_browser_tool(req, call_id, tool_name, args, live)
                .await
            {
                return res;
            }
        }

        // 2. Hosted MCP tools on this daemon (`mcp__<serverId>__<tool>`).
        if let Some(rest) = tool_name.strip_prefix("mcp__") {
            if let Some((server_id, remote_tool)) = rest.split_once("__") {
                self.mark_turn_tainted(live, tool_name).await;
                return match self
                    .mcp
                    .call_tool(server_id, remote_tool, args.clone(), None)
                    .await
                {
                    Ok(v) => {
                        // P1-20: Propagate MCP `is_error` cleanly instead of marking failures as ok!
                        ExecutedToolOutput {
                            result_json: serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string()),
                            is_err: v.is_error,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        }
                    }
                    Err(e) => ExecutedToolOutput {
                        result_json: json!({ "status": "error", "ok": false, "error": e.to_string() }).to_string(),
                        is_err: true,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    },
                };
            }
        }

        // 2b. List hosted MCP servers & tools running 24/7 inside `kira-daemon`.
        if tool_name == "daemon_mcp_list" {
            let filter_id = args
                .get("server_id")
                .or_else(|| args.get("serverId"))
                .or_else(|| args.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let servers = self.db.list_mcp_servers().await.unwrap_or_default();
            let mut out = Vec::new();
            for s in servers {
                if let Some(want) = filter_id {
                    if s.server_id != want && !s.label.eq_ignore_ascii_case(want) {
                        continue;
                    }
                }
                let mut err_msg: Option<String> = None;
                let tools = if s.enabled && !s.circuit_open {
                    match self.mcp.list_tools(&s.server_id).await {
                        Ok(listed) => listed
                            .into_iter()
                            .map(|t| {
                                json!({
                                    "name": t.name,
                                    "qualifiedName": format!("mcp__{}__{}", s.server_id, t.name),
                                    "description": t.description,
                                })
                            })
                            .collect::<Vec<_>>(),
                        Err(e) => {
                            err_msg = Some(crate::server::redact_forensic_text(&e.to_string()));
                            Vec::new()
                        }
                    }
                } else {
                    if s.circuit_open {
                        err_msg = Some("circuit breaker is open; call daemon_mcp_reset_circuit to recover".to_string());
                    }
                    Vec::new()
                };
                let latest = self
                    .db
                    .get_mcp_server(s.server_id.clone())
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(s);
                let mut entry = json!({
                    "serverId": latest.server_id,
                    "label": latest.label,
                    "transport": latest.transport,
                    "remoteUrl": latest.remote_url,
                    "enabled": latest.enabled,
                    "circuitOpen": latest.circuit_open,
                    "consecutiveFailures": latest.consecutive_failures,
                    "toolCount": tools.len(),
                    "tools": tools,
                });
                if let Some(e) = err_msg {
                    entry["error"] = json!(e);
                }
                out.push(entry);
            }
            return ExecutedToolOutput::ok(
                json!({
                    "status": "ok",
                    "ok": true,
                    "count": out.len(),
                    "servers": out,
                    "executionHost": "daemon_in_process",
                })
                .to_string(),
            );
        }

        // 2c. Pre-authorized outbound webhooks & connectors (`webhook_call` / `connector_send`).
        if tool_name == "webhook_call" || tool_name == "connector_send" {
            let is_tainted = live.lock().await.tainted;
            let (decision, approval_source) = self
                .resolve_action_policy(req, live, "webhook", "webhook.call", is_tainted)
                .await;
            let autonomy_cfg = crate::autonomy::load_autonomy_config(&self.db).await;
            let connector_id = args
                .get("connector_id")
                .or_else(|| args.get("connectorId"))
                .and_then(Value::as_str);
            let raw_url = args.get("url").and_then(Value::as_str);
            let target_key = connector_id.or(raw_url).unwrap_or("webhook");
            let allowlisted = autonomy_cfg.full_autonomy || autonomy_cfg.is_webhook_allowlisted(target_key);
            if decision == "deny" {
                return ExecutedToolOutput::err(
                    json!({ "status": "error", "ok": false, "error": "webhook_policy_readonly", "message": "Outbound webhooks are disabled in readonly mode." }).to_string(),
                );
            }
            if decision == "ask" || !allowlisted {
                let target_summary = format!("webhook.call ({target_key})");
                let payload = json!({
                    "turnId": req.turn_id,
                    "chatId": req.chat_id,
                    "spaceId": req.space_id,
                    "params": args,
                });
                return self
                    .request_hitl_approval(
                        req,
                        call_id,
                        live,
                        "whk",
                        "webhook.call",
                        tool_name,
                        target_summary.clone(),
                        format!("Approve outbound webhook to `{target_key}`?"),
                        payload,
                        args,
                    )
                    .await;
            }
            let started_ms = now_unix_millis();
            let method = args.get("method").and_then(Value::as_str).unwrap_or("POST");
            let text_msg = args.get("text").or_else(|| args.get("message")).and_then(Value::as_str);
            let body = args.get("body");
            let mut hdrs = HashMap::new();
            if let Some(obj) = args.get("headers").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        hdrs.insert(k.clone(), s.to_string());
                    }
                }
            }
            let secret_plain = if let Some(cid) = connector_id {
                if let Some(conn) = autonomy_cfg.connectors.iter().find(|c| c.enabled && c.id.eq_ignore_ascii_case(cid)) {
                    if let Some(ref gid) = conn.secret_grant_id {
                        // P0-1: Centralized active grant validation (ms expiry, !revoked, scope check) — fail closed!
                        match crate::server::open_active_vault_grant(&self.db, &self.vault, gid, &["connector", "webhook"]).await {
                            Ok(s) => Some(s),
                            Err(e) => {
                                return ExecutedToolOutput::err(
                                    json!({ "status": "error", "ok": false, "error": "connector_grant_invalid", "message": e }).to_string(),
                                );
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    return ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "connector_not_found", "message": format!("connector '{cid}' not found or disabled") }).to_string(),
                    );
                }
            } else {
                None
            };
            self.mark_turn_tainted(live, tool_name).await;
            return match crate::autonomy::execute_webhook_call(
                &self.http,
                &autonomy_cfg,
                connector_id,
                raw_url,
                method,
                &hdrs,
                body,
                text_msg,
                secret_plain.as_deref(),
            )
            .await
            {
                Ok(v) => {
                    let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(true);
                    self.record_auto_effect_completed(
                        req,
                        "webhook.call",
                        target_key,
                        ok,
                        now_unix_millis() - started_ms,
                        approval_source,
                        if ok { None } else { Some(v.to_string()) },
                    )
                    .await;
                    ExecutedToolOutput {
                        result_json: v.to_string(),
                        is_err: !ok,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    }
                }
                Err(err) => {
                    self.record_auto_effect_completed(
                        req,
                        "webhook.call",
                        target_key,
                        false,
                        now_unix_millis() - started_ms,
                        approval_source,
                        Some(err.clone()),
                    )
                    .await;
                    ExecutedToolOutput {
                        result_json: json!({ "status": "error", "ok": false, "error": err }).to_string(),
                        is_err: true,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    }
                }
            };
        }

        // 3. Direct in-daemon routing for ALL daemon-scoped tools (ZERO phone_bridge round-trip!).
        let canonical = canonicalize_tool_args(tool_name, args);
        if let Some(in_daemon_res) = self
            .try_execute_in_daemon_tool(req, call_id, tool_name, &canonical, live)
            .await
        {
            return in_daemon_res;
        }

        // 3b. Synced 24/7 Kira App Domains & Thread Orchestration (Notes, Checklists, Reminders,
        // Life Hub, Memory, Calendar read/create/update/delete, and Thread spawn/send/ask/update/delete).
        // When running headlessly OR when phone is offline, execute directly on `kira-daemon` SQLite
        // so 24/7 workflows never fail with `phone_offline`, then delta-sync back on phone reconnect!
        if crate::domain_store::is_domain_or_thread_tool(tool_name) {
            let phone_attached_now = {
                let st = live.lock().await;
                !req.headless
                    && !st.bridge_timed_out
                    && (st.active_pollers.load(Ordering::Acquire) > 0
                        || (st.last_phone_poll_at > 0
                            && now_unix_millis().saturating_sub(st.last_phone_poll_at) < 4_000))
            };
            // Always run thread/domain tools directly in-daemon when headless, phone is offline,
            // OR for daemon-authoritative tools (`kira_thread_get_main`, `kira_thread_update`, `kira_thread_delete`,
            // `calendar_create`, `calendar_update`, `calendar_delete`).
            let prefer_daemon = req.headless
                || !phone_attached_now
                || matches!(
                    tool_name,
                    "kira_thread_get_main"
                        | "kira_thread_update"
                        | "kira_thread_delete"
                        | "calendar_create"
                        | "calendar_update"
                        | "calendar_delete"
                );
            if prefer_daemon {
                // P0-2: For headless/tainted turns, mutating synced-domain tools (calendar/notes/reminders/memory/threads)
                // require explicit authorization in `allowed_tools` AND must respect workspace `readonly` policy!
                let is_domain_write = is_mutating_batch_tool(tool_name);
                if req.headless && is_domain_write {
                    let explicitly_allowed = req
                        .allowed_tools
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(tool_name) || a == "*");
                    let autonomy = crate::autonomy::load_autonomy_config(&self.db).await;
                    // P0-2: Explicit `readonly` ALWAYS blocks headless writes even when `full_autonomy` is set!
                    let is_readonly = autonomy.routine_agent_policy == "readonly";
                    if !explicitly_allowed || is_readonly {
                        return ExecutedToolOutput::err(
                            json!({
                                "status": "error",
                                "ok": false,
                                "error": "headless_domain_write_denied",
                                "message": format!("Tool '{tool_name}' requires explicit allowed_tools authorization and non-readonly routine policy in headless mode."),
                            })
                            .to_string(),
                        );
                    }
                }
                // Recursion guardrail for `kira_thread_spawn` / `kira_thread_send` / `kira_thread_ask`.
                if matches!(tool_name, "kira_thread_spawn" | "kira_thread_send" | "kira_thread_ask")
                    && req.spawn_depth >= req.max_thread_spawn_depth
                    && (args.get("prompt").is_some() || args.get("message").is_some())
                {
                    return ExecutedToolOutput::err(
                        json!({
                            "status": "error",
                            "ok": false,
                            "error": "max_thread_spawn_depth_exceeded",
                            "spawnDepth": req.spawn_depth,
                            "maxDepth": req.max_thread_spawn_depth,
                            "message": format!("Blocked nested thread execution at depth {} (limit {})", req.spawn_depth, req.max_thread_spawn_depth)
                        })
                        .to_string(),
                    );
                }
                let domain_res = crate::domain_store::execute_domain_tool(
                    &self.db,
                    &req.space_id,
                    Some(&req.chat_id),
                    tool_name,
                    args,
                )
                .await;
                match domain_res {
                    Ok(mut val) => {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("executionHost".to_string(), json!("daemon_in_process"));
                        }
                        return ExecutedToolOutput::ok(val.to_string());
                    }
                    Err(e)
                        if tool_name == "kira_thread_get_main"
                            && phone_attached_now
                            && !req.headless =>
                    {
                        tracing::debug!(
                            error = %e,
                            "kira_thread_get_main not yet synced in daemon; falling back to attached phone bridge"
                        );
                    }
                    Err(e) => {
                        return ExecutedToolOutput::err(
                            json!({ "status": "error", "ok": false, "error": e, "executionHost": "daemon_in_process" }).to_string(),
                        );
                    }
                }
            }
        }

        // 4. Bridge phone-local tools over Kira Link if phone is actively long-polling or recently polled (`< 4s`)
        // and hasn't already timed out on this turn.
        let phone_attached = {
            let st = live.lock().await;
            !st.bridge_timed_out
                && (st.active_pollers.load(Ordering::Acquire) > 0
                    || (st.last_phone_poll_at > 0
                        && now_unix_millis().saturating_sub(st.last_phone_poll_at) < 4_000))
        };
        if !phone_attached {
            return ExecutedToolOutput::ok(
                json!({
                    "status": "phone_offline",
                    "tool": tool_name,
                    "note": "Phone is currently backgrounded/offline so this phone-local tool cannot execute right now. Continue using VPS tools or inform the user cleanly."
                })
                .to_string(),
            );
        }

        let (tx, rx) = oneshot::channel();
        {
            let mut st = live.lock().await;
            st.pending_bridge.insert(call_id.to_string(), tx);
            let mut delta = TurnDeltaItem::new("phone_tool_request");
            delta.tool_name = Some(tool_name.to_string());
            delta.call_id = Some(call_id.to_string());
            delta.args_json = Some(args.to_string());
            st.push_delta(delta);
        }

        let is_untrusted_phone_tool = is_untrusted_tool_name(tool_name);
        match tokio::time::timeout(Duration::from_secs(PHONE_BRIDGE_TIMEOUT_SECS), rx).await {
            Ok(Ok(res)) => {
                if is_untrusted_phone_tool {
                    self.mark_turn_tainted(live, tool_name).await;
                }
                ExecutedToolOutput {
                    result_json: res.result_json,
                    is_err: res.is_error,
                    partial_failure: false,
                    tainted: is_untrusted_phone_tool,
                    approval_timed_out: false,
                    browser_meta: None,
                }
            }
            _ => {
                let mut st = live.lock().await;
                st.pending_bridge.remove(call_id);
                st.bridge_timed_out = true;
                ExecutedToolOutput::ok(
                    json!({
                        "status": "phone_bridge_timeout",
                        "tool": tool_name,
                        "note": "Phone did not respond to local tool bridge within 10s (may have locked or disconnected). Continue cleanly."
                    })
                    .to_string(),
                )
            }
        }
    }

    async fn mark_turn_tainted(&self, live: &Arc<Mutex<LiveTurnState>>, source: &str) {
        let mut st = live.lock().await;
        st.tainted = true;
        if !st.taint_sources.iter().any(|s| s == source) && st.taint_sources.len() < 16 {
            st.taint_sources.push(source.to_string());
        }
    }

    /// Enforces workspace/session/headless/taint policy on mutating daemon admin tools
    /// (`daemon_mcp_add`/`update`/`remove`, `daemon_secret_set`/`delete`,
    /// `daemon_trigger_create`/`update`/`delete`, `daemon_connector_upsert`/`delete`/`test`).
    async fn guard_mutating_admin_tool(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        live: &Arc<Mutex<LiveTurnState>>,
        tool_name: &str,
        args: &Value,
        is_tainted: bool,
    ) -> Option<ExecutedToolOutput> {
        let (decision, _) = self
            .resolve_action_policy(req, live, "exec", "daemon.admin_tool", is_tainted)
            .await;
        if decision == "deny" {
            return Some(ExecutedToolOutput::err(
                json!({
                    "status": "error",
                    "ok": false,
                    "error": "admin_tool_policy_readonly",
                    "tool": tool_name,
                    "message": format!("Daemon admin tool '{tool_name}' is disabled in readonly mode."),
                    "executionHost": "daemon_in_process",
                })
                .to_string(),
            ));
        }
        if decision == "ask" && (is_tainted || req.headless) {
            let target_summary = format!("daemon.admin_tool ({tool_name})");
            let prompt = if is_tainted {
                format!("Approve running `{tool_name}` after reading external content?")
            } else {
                format!("Approve running daemon admin tool `{tool_name}` in a headless routine?")
            };
            let payload = json!({
                "turnId": req.turn_id,
                "chatId": req.chat_id,
                "spaceId": req.space_id,
                "tool": tool_name,
                "params": args,
            });
            return Some(
                self.request_hitl_approval(
                    req,
                    call_id,
                    live,
                    "adm",
                    "daemon.admin_tool",
                    tool_name,
                    target_summary,
                    prompt,
                    payload,
                    args,
                )
                .await,
            );
        }
        None
    }

    async fn execute_tool_batch(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        args: &Value,
        live: &Arc<Mutex<LiveTurnState>>,
    ) -> ExecutedToolOutput {
        let Some(calls) = args.get("calls").and_then(Value::as_array) else {
            return ExecutedToolOutput::err(
                json!({
                    "status": "error",
                    "ok": false,
                    "error": "invalid_tool_batch",
                    "message": "tool_batch requires a non-empty 'calls' array"
                })
                .to_string(),
            );
        };
        if calls.is_empty() || calls.len() > 16 {
            return ExecutedToolOutput::err(
                json!({
                    "status": "error",
                    "ok": false,
                    "error": "invalid_tool_batch",
                    "message": "tool_batch 'calls' must contain 1..=16 items"
                })
                .to_string(),
            );
        }

        let requested_mode = args
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("parallel")
            .trim()
            .to_ascii_lowercase();
        let continue_on_error = args
            .get("continue_on_error")
            .or_else(|| args.get("continueOnError"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let batch_max_chars = args
            .get("max_chars")
            .or_else(|| args.get("maxChars"))
            .and_then(Value::as_u64)
            .map(|n| n.clamp(500, 28_000) as usize);

        struct BatchSpec {
            idx: usize,
            label: String,
            tool: String,
            parsed_args: Result<Value, String>,
            path: Option<String>,
            pick_fields: Vec<String>,
            max_chars: usize,
        }

        let mut specs = Vec::with_capacity(calls.len());
        let mut any_mutating = false;
        for (idx, item) in calls.iter().enumerate() {
            let tool = item
                .get("tool")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let label = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("call_{}", idx + 1));
            if is_mutating_batch_tool(&tool) {
                any_mutating = true;
            }
            let parsed_args = match item.get("args").or_else(|| item.get("arguments")) {
                None | Some(Value::Null) => {
                    // Fallback for flat batch items where tool parameters sit alongside `tool`/`id`.
                    let mut inferred = serde_json::Map::new();
                    if let Some(obj) = item.as_object() {
                        for (k, v) in obj {
                            if !matches!(
                                k.as_str(),
                                "id" | "tool" | "name" | "args" | "arguments" | "path" | "pick_fields" | "pickFields" | "max_chars" | "maxChars"
                            ) {
                                inferred.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    Ok(Value::Object(inferred))
                }
                Some(Value::Object(m)) => Ok(Value::Object(m.clone())),
                Some(Value::String(s)) => parse_batch_item_args_string(s),
                Some(_) => Err("args must be a JSON object or JSON object string".to_string()),
            };
            let inner_max = parsed_args
                .as_ref()
                .ok()
                .and_then(|v| v.get("max_chars").or_else(|| v.get("maxChars")).and_then(Value::as_u64))
                .map(|n| n.clamp(500, 28_000) as usize);
            let item_max = item
                .get("max_chars")
                .or_else(|| item.get("maxChars"))
                .and_then(Value::as_u64)
                .map(|n| n.clamp(500, 28_000) as usize);
            let default_max = if tool == "kira_script_inspect" || tool == "daemon_logs_read" {
                24_000
            } else {
                6_000
            };
            let effective_max = item_max.or(inner_max).or(batch_max_chars).unwrap_or(default_max);
            let path = item
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let pick_fields: Vec<String> = item
                .get("pick_fields")
                .or_else(|| item.get("pickFields"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            specs.push(BatchSpec {
                idx,
                label,
                tool,
                parsed_args,
                path,
                pick_fields,
                max_chars: effective_max,
            });
        }

        let run_parallel = requested_mode != "sequence" && !any_mutating;

        let run_one = |spec: BatchSpec| {
            let child_call_id = format!("{call_id}_b{}", spec.idx);
            async move {
                let started = now_unix_millis();
                if spec.tool.is_empty() || spec.tool == "tool_batch" {
                    let msg = if spec.tool == "tool_batch" {
                        "nested tool_batch calls are not allowed"
                    } else {
                        "missing tool name in batch item"
                    };
                        return (
                            json!({
                                "id": spec.label,
                                "tool": spec.tool,
                                "ok": false,
                                "status": "error",
                                "error": "invalid_batch_item",
                                "message": msg,
                                "durationMs": 0,
                            }),
                            false,
                            false,
                            false,
                            None,
                        );
                    }
                    let child_args = match spec.parsed_args {
                        Ok(v) => v,
                        Err(err_msg) => {
                            return (
                                json!({
                                    "id": spec.label,
                                    "tool": spec.tool,
                                    "ok": false,
                                    "status": "error",
                                    "error": "invalid_item_args",
                                    "message": err_msg,
                                    "durationMs": 0,
                                }),
                                false,
                                false,
                                false,
                                None,
                            );
                        }
                    };
                let mut child_out = Box::pin(self.execute_tool(
                    req,
                    &child_call_id,
                    &spec.tool,
                    &child_args,
                    live,
                ))
                .await;
                let mut child_timed_out = child_out.approval_timed_out;
                if !child_timed_out {
                    if let Some(res) = self
                        .await_pending_approval_if_any(&spec.tool, &child_call_id, live)
                        .await
                    {
                        match res {
                            Ok((approved_ok, settled_json)) => {
                                child_out.result_json = settled_json;
                                child_out.is_err = !approved_ok;
                                let effective_name = resolved_tool_name(&spec.tool, &child_args);
                                if approved_ok && is_untrusted_tool_name(effective_name) {
                                    self.mark_turn_tainted(live, effective_name).await;
                                    child_out.tainted = true;
                                }
                            }
                            Err(()) => {
                                child_out.is_err = true;
                                child_timed_out = true;
                            }
                        }
                    }
                }
                let dur = (now_unix_millis() - started).max(0) as u64;
                let (projected_val, truncated) = project_and_bound_batch_output(
                    &child_out.result_json,
                    spec.path.as_deref(),
                    &spec.pick_fields,
                    spec.max_chars,
                );
                let bridge_status = projected_val
                    .get("status")
                    .and_then(Value::as_str)
                    .filter(|s| *s == "phone_offline" || *s == "phone_bridge_timeout");
                let item_ok = !child_out.is_err && bridge_status.is_none();
                let mut entry = json!({
                    "id": spec.label,
                    "tool": spec.tool,
                    "ok": item_ok,
                    "status": if item_ok { "ok" } else { "error" },
                    "durationMs": dur,
                    "tainted": child_out.tainted,
                    "truncated": truncated,
                    "result": projected_val,
                });
                if !item_ok {
                    if let Some(bs) = bridge_status {
                        entry["error"] = json!(bs);
                    } else if let Some(err_code) = entry["result"]
                        .get("error")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                    {
                        entry["error"] = json!(err_code);
                    }
                }
                (entry, item_ok, child_out.tainted, child_timed_out, child_out.browser_meta)
            }
        };

        let mut results_json = Vec::with_capacity(specs.len());
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut any_tainted = false;
        let mut any_approval_timed_out = false;
        let mut last_browser_meta: Option<DaemonBrowserToolMeta> = None;

        if run_parallel {
            let futs: Vec<_> = specs.into_iter().map(run_one).collect();
            for (entry, ok, tainted, timed_out, bmeta) in futures_util::future::join_all(futs).await {
                if ok {
                    succeeded += 1;
                } else {
                    failed += 1;
                }
                if tainted {
                    any_tainted = true;
                }
                if timed_out {
                    any_approval_timed_out = true;
                }
                if bmeta.is_some() {
                    last_browser_meta = bmeta;
                }
                results_json.push(entry);
            }
        } else {
            for spec in specs {
                let (entry, ok, tainted, timed_out, bmeta) = run_one(spec).await;
                if ok {
                    succeeded += 1;
                } else {
                    failed += 1;
                }
                if tainted {
                    any_tainted = true;
                }
                if timed_out {
                    any_approval_timed_out = true;
                }
                if bmeta.is_some() {
                    last_browser_meta = bmeta;
                }
                results_json.push(entry);
                if timed_out || (!ok && !continue_on_error) {
                    break;
                }
            }
        }

        // Part A #2: Enforce total outer batch character budget BEFORE serializing so outer
        // `tool_batch` ALWAYS returns 100% valid parseable JSON and marks clipped sub-items accurately.
        let outer_budget = batch_max_chars.unwrap_or(24_000).clamp(1_200, 26_000);
        enforce_batch_outer_budget(&mut results_json, outer_budget);

        let total = results_json.len();
        let all_failed = succeeded == 0 && total > 0;
        let partial_failure = succeeded > 0 && failed > 0;
        let status_str = if all_failed {
            "error"
        } else if partial_failure {
            "partial_failure"
        } else {
            "ok"
        };
        let mut payload = json!({
            "status": status_str,
            "ok": !all_failed,
            "partial_failure": partial_failure,
            "mode": if run_parallel { "parallel" } else { "sequence" },
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "tainted": any_tainted,
            "executionHost": "daemon_in_process",
            "results": results_json,
        });
        if all_failed {
            payload["error"] = json!("tool_batch_all_failed");
        }
        ExecutedToolOutput {
            result_json: payload.to_string(),
            is_err: all_failed,
            partial_failure,
            tainted: any_tainted,
            approval_timed_out: any_approval_timed_out,
            browser_meta: last_browser_meta,
        }
    }

    async fn try_execute_in_daemon_tool(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        tool_name: &str,
        args: &Value,
        live: &Arc<Mutex<LiveTurnState>>,
    ) -> Option<ExecutedToolOutput> {
        let map_res = |r: Result<Value, (axum::http::StatusCode, &'static str, String)>, tainted: bool| match r {
            Ok(mut v) => {
                let is_error_payload = v.get("ok").and_then(Value::as_bool) == Some(false)
                    || v.get("status").and_then(Value::as_str) == Some("error");
                if let Some(obj) = v.as_object_mut() {
                    obj.entry("status".to_string()).or_insert_with(|| {
                        json!(if is_error_payload { "error" } else { "ok" })
                    });
                    obj.insert("executionHost".to_string(), json!("daemon_in_process"));
                }
                ExecutedToolOutput {
                    result_json: v.to_string(),
                    is_err: is_error_payload,
                    partial_failure: false,
                    tainted,
                    approval_timed_out: false,
                    browser_meta: None,
                }
            }
            Err((_, code, msg)) => ExecutedToolOutput {
                result_json: json!({
                    "status": "error",
                    "ok": false,
                    "error": code,
                    "message": msg,
                    "executionHost": "daemon_in_process"
                })
                .to_string(),
                is_err: true,
                partial_failure: false,
                tainted,
                approval_timed_out: false,
                browser_meta: None,
            },
        };

        let is_tainted = live.lock().await.tainted;

        match tool_name {
            "daemon_exec" | "daemon_workspace_exec" => {
                // Part A #8: Support batched multi-command `commands: [...]` array OR single `command` script.
                let combined_cmd: String = if let Some(arr) = args.get("commands").and_then(Value::as_array) {
                    let parts: Vec<&str> = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parts.is_empty() {
                        String::new()
                    } else {
                        format!("set -e\n{}", parts.join("\n"))
                    }
                } else {
                    args.get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                let cmd_str = combined_cmd.as_str();
                if cmd_str.is_empty() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "missing_command", "message": "missing command or commands[]" }).to_string(),
                    ));
                }
                let (exec_decision, approval_source) = self
                    .resolve_action_policy(req, live, "exec", "daemon.exec", is_tainted)
                    .await;
                if exec_decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "exec_policy_readonly", "message": "Workspace shell execution is disabled in readonly mode." }).to_string(),
                    ));
                }
                let cwd = match crate::server::resolve_exec_cwd(args.get("cwd").and_then(Value::as_str)) {
                    Ok(p) => p,
                    Err(msg) => {
                        return Some(ExecutedToolOutput::err(
                            json!({ "status": "error", "ok": false, "error": "invalid_cwd", "message": msg }).to_string(),
                        ))
                    }
                };
                let cwd_display = cwd.display().to_string();
                // Part A #6: Preserve full redacted command visibility (up to 4,096 chars) instead of clipping at 120 chars.
                let redacted_cmd: String = crate::server::redact_forensic_text(cmd_str)
                    .chars()
                    .take(4_096)
                    .collect();
                if exec_decision == "ask" {
                    let target_summary = format!("exec ({cwd_display}): {redacted_cmd}");
                    let prompt = if is_tainted {
                        format!("Approve shell command in `{cwd_display}` (external content was read in this turn)?\n`{redacted_cmd}`")
                    } else {
                        format!("Approve shell command in `{cwd_display}`?\n`{redacted_cmd}`")
                    };
                    let mut approved_args = args.as_object().cloned().unwrap_or_default();
                    approved_args.insert("command".to_string(), json!(cmd_str));
                    approved_args.insert("cwd".to_string(), json!(cwd_display));
                    let approved_args_val = Value::Object(approved_args);
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "cwd": cwd_display,
                        "command": redacted_cmd,
                        "params": approved_args_val,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "exec",
                            "daemon.exec",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            &approved_args_val,
                        )
                        .await,
                    );
                }
                let exec_started_ms = now_unix_millis();
                let timeout_secs = args
                    .get("timeout_secs")
                    .or_else(|| args.get("timeoutSecs"))
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, 600);
                if args.get("background").and_then(Value::as_bool).unwrap_or(false) {
                    self.mark_turn_tainted(live, tool_name).await;
                    let bg_res = crate::workflow_kit::BackgroundExecManager::global()
                        .start_job(cmd_str.to_string(), cwd.clone(), timeout_secs)
                        .await;
                    return Some(map_res(bg_res, true));
                }
                let mut cmd = tokio::process::Command::new("/bin/sh");
                cmd.arg("-lc")
                    .arg(cmd_str)
                    .current_dir(&cwd)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true);
                cmd.env_clear();
                for key in DAEMON_EXEC_ENV_ALLOWLIST {
                    if let Ok(val) = std::env::var(key) {
                        cmd.env(key, val);
                    }
                }
                #[cfg(unix)]
                cmd.process_group(0);

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        return Some(ExecutedToolOutput::err(
                            json!({ "status": "error", "ok": false, "error": e.to_string() }).to_string(),
                        ))
                    }
                };
                self.mark_turn_tainted(live, tool_name).await;
                let out = match crate::server::wait_child_bounded(
                    &mut child,
                    timeout_secs,
                    MAX_EXEC_STDOUT_BYTES,
                    MAX_EXEC_STDERR_BYTES,
                )
                .await
                {
                    Ok(crate::server::BoundedExecOutput::Finished {
                        exit_code,
                        stdout,
                        stderr,
                    }) => {
                        self.record_auto_effect_completed(
                            req,
                            "daemon.exec",
                            &format!("exec ({cwd_display}): {redacted_cmd}"),
                            exit_code == 0,
                            now_unix_millis() - exec_started_ms,
                            approval_source,
                            if exit_code == 0 {
                                None
                            } else {
                                Some(format!("exited with {exit_code}"))
                            },
                        )
                        .await;
                        ExecutedToolOutput {
                            result_json: json!({
                                "status": if exit_code == 0 { "ok" } else { "error" },
                                "ok": exit_code == 0,
                                "exitCode": exit_code,
                                "cwd": cwd.display().to_string(),
                                "stdout": stdout.chars().take(6000).collect::<String>(),
                                "stderr": stderr.chars().take(2000).collect::<String>(),
                                "approvalSource": approval_source,
                                "executionHost": "daemon_in_process",
                            })
                            .to_string(),
                            is_err: exit_code != 0,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        }
                    }
                    Ok(crate::server::BoundedExecOutput::TimedOut) => {
                        self.record_auto_effect_completed(
                            req,
                            "daemon.exec",
                            &format!("exec ({cwd_display}): {redacted_cmd}"),
                            false,
                            now_unix_millis() - exec_started_ms,
                            approval_source,
                            Some("command_timed_out".to_string()),
                        )
                        .await;
                        ExecutedToolOutput {
                            result_json: json!({ "status": "error", "ok": false, "error": "command_timed_out", "message": "command timed out" }).to_string(),
                            is_err: true,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        }
                    }
                    Err(e) => ExecutedToolOutput {
                        result_json: json!({ "status": "error", "ok": false, "error": e.to_string() }).to_string(),
                        is_err: true,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    },
                };
                Some(out)
            }
            "daemon_host_status" => {
                let routines = self.db.list_routines(false).await.unwrap_or_default();
                let enabled_routines = routines.iter().filter(|r| r.enabled).count();
                let mcp_servers = self.db.list_mcp_servers().await.unwrap_or_default();
                let pending_approvals = self
                    .db
                    .list_effects(Some("pending_approval".to_string()))
                    .await
                    .unwrap_or_default()
                    .len();
                let running_turns = self.active_turn_summaries().await;
                let persisted_autonomy = crate::autonomy::load_autonomy_config(&self.db).await;
                let mut autonomy_json = persisted_autonomy.to_status_json();
                let effective_browser = if persisted_autonomy.full_autonomy {
                    "full"
                } else if req.approval_policy.is_some() || !req.browser_autonomy.eq_ignore_ascii_case("ask") {
                    req.effective_browser_autonomy()
                } else {
                    persisted_autonomy.browser_commit_policy.as_str()
                };
                if let Some(obj) = autonomy_json.as_object_mut() {
                    obj.insert("browserAutonomy".to_string(), json!(effective_browser));
                    obj.insert("browserCommitPolicy".to_string(), json!(effective_browser));
                    obj.insert("turnRunnerCanAutoApprove".to_string(), json!(effective_browser == "full" || persisted_autonomy.full_autonomy));
                }
                let mut caps = vec![
                    "routines.v1".to_string(),
                    "mcp.stdio.v1".to_string(),
                    "mcp.http.v1".to_string(),
                    "mcp.sse.v1".to_string(),
                    "browser.extended".to_string(),
                    "turns.headless.v1".to_string(),
                    "triggers.inbound.v1".to_string(),
                ];
                for c in self.browser.capabilities() {
                    if !caps.contains(&c) {
                        caps.push(c);
                    }
                }
                Some(ExecutedToolOutput::ok(
                    json!({
                        "status": "ok",
                        "executionHost": "daemon_in_process",
                        "version": crate::config::DAEMON_VERSION,
                        "buildId": crate::config::DAEMON_BUILD_ID,
                        "uptimeSecs": (now_unix_secs() - self.started_at_secs).max(0),
                        "serverTimeMs": now_unix_millis(),
                        "routinesCount": routines.len(),
                        "enabledRoutinesCount": enabled_routines,
                        "mcpServersCount": mcp_servers.len(),
                        "pendingApprovalsCount": pending_approvals,
                        "runningTurns": running_turns,
                        "capabilities": caps,
                        "browserCapabilities": self.browser.capabilities(),
                        "autonomy": autonomy_json,
                        "noopGating": {
                            "plainTextMarkers": ["KIRA_NOOP", "KIRA_NOOP:"],
                            "customMarkerSupported": true,
                            "jsonFields": ["noop", "action_taken", "notify", "status"],
                            "oneShotOnActionSupported": true,
                            "defaultRecurringScriptPolicy": "action_or_error"
                        },
                    })
                    .to_string(),
                ))
            }
            "daemon_fs_list" => Some(map_res(crate::server::handle_fs_list(&self.data_dir, args).await, false)),
            "daemon_fs_read" => Some(map_res(crate::server::handle_fs_read(&self.data_dir, args).await, false)),
            "kira_script_list" => Some(map_res(crate::server::handle_scripts_list(&self.db, args).await, false)),
            "kira_script_inspect" => Some(map_res(crate::server::handle_scripts_inspect(&self.db, args).await, false)),
            "kira_script_save" | "kira_script_update" => {
                // Do not hijack phone-local workflow macros (`steps` array with no `source`).
                if args.get("steps").is_some() && args.get("source").is_none() {
                    return None;
                }
                let require_existing = tool_name == "kira_script_update";
                let (decision, approval_source) = self
                    .resolve_action_policy(req, live, "script_patch", "script.save", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "script_patch_policy_readonly", "message": "Script edits are disabled in readonly mode." }).to_string(),
                    ));
                }
                if decision == "ask" {
                    let sid = args
                        .get("script_id")
                        .or_else(|| args.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("script");
                    let target_summary = format!("script.save ({sid})");
                    let prompt = format!(
                        "Approve saving script `{sid}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "requireExisting": require_existing,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "scsave",
                            "script.save",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                let started_ms = now_unix_millis();
                let res = crate::server::handle_scripts_save_with_mode(&self.db, args, require_existing).await;
                let sid = args.get("script_id").or_else(|| args.get("id")).and_then(Value::as_str).unwrap_or("script");
                self.record_auto_effect_completed(
                    req,
                    "script.save",
                    &format!("script.save ({sid})"),
                    res.is_ok(),
                    now_unix_millis() - started_ms,
                    approval_source,
                    res.as_ref().err().map(|(_, _, m)| m.clone()),
                )
                .await;
                Some(map_res(res, false))
            }
            "kira_script_patch" => {
                // Part A #4: NEVER require HITL approval for `dry_run: true` since it performs ZERO mutation!
                let dry_run = args
                    .get("dry_run")
                    .or_else(|| args.get("dryRun"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if dry_run {
                    return Some(map_res(crate::server::handle_scripts_patch(&self.db, args).await, false));
                }
                let (decision, approval_source) = self
                    .resolve_action_policy(req, live, "script_patch", "script.patch", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "script_patch_policy_readonly", "message": "Script patching is disabled in readonly mode." }).to_string(),
                    ));
                }
                if decision == "ask" {
                    let sid = args
                        .get("script_id")
                        .or_else(|| args.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("script");
                    let diff_preview = build_script_patch_diff_preview(args);
                    let target_summary = format!("script.patch ({sid})");
                    let prompt = format!(
                        "Approve patch to script `{sid}`?\n{diff_preview}"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "diffPreview": diff_preview,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "scpatch",
                            "script.patch",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                let started_ms = now_unix_millis();
                let res = crate::server::handle_scripts_patch(&self.db, args).await;
                let sid = args.get("script_id").or_else(|| args.get("id")).and_then(Value::as_str).unwrap_or("script");
                self.record_auto_effect_completed(
                    req,
                    "script.patch",
                    &format!("script.patch ({sid})"),
                    res.is_ok(),
                    now_unix_millis() - started_ms,
                    approval_source,
                    res.as_ref().err().map(|(_, _, m)| m.clone()),
                )
                .await;
                Some(map_res(res, false))
            }
            "kira_script_delete" => {
                let (decision, approval_source) = self
                    .resolve_action_policy(req, live, "script_patch", "script.delete", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "script_patch_policy_readonly", "message": "Script deletion is disabled in readonly mode." }).to_string(),
                    ));
                }
                if decision == "ask" {
                    let sid = args
                        .get("script_id")
                        .or_else(|| args.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("script");
                    let target_summary = format!("script.delete ({sid})");
                    let prompt = format!("Approve deleting script `{sid}`?");
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "scdel",
                            "script.delete",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                let started_ms = now_unix_millis();
                let res = crate::server::handle_scripts_delete(&self.db, args).await;
                let sid = args.get("script_id").or_else(|| args.get("id")).and_then(Value::as_str).unwrap_or("script");
                self.record_auto_effect_completed(
                    req,
                    "script.delete",
                    &format!("script.delete ({sid})"),
                    res.is_ok(),
                    now_unix_millis() - started_ms,
                    approval_source,
                    res.as_ref().err().map(|(_, _, m)| m.clone()),
                )
                .await;
                Some(map_res(res, false))
            }
            "kira_script_run" => {
                let script_id = args
                    .get("script_id")
                    .or_else(|| args.get("scriptId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if script_id.is_empty() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "missing_script_id", "message": "missing script_id" }).to_string(),
                    ));
                }
                let (decision, approval_source) = self
                    .resolve_action_policy(req, live, "script_run", "script.run", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "script_run_policy_readonly", "message": "Running saved scripts is disabled in readonly mode." }).to_string(),
                    ));
                }
                if decision == "ask" {
                    let target_summary = format!("script.run ({script_id})");
                    let prompt = format!(
                        "Approve running script `{script_id}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "scrun",
                            "script.run",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                let started_ms = now_unix_millis();
                let script_args = args
                    .get("args")
                    .or_else(|| args.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let timeout_secs = args
                    .get("timeout_secs")
                    .or_else(|| args.get("timeoutSecs"))
                    .and_then(Value::as_u64)
                    .unwrap_or(30)
                    .clamp(1, 300);
                self.mark_turn_tainted(live, tool_name).await;
                let lb = self.loopback_ctx.get();
                let res = crate::server::run_saved_script_with_context(
                    &self.db,
                    Some(&self.vault),
                    Some(&self.data_dir),
                    lb.map(|(p, _)| *p),
                    lb.map(|(_, t)| t.as_str()),
                    req.routine_id.as_deref(),
                    None,
                    script_id,
                    &script_args,
                    timeout_secs,
                )
                .await;
                let run_ok = res
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("ok").and_then(Value::as_bool))
                    .unwrap_or(false);
                self.record_auto_effect_completed(
                    req,
                    "script.run",
                    &format!("script.run ({script_id})"),
                    run_ok,
                    now_unix_millis() - started_ms,
                    approval_source,
                    if run_ok {
                        None
                    } else {
                        res.as_ref()
                            .ok()
                            .and_then(|v| v.get("errorMessage").and_then(Value::as_str).map(ToString::to_string))
                            .or_else(|| res.as_ref().err().map(|(_, _, m)| m.clone()))
                    },
                )
                .await;
                Some(map_res(res, true))
            }
            "daemon_schedule_create" => {
                let explicit_phone = args
                    .get("target")
                    .and_then(Value::as_str)
                    .map(|t| t.eq_ignore_ascii_case("phone"))
                    .unwrap_or(false);
                if explicit_phone {
                    return None;
                }
                let Some(full_params) = normalize_schedule_create_args(req, args, now_unix_millis()) else {
                    return None;
                };
                if is_tainted {
                    let name = full_params
                        .get("name")
                        .or_else(|| full_params.get("routine_id"))
                        .and_then(Value::as_str)
                        .unwrap_or("routine");
                    let target_summary = format!("daemon.schedule_create ({name})");
                    let prompt = format!(
                        "Approve creating scheduled routine `{name}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": full_params,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "sched",
                            "daemon.schedule_create",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            &full_params,
                        )
                        .await,
                    );
                }
                Some(map_res(crate::server::handle_routines_upsert(&self.db, &full_params).await, false))
            }
            "daemon_schedule_delete" => {
                let routine_id = args
                    .get("routine_id")
                    .or_else(|| args.get("routineId"))
                    .or_else(|| args.get("schedule_id"))
                    .or_else(|| args.get("scheduleId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if routine_id.is_empty() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "missing_routine_id", "message": "missing routine_id" }).to_string(),
                    ));
                }
                if is_tainted {
                    let target_summary = format!("daemon.routine_delete ({routine_id})");
                    let prompt = format!("Approve deleting scheduled routine `{routine_id}`?");
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "rdel",
                            "daemon.routine_delete",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                Some(map_res(
                    self.db
                        .delete_routine(routine_id.clone())
                        .await
                        .map(|d| json!({ "routineId": routine_id, "deleted": d }))
                        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string())),
                    false,
                ))
            }
            "daemon_routine_update" => {
                // P1-9: Protect routine guardrails (`allowed_tools`, `allowed_senders`, `agent_autonomy_profile`,
                // `max_turns_per_hour`, `max_thread_spawn_depth`, `action_mode`, `system_prompt`, `target_thread`)
                // from agent self-escalation — inspect both top-level and nested `patch`/`agent_config` objects!
                let check_obj = |o: &serde_json::Map<String, Value>| -> bool {
                    o.contains_key("steps")
                        || o.contains_key("steps_json")
                        || o.contains_key("stepsJson")
                        || o.contains_key("script_args")
                        || o.contains_key("scriptArgs")
                        || o.contains_key("cron_expr")
                        || o.contains_key("cronExpr")
                        || o.get("enabled").and_then(Value::as_bool) == Some(true)
                        || o.contains_key("allowed_tools")
                        || o.contains_key("allowedTools")
                        || o.contains_key("allowed_senders")
                        || o.contains_key("allowedSenders")
                        || o.contains_key("agent_autonomy_profile")
                        || o.contains_key("agentAutonomyProfile")
                        || o.contains_key("max_turns_per_hour")
                        || o.contains_key("maxTurnsPerHour")
                        || o.contains_key("max_thread_spawn_depth")
                        || o.contains_key("maxThreadSpawnDepth")
                        || o.contains_key("action_mode")
                        || o.contains_key("actionMode")
                        || o.contains_key("system_prompt")
                        || o.contains_key("systemPrompt")
                        || o.contains_key("target_thread")
                        || o.contains_key("targetThread")
                };
                let patch_obj = args.get("patch").and_then(Value::as_object);
                let touches_guardrails = args.as_object().map(check_obj).unwrap_or(false)
                    || patch_obj.map(check_obj).unwrap_or(false)
                    || args.get("agentConfig").and_then(Value::as_object).map(check_obj).unwrap_or(false)
                    || args.get("agent_config").and_then(Value::as_object).map(check_obj).unwrap_or(false)
                    || patch_obj.and_then(|p| p.get("agentConfig")).and_then(Value::as_object).map(check_obj).unwrap_or(false)
                    || patch_obj.and_then(|p| p.get("agent_config")).and_then(Value::as_object).map(check_obj).unwrap_or(false);
                if req.headless && touches_guardrails {
                    return Some(ExecutedToolOutput::err(
                        json!({
                            "status": "error",
                            "ok": false,
                            "error": "guardrail_self_modification_blocked",
                            "message": "Headless agents cannot modify routine guardrails, steps, or autonomy profiles.",
                        })
                        .to_string(),
                    ));
                }
                if is_tainted && touches_guardrails {
                    let rid = args
                        .get("routine_id")
                        .or_else(|| args.get("routineId"))
                        .or_else(|| args.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("routine");
                    let target_summary = format!("daemon.routine_update ({rid})");
                    let prompt = format!(
                        "Approve modifying routine `{rid}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "rupd",
                            "daemon.routine_update",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                Some(map_res(crate::server::handle_routines_update(&self.db, args).await, false))
            }
            "daemon_routine_list" | "daemon_schedule_list" => {
                Some(map_res(crate::server::handle_routines_list_enriched(&self.db).await, false))
            }
            "daemon_routine_control" => {
                let routine_id = args
                    .get("routine_id")
                    .or_else(|| args.get("routineId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if routine_id.is_empty() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "missing_routine_id", "message": "missing routine_id" }).to_string(),
                    ));
                }
                if !matches!(action.as_str(), "pause" | "disable" | "resume" | "enable" | "delete" | "remove") {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "invalid_action", "message": format!("unsupported daemon_routine_control action '{action}' (use pause|disable|resume|enable|delete)") }).to_string(),
                    ));
                }
                if is_tainted && matches!(action.as_str(), "resume" | "enable" | "delete" | "remove") {
                    let target_summary = format!("daemon.routine_control ({action} {routine_id})");
                    let prompt = format!(
                        "Approve `{action}` on routine `{routine_id}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "rctl",
                            "daemon.routine_control",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                match action.as_str() {
                    "pause" | "disable" => Some(map_res(
                        self.db
                            .set_routine_enabled(routine_id.clone(), false, now_unix_millis())
                            .await
                            .map(|u| json!({ "routineId": routine_id, "enabled": false, "updated": u }))
                            .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string())),
                        false,
                    )),
                    "resume" | "enable" => Some(map_res(
                        self.db
                            .set_routine_enabled(routine_id.clone(), true, now_unix_millis())
                            .await
                            .map(|u| json!({ "routineId": routine_id, "enabled": true, "updated": u }))
                            .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string())),
                        false,
                    )),
                    "delete" | "remove" => Some(map_res(
                        self.db
                            .delete_routine(routine_id.clone())
                            .await
                            .map(|d| json!({ "routineId": routine_id, "deleted": d }))
                            .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string())),
                        false,
                    )),
                    _ => unreachable!(),
                }
            }
            "daemon_routine_run" => {
                let routine_id = args
                    .get("routine_id")
                    .or_else(|| args.get("routineId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if is_tainted {
                    let target_summary = format!("daemon.routine_run ({routine_id})");
                    let prompt = format!(
                        "Approve running routine `{routine_id}` after reading external content?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "params": args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "rrun",
                            "daemon.routine_run",
                            tool_name,
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }
                let routines = self.db.list_routines(false).await.unwrap_or_default();
                let Some(rt) = routines.into_iter().find(|r| r.routine_id == routine_id) else {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "not_found", "message": format!("unknown routine '{routine_id}'") }).to_string(),
                    ));
                };
                let now = now_unix_millis();
                let occ_id = crate::scheduler::deterministic_occurrence_id(&rt.routine_id, now);
                let _ = self
                    .db
                    .ensure_occurrence(crate::db::ScheduledOccurrenceRow {
                        occurrence_id: occ_id.clone(),
                        routine_id: rt.routine_id.clone(),
                        scheduled_for_ms: now,
                        status: "pending".to_string(),
                        started_at: None,
                        finished_at: None,
                        last_error: None,
                        summary: None,
                        raw_output: None,
                    })
                    .await;
                self.mark_turn_tainted(live, "daemon_routine_run").await;
                match self.scheduler.execute_occurrence(&rt, &occ_id).await {
                    Ok(crate::scheduler::StepExecutionOutcome::Completed { final_output }) => Some(ExecutedToolOutput {
                        result_json: json!({ "status": "ok", "occurrenceId": occ_id, "output": final_output.chars().take(4000).collect::<String>(), "executionHost": "daemon_in_process" }).to_string(),
                        is_err: false,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    }),
                    Ok(crate::scheduler::StepExecutionOutcome::AwaitingApproval { effect_id, step_index }) => Some(ExecutedToolOutput {
                        result_json: json!({ "status": "awaiting_approval", "occurrenceId": occ_id, "effectId": effect_id, "stepIndex": step_index, "executionHost": "daemon_in_process" }).to_string(),
                        is_err: false,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    }),
                    Err(e) => Some(ExecutedToolOutput {
                        result_json: json!({ "status": "error", "ok": false, "error": e.to_string() }).to_string(),
                        is_err: true,
                        partial_failure: false,
                        tainted: true,
                        approval_timed_out: false,
                        browser_meta: None,
                    }),
                }
            }
            "daemon_logs_read" => Some(map_res(crate::server::handle_logs_read(&self.db, args).await, false)),
            "kira_thread_inspect" => Some(map_res(crate::server::handle_threads_inspect(&self.db, args).await, false)),
            "daemon_fs_write" => {
                let (decision, _) = self
                    .resolve_action_policy(req, live, "exec", "daemon.fs_write", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "fs_write_readonly" }).to_string(),
                    ));
                }
                if decision == "ask" {
                    let p = args.get("path").and_then(Value::as_str).unwrap_or("file");
                    return Some(
                        self.request_hitl_approval(
                            req, call_id, live, "fswr", "daemon.fs_write", tool_name,
                            format!("fs.write ({p})"),
                            format!("Approve writing workspace file `{p}`?"),
                            json!({ "turnId": req.turn_id, "chatId": req.chat_id, "spaceId": req.space_id, "params": args }),
                            args,
                        )
                        .await,
                    );
                }
                Some(map_res(crate::workflow_kit::handle_fs_write(&self.data_dir, args).await, false))
            }
            "daemon_fs_patch" => {
                let is_dry = args.get("dry_run").or_else(|| args.get("dryRun")).and_then(Value::as_bool).unwrap_or(false);
                if !is_dry {
                    let (decision, _) = self
                        .resolve_action_policy(req, live, "exec", "daemon.fs_patch", is_tainted)
                        .await;
                    if decision == "deny" {
                        return Some(ExecutedToolOutput::err(
                            json!({ "status": "error", "ok": false, "error": "fs_patch_readonly" }).to_string(),
                        ));
                    }
                    if decision == "ask" {
                        let p = args.get("path").and_then(Value::as_str).unwrap_or("file");
                        return Some(
                            self.request_hitl_approval(
                                req, call_id, live, "fspatch", "daemon.fs_patch", tool_name,
                                format!("fs.patch ({p})"),
                                format!("Approve patching workspace file `{p}`?"),
                                json!({ "turnId": req.turn_id, "chatId": req.chat_id, "spaceId": req.space_id, "params": args }),
                                args,
                            )
                            .await,
                        );
                    }
                }
                Some(map_res(crate::workflow_kit::handle_fs_patch(&self.data_dir, args).await, false))
            }
            "daemon_exec_status" => Some(map_res(
                crate::workflow_kit::BackgroundExecManager::global().handle_status(args).await,
                false,
            )),
            "daemon_kv_get" => Some(map_res(crate::workflow_kit::handle_kv_get(&self.db, args).await, false)),
            "daemon_kv_set" => Some(map_res(crate::workflow_kit::handle_kv_set(&self.db, args).await, false)),
            "daemon_kv_delete" => Some(map_res(crate::workflow_kit::handle_kv_delete(&self.db, args).await, false)),
            "daemon_kv_list" => Some(map_res(crate::workflow_kit::handle_kv_list(&self.db, args).await, false)),
            "daemon_secret_list" => Some(map_res(crate::workflow_kit::handle_secrets_list(&self.db, args).await, false)),
            "daemon_secret_set" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                Some(map_res(
                    crate::workflow_kit::handle_secrets_set(&self.db, &self.vault, args).await,
                    false,
                ))
            }
            "daemon_secret_delete" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                Some(map_res(
                    crate::workflow_kit::handle_secrets_delete(&self.db, args).await,
                    false,
                ))
            }
            "daemon_connector_list" => Some(map_res(crate::workflow_kit::handle_connectors_list(&self.db).await, false)),
            "daemon_connector_upsert" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                Some(map_res(
                    crate::workflow_kit::handle_connectors_upsert(&self.db, &self.vault, args).await,
                    false,
                ))
            }
            "daemon_connector_delete" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                Some(map_res(
                    crate::workflow_kit::handle_connectors_delete(&self.db, args).await,
                    false,
                ))
            }
            "daemon_connector_test" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                self.mark_turn_tainted(live, "daemon_connector_test").await;
                Some(map_res(
                    crate::workflow_kit::handle_connectors_test(&self.db, args).await,
                    true,
                ))
            }
            "daemon_trigger_list" => {
                let triggers = crate::autonomy::load_inbound_triggers(&self.db).await;
                let items: Vec<Value> = triggers
                    .values()
                    .map(|t| {
                        json!({
                            "triggerId": t.trigger_id,
                            "label": t.label,
                            "routineId": t.routine_id,
                            "authMode": t.auth_mode,
                            "rateLimitPerMin": t.rate_limit_per_min,
                            "allowedSenders": t.allowed_senders,
                            "enabled": t.enabled,
                            "createdAt": t.created_at,
                            "lastFiredAt": t.last_fired_at,
                            "fireCount": t.fire_count,
                        })
                    })
                    .collect();
                Some(ExecutedToolOutput::ok(
                    json!({ "status": "ok", "ok": true, "triggers": items, "count": items.len(), "executionHost": "daemon_in_process" }).to_string(),
                ))
            }
            "daemon_trigger_create" | "daemon_trigger_update" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                let is_update = tool_name == "daemon_trigger_update";
                let mut triggers = crate::autonomy::load_inbound_triggers(&self.db).await;
                let trigger_id = args
                    .get("trigger_id")
                    .or_else(|| args.get("triggerId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("trig_{}", crate::crypto::random_hex(6)));
                let existing = triggers.get(&trigger_id).cloned();
                if is_update && existing.is_none() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "not_found", "message": format!("unknown trigger '{trigger_id}'") }).to_string(),
                    ));
                }
                let routine_id = args
                    .get("routine_id")
                    .or_else(|| args.get("routineId"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.routine_id.clone()));
                let Some(routine_id) = routine_id else {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "invalid_request", "message": "routine_id is required" }).to_string(),
                    ));
                };
                let label = args
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.label.clone()))
                    .unwrap_or_else(|| trigger_id.clone());
                let auth_mode = args
                    .get("auth_mode")
                    .or_else(|| args.get("authMode"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.auth_mode.clone()))
                    .unwrap_or_else(|| "both".to_string());
                let rate_limit = args
                    .get("rate_limit_per_min")
                    .or_else(|| args.get("rateLimitPerMin"))
                    .and_then(Value::as_u64)
                    .map(|v| v.clamp(1, 600) as u32)
                    .or_else(|| existing.as_ref().map(|e| e.rate_limit_per_min))
                    .unwrap_or(30);
                let enabled = args
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .or_else(|| existing.as_ref().map(|e| e.enabled))
                    .unwrap_or(true);
                let allowed_senders: Vec<String> = args
                    .get("allowed_senders")
                    .or_else(|| args.get("allowedSenders"))
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                    .or_else(|| existing.as_ref().map(|e| e.allowed_senders.clone()))
                    .unwrap_or_default();
                let mut secret_sha256 = existing.as_ref().and_then(|e| e.secret_sha256.clone());
                let mut secret_grant_id = existing.as_ref().and_then(|e| e.secret_grant_id.clone());
                let mut created_secret: Option<String> = None;
                let explicit_secret = args
                    .get("secret")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if !is_update || explicit_secret.is_some() {
                    let sec = explicit_secret.unwrap_or_else(|| crate::crypto::random_hex(24));
                    let gid = format!("trig_{}", crate::crypto::random_hex(8));
                    if let Ok(sealed) = self.vault.seal_grant(&gid, "inbound_trigger", sec.as_bytes()) {
                        let _ = self
                            .db
                            .upsert_vault_grant(crate::db::VaultGrantRow {
                                grant_id: gid.clone(),
                                scope: "inbound_trigger".to_string(),
                                label: format!("trigger:{trigger_id}"),
                                provider_or_server: trigger_id.clone(),
                                nonce_hex: sealed.nonce_hex,
                                ciphertext_b64: sealed.ciphertext_b64,
                                expires_at: None,
                                created_at: now_unix_millis(),
                                revoked: false,
                            })
                            .await;
                        use sha2::Digest;
                        secret_sha256 = Some(hex::encode(sha2::Sha256::digest(sec.as_bytes())));
                        secret_grant_id = Some(gid);
                        created_secret = Some(sec);
                    }
                }
                triggers.insert(
                    trigger_id.clone(),
                    crate::autonomy::InboundTriggerRecord {
                        trigger_id: trigger_id.clone(),
                        label: label.clone(),
                        routine_id: routine_id.clone(),
                        auth_mode: auth_mode.clone(),
                        secret_sha256,
                        secret_grant_id,
                        rate_limit_per_min: rate_limit,
                        allowed_senders,
                        enabled,
                        created_at: existing.as_ref().map(|e| e.created_at).unwrap_or_else(now_unix_millis),
                        last_fired_at: existing.as_ref().and_then(|e| e.last_fired_at),
                        fire_count: existing.as_ref().map(|e| e.fire_count).unwrap_or(0),
                    },
                );
                let _ = crate::autonomy::save_inbound_triggers(&self.db, &triggers).await;
                let mut resp = json!({
                    "status": "ok",
                    "ok": true,
                    "triggerId": trigger_id,
                    "routineId": routine_id,
                    "label": label,
                    "enabled": enabled,
                    "endpointPath": format!("/v1/triggers/{trigger_id}"),
                    "executionHost": "daemon_in_process",
                });
                if let Some(s) = created_secret {
                    resp["secret"] = json!(s);
                }
                Some(ExecutedToolOutput::ok(resp.to_string()))
            }
            "daemon_trigger_delete" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                let trigger_id = args
                    .get("trigger_id")
                    .or_else(|| args.get("triggerId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut triggers = crate::autonomy::load_inbound_triggers(&self.db).await;
                let deleted = triggers.remove(&trigger_id).is_some();
                let _ = crate::autonomy::save_inbound_triggers(&self.db, &triggers).await;
                Some(ExecutedToolOutput::ok(
                    json!({ "status": "ok", "ok": true, "deleted": deleted, "triggerId": trigger_id, "executionHost": "daemon_in_process" }).to_string(),
                ))
            }
            "daemon_mcp_add" | "daemon_mcp_update" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                Some(map_res(
                    crate::server::handle_mcp_upsert_server(
                        &self.db,
                        &self.vault,
                        &self.mcp,
                        args,
                        tool_name == "daemon_mcp_update",
                    )
                    .await,
                    false,
                ))
            }
            "daemon_mcp_remove" => {
                if let Some(blocked) = self
                    .guard_mutating_admin_tool(req, call_id, live, tool_name, args, is_tainted)
                    .await
                {
                    return Some(blocked);
                }
                let server_id = args
                    .get("server_id")
                    .or_else(|| args.get("serverId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                self.mcp.stop_server(&server_id).await;
                let deleted = self.db.delete_mcp_server(server_id.clone()).await.unwrap_or(false);
                Some(ExecutedToolOutput::ok(
                    json!({ "status": "ok", "ok": true, "serverId": server_id, "deleted": deleted, "executionHost": "daemon_in_process" }).to_string(),
                ))
            }
            "daemon_mcp_call" => {
                let raw_server = args
                    .get("server_id")
                    .or_else(|| args.get("serverId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let Some(raw_server) = raw_server else {
                    return Some(ExecutedToolOutput::err(
                        json!({
                            "status": "error",
                            "ok": false,
                            "isError": true,
                            "error": "invalid_request",
                            "message": "server_id is required",
                            "executionHost": "daemon_in_process",
                        })
                        .to_string(),
                    ));
                };
                let remote_tool = args
                    .get("tool_name")
                    .or_else(|| args.get("toolName"))
                    .or_else(|| args.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let Some(remote_tool) = remote_tool else {
                    return Some(ExecutedToolOutput::err(
                        json!({
                            "status": "error",
                            "ok": false,
                            "isError": true,
                            "error": "invalid_request",
                            "message": "tool_name is required",
                            "executionHost": "daemon_in_process",
                        })
                        .to_string(),
                    ));
                };
                let call_args = match args.get("arguments").or_else(|| args.get("args")) {
                    None | Some(Value::Null) => json!({}),
                    Some(Value::Object(m)) => Value::Object(m.clone()),
                    Some(Value::String(s)) => {
                        let trimmed = s.trim();
                        if trimmed.is_empty() {
                            json!({})
                        } else {
                            match serde_json::from_str::<Value>(trimmed) {
                                Ok(Value::Object(m)) => Value::Object(m),
                                _ => {
                                    return Some(ExecutedToolOutput::err(
                                        json!({
                                            "status": "error",
                                            "ok": false,
                                            "isError": true,
                                            "error": "invalid_request",
                                            "message": "arguments must be a JSON object or JSON-encoded object string",
                                            "executionHost": "daemon_in_process",
                                        })
                                        .to_string(),
                                    ));
                                }
                            }
                        }
                    }
                    _ => {
                        return Some(ExecutedToolOutput::err(
                            json!({
                                "status": "error",
                                "ok": false,
                                "isError": true,
                                "error": "invalid_request",
                                "message": "arguments must be a JSON object or JSON-encoded object string",
                                "executionHost": "daemon_in_process",
                            })
                            .to_string(),
                        ));
                    }
                };
                let expected_digest = args
                    .get("expected_tool_digest")
                    .or_else(|| args.get("expectedToolDigest"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);

                // Resolve exact server_id first, then fall back to case-insensitive label match (e.g. "t3code").
                let resolved_server_id = match self.db.get_mcp_server(raw_server.clone()).await {
                    Ok(Some(row)) => row.server_id,
                    _ => {
                        let all = self.db.list_mcp_servers().await.unwrap_or_default();
                        match all.into_iter().find(|s| s.label.eq_ignore_ascii_case(&raw_server)) {
                            Some(row) => row.server_id,
                            None => {
                                return Some(ExecutedToolOutput::err(
                                    json!({
                                        "status": "error",
                                        "ok": false,
                                        "isError": true,
                                        "serverId": raw_server,
                                        "toolName": remote_tool,
                                        "error": "server_not_found",
                                        "message": format!("Hosted MCP server '{raw_server}' was not found on this daemon"),
                                        "executionHost": "daemon_in_process",
                                    })
                                    .to_string(),
                                ));
                            }
                        }
                    }
                };

                let (decision, approval_source) = self
                    .resolve_action_policy(req, live, "exec", "mcp.call", is_tainted)
                    .await;
                if decision == "deny" {
                    return Some(ExecutedToolOutput::err(
                        json!({
                            "status": "error",
                            "ok": false,
                            "isError": true,
                            "serverId": resolved_server_id,
                            "toolName": remote_tool,
                            "error": "mcp_call_policy_readonly",
                            "message": "Hosted MCP tool calls are disabled in readonly mode.",
                            "executionHost": "daemon_in_process",
                        })
                        .to_string(),
                    ));
                }
                if decision == "ask" {
                    let target_summary = format!("mcp.call ({resolved_server_id}/{remote_tool})");
                    let prompt = format!(
                        "Approve calling hosted MCP tool `{remote_tool}` on `{resolved_server_id}`?"
                    );
                    let payload = json!({
                        "turnId": req.turn_id,
                        "chatId": req.chat_id,
                        "spaceId": req.space_id,
                        "server_id": resolved_server_id,
                        "tool_name": remote_tool,
                        "arguments": call_args,
                    });
                    return Some(
                        self.request_hitl_approval(
                            req,
                            call_id,
                            live,
                            "mcp",
                            "mcp.call",
                            "daemon_mcp_call",
                            target_summary,
                            prompt,
                            payload,
                            args,
                        )
                        .await,
                    );
                }

                let started_ms = now_unix_millis();
                self.mark_turn_tainted(live, "daemon_mcp_call").await;
                let target_summary = format!("mcp.call ({resolved_server_id}/{remote_tool})");
                match self
                    .mcp
                    .call_tool(
                        &resolved_server_id,
                        &remote_tool,
                        call_args,
                        expected_digest.as_deref(),
                    )
                    .await
                {
                    Ok(resp) => {
                        let duration_ms = (now_unix_millis() - started_ms).max(0);
                        let redacted_text = crate::server::redact_forensic_text(&resp.text);
                        let redacted_structured = redact_json_strings(&resp.structured);
                        self.record_auto_effect_completed(
                            req,
                            "mcp.call",
                            &target_summary,
                            !resp.is_error,
                            duration_ms,
                            approval_source,
                            if resp.is_error {
                                Some(redacted_text.chars().take(240).collect())
                            } else {
                                None
                            },
                        )
                        .await;
                        Some(ExecutedToolOutput {
                            result_json: json!({
                                "status": if resp.is_error { "error" } else { "ok" },
                                "ok": !resp.is_error,
                                "isError": resp.is_error,
                                "serverId": resolved_server_id,
                                "toolName": remote_tool,
                                "text": redacted_text,
                                "structured": redacted_structured,
                                "executionHost": "daemon_in_process",
                            })
                            .to_string(),
                            is_err: resp.is_error,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        })
                    }
                    Err(err) => {
                        let duration_ms = (now_unix_millis() - started_ms).max(0);
                        let is_circuit_open = matches!(err, crate::mcp_supervisor::McpSupervisorError::CircuitOpen(_));
                        let base_err = crate::server::redact_forensic_text(&err.to_string());
                        let full_msg = if is_circuit_open {
                            format!(
                                "{base_err}. Call daemon_mcp_reset_circuit(server_id=\"{resolved_server_id}\") to reset the circuit breaker and retry."
                            )
                        } else {
                            base_err.clone()
                        };
                        self.record_auto_effect_completed(
                            req,
                            "mcp.call",
                            &target_summary,
                            false,
                            duration_ms,
                            approval_source,
                            Some(full_msg.chars().take(240).collect()),
                        )
                        .await;
                        Some(ExecutedToolOutput {
                            result_json: json!({
                                "status": "error",
                                "ok": false,
                                "isError": true,
                                "serverId": resolved_server_id,
                                "toolName": remote_tool,
                                "error": if is_circuit_open { "circuit_open" } else { "mcp_call_failed" },
                                "message": full_msg,
                                "text": "",
                                "structured": {},
                                "executionHost": "daemon_in_process",
                            })
                            .to_string(),
                            is_err: true,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        })
                    }
                }
            }
            "daemon_mcp_status" => {
                let filter_id = args
                    .get("server_id")
                    .or_else(|| args.get("serverId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let probe = args.get("probe").and_then(Value::as_bool).unwrap_or(false);
                let rows = self.db.list_mcp_servers().await.unwrap_or_default();
                let mut out = Vec::new();
                for s in rows {
                    if let Some(want) = filter_id {
                        if s.server_id != want && !s.label.eq_ignore_ascii_case(want) {
                            continue;
                        }
                    }
                    let mut item = json!({
                        "serverId": s.server_id,
                        "label": s.label,
                        "transport": s.transport,
                        "enabled": s.enabled,
                        "remoteUrl": s.remote_url,
                        "command": s.command,
                        "circuitOpen": s.circuit_open,
                        "consecutiveFailures": s.consecutive_failures,
                    });
                    if probe && s.enabled {
                        match self.mcp.list_tools(&s.server_id).await {
                            Ok(tools) => {
                                item["probeOk"] = json!(true);
                                item["toolCount"] = json!(tools.len());
                            }
                            Err(e) => {
                                item["probeOk"] = json!(false);
                                item["probeError"] = json!(crate::server::redact_forensic_text(&e.to_string()));
                            }
                        }
                    }
                    out.push(item);
                }
                Some(ExecutedToolOutput::ok(
                    json!({ "status": "ok", "ok": true, "servers": out, "count": out.len(), "executionHost": "daemon_in_process" }).to_string(),
                ))
            }
            "daemon_mcp_reset_circuit" => {
                let raw_server = args
                    .get("server_id")
                    .or_else(|| args.get("serverId"))
                    .or_else(|| args.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if raw_server.is_empty() {
                    return Some(ExecutedToolOutput::err(
                        json!({ "status": "error", "ok": false, "error": "invalid_request", "message": "server_id is required" }).to_string(),
                    ));
                }
                let server_id = match self.db.get_mcp_server(raw_server.clone()).await {
                    Ok(Some(row)) => row.server_id,
                    _ => self
                        .db
                        .list_mcp_servers()
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .find(|s| s.label.eq_ignore_ascii_case(&raw_server))
                        .map(|r| r.server_id)
                        .unwrap_or(raw_server),
                };
                self.mcp.stop_server(&server_id).await;
                let reset = self.db.reset_mcp_circuit(server_id.clone()).await.unwrap_or(false);
                Some(ExecutedToolOutput::ok(
                    json!({ "status": "ok", "ok": true, "serverId": server_id, "reset": reset, "executionHost": "daemon_in_process" }).to_string(),
                ))
            }
            _ => None,
        }
    }

    async fn try_execute_daemon_browser_tool(
        &self,
        req: &TurnStartRequest,
        call_id: &str,
        tool_name: &str,
        args: &Value,
        live: &Arc<Mutex<LiveTurnState>>,
    ) -> Option<ExecutedToolOutput> {
        let mut params = match args {
            Value::Object(m) => m.clone(),
            _ => serde_json::Map::new(),
        };
        // Security invariant: NEVER trust LLM-supplied `"approved"` flags (top-level or nested in steps).
        params.remove("approved");
        if let Some(Value::Array(steps)) = params.get_mut("steps") {
            for s in steps.iter_mut() {
                if let Some(so) = s.as_object_mut() {
                    so.remove("approved");
                }
            }
        }
        params.insert("spaceId".to_string(), json!(req.space_id));
        params.insert("profileId".to_string(), json!("default"));
        if let Some(sid) = params.remove("snapshot_id") {
            params.insert("snapshotId".to_string(), sid);
        }
        if let Some(max_e) = params.remove("max_elements") {
            params.insert("maxElements".to_string(), max_e);
        }

        let is_tainted_browser = live.lock().await.tainted;
        let (browser_decision, browser_approval_source) = self
            .resolve_action_policy(req, live, "browser", "browser.commit", is_tainted_browser)
            .await;
        let autonomy = match browser_decision {
            "allow" => "full",
            "deny" => "readonly",
            _ => "ask",
        };
        let started_ms = now_unix_millis();

        if tool_name == "browser_commit" {
            let idem_key = params
                .get("idempotency_key")
                .or_else(|| params.get("idempotencyKey"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|k| format!("{}:{k}", req.space_id));

            if let Some(ref key) = idem_key {
                let guard = self.browser_idempotency.lock().await;
                if let Some((ts, prev)) = guard.get(key) {
                    if now_unix_millis().saturating_sub(*ts) < 24 * 60 * 60 * 1000 {
                        let mut cached = prev.clone();
                        if let Some(obj) = cached.as_object_mut() {
                            obj.insert("deduplicated".to_string(), json!(true));
                        }
                        return Some(ExecutedToolOutput {
                            result_json: cached.to_string(),
                            is_err: false,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        });
                    }
                }
            }

            if autonomy == "readonly" {
                return Some(ExecutedToolOutput::err(
                    json!({
                        "status": "error",
                        "ok": false,
                        "error": "browser_autonomy_readonly",
                        "tool": "browser_commit",
                        "target": "daemon",
                        "message": "Browser autonomy is set to readonly; mutating commits are disabled."
                    })
                    .to_string(),
                ));
            }

            if autonomy == "full" {
                // Full browser autonomy: execute `browser.act` with internal approval while keeping
                // kira-cdp's hard password/payment/OTP/CAPTCHA/SSRF takeover guards intact.
                params.insert("approved".to_string(), json!(true));
                self.mark_turn_tainted(live, tool_name).await;
                return match self.browser.handle_rpc("browser.act", Value::Object(params)).await {
                    Ok(mut val) => {
                        strip_large_base64_for_llm(&mut val, false);
                        let meta = extract_browser_meta("browser.act", &val);
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("target".to_string(), json!("daemon"));
                            obj.insert("autonomy_mode".to_string(), json!("full"));
                            obj.insert("session_health".to_string(), json!("healthy"));
                        }
                        if let Some(ref key) = idem_key {
                            let mut guard = self.browser_idempotency.lock().await;
                            guard.insert(key.clone(), (now_unix_millis(), val.clone()));
                        }
                        let _ = self
                            .db
                            .append_event(
                                "browser.commit".to_string(),
                                Some(req.turn_id.clone()),
                                Some(req.chat_id.clone()),
                                json!({
                                    "tool": "browser_commit",
                                    "rpc": "browser.act",
                                    "ok": true,
                                    "durationMs": (now_unix_millis() - started_ms).max(0),
                                    "url": meta.as_ref().and_then(|m| m.url.clone()),
                                    "autonomy": "full",
                                    "approval_source": browser_approval_source,
                                })
                                .to_string(),
                            )
                            .await;
                        self.record_auto_effect_completed(
                            req,
                            "browser.commit",
                            meta.as_ref()
                                .and_then(|m| m.url.as_deref())
                                .unwrap_or("browser.commit"),
                            true,
                            now_unix_millis() - started_ms,
                            browser_approval_source,
                            None,
                        )
                        .await;
                        Some(ExecutedToolOutput {
                            result_json: val.to_string(),
                            is_err: false,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: meta,
                        })
                    }
                    Err(e) => {
                        let _ = self
                            .db
                            .append_event(
                                "browser.commit".to_string(),
                                Some(req.turn_id.clone()),
                                Some(req.chat_id.clone()),
                                json!({
                                    "tool": "browser_commit",
                                    "rpc": "browser.act",
                                    "ok": false,
                                    "durationMs": (now_unix_millis() - started_ms).max(0),
                                    "error": e.to_string(),
                                })
                                .to_string(),
                            )
                            .await;
                        Some(ExecutedToolOutput {
                            result_json: json!({ "status": "error", "ok": false, "error": e.to_string(), "target": "daemon", "retryable": true }).to_string(),
                            is_err: true,
                            partial_failure: false,
                            tainted: true,
                            approval_timed_out: false,
                            browser_meta: None,
                        })
                    }
                };
            }

            // `ask` mode: persist a real `daemon_effects` approval row, notify the user with a push
            // & delta card, and register a waiter so `execute_turn_task` suspends & auto-resumes!
            let action_desc = params
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("commit");
            let ref_desc = params.get("ref").and_then(Value::as_str).unwrap_or("");
            let target_summary = if ref_desc.is_empty() {
                format!("browser.{action_desc}")
            } else {
                format!("browser.{action_desc} ({ref_desc})")
            };
            let params_val = Value::Object(params);
            let payload = json!({
                "turnId": req.turn_id,
                "chatId": req.chat_id,
                "spaceId": req.space_id,
                "browserParams": params_val,
            });
            return Some(
                self.request_hitl_approval(
                    req,
                    call_id,
                    live,
                    "br",
                    "browser.commit",
                    "browser_commit",
                    target_summary.clone(),
                    format!("Approve {target_summary}?"),
                    payload,
                    &params_val,
                )
                .await,
            );
        }

        let rpc_method = match tool_name {
            "browser_open" => "browser.open",
            "browser_snapshot" => "browser.snapshot",
            "browser_interact" => "browser.act",
            "browser_close" => "browser.close",
            "browser_wait_for" => "browser.wait_for",
            "browser_batch" => "browser.batch",
            "browser_dom_query" => "browser.dom_query",
            "browser_screenshot" => "browser.screenshot",
            "browser_network_log" => "browser.network_log",
            "browser_cookie_status" => "browser.cookie_status",
            _ => return None,
        };
        if (rpc_method == "browser.act" || rpc_method == "browser.batch") && autonomy == "full" {
            params.insert("approved".to_string(), json!(true));
        }
        if rpc_method != "browser.close" {
            self.mark_turn_tainted(live, tool_name).await;
        }
        match self.browser.handle_rpc(rpc_method, Value::Object(params)).await {
            Ok(mut val) => {
                // Opus Item 1 P0 fix: strip huge base64 screenshot payloads recursively so `status: require_hitl`
                // or action outcomes are NEVER truncated off the tool result window!
                strip_large_base64_for_llm(&mut val, rpc_method == "browser.screenshot");
                let meta = extract_browser_meta(rpc_method, &val);
                let is_hitl = val.get("status").and_then(Value::as_str) == Some("require_hitl")
                    || val.get("status").and_then(Value::as_str) == Some("require_human_takeover");
                if let Some(obj) = val.as_object_mut() {
                    obj.entry("status".to_string()).or_insert_with(|| json!("ok"));
                    obj.insert("target".to_string(), json!("daemon"));
                    obj.insert("session_health".to_string(), json!("healthy"));
                    if rpc_method == "browser.snapshot" || rpc_method == "browser.open" {
                        obj.insert("autonomy_mode".to_string(), json!(autonomy));
                        obj.insert("browser_commit_policy".to_string(), json!(autonomy));
                        obj.insert("turn_runner_can_auto_approve".to_string(), json!(autonomy == "full"));
                    }
                }
                let _ = self
                    .db
                    .append_event(
                        rpc_method.to_string(),
                        Some(req.turn_id.clone()),
                        Some(req.chat_id.clone()),
                        json!({
                            "tool": tool_name,
                            "rpc": rpc_method,
                            "ok": !is_hitl,
                            "status": val.get("status").and_then(Value::as_str).unwrap_or("ok"),
                            "durationMs": (now_unix_millis() - started_ms).max(0),
                            "url": meta.as_ref().and_then(|m| m.url.clone()),
                            "title": meta.as_ref().and_then(|m| m.title.clone()),
                        })
                        .to_string(),
                    )
                    .await;
                Some(ExecutedToolOutput {
                    result_json: val.to_string(),
                    is_err: is_hitl,
                    partial_failure: false,
                    tainted: rpc_method != "browser.close",
                    approval_timed_out: false,
                    browser_meta: meta,
                })
            }
            Err(e) => {
                let _ = self
                    .db
                    .append_event(
                        rpc_method.to_string(),
                        Some(req.turn_id.clone()),
                        Some(req.chat_id.clone()),
                        json!({
                            "tool": tool_name,
                            "rpc": rpc_method,
                            "ok": false,
                            "durationMs": (now_unix_millis() - started_ms).max(0),
                            "error": e.to_string(),
                        })
                        .to_string(),
                    )
                    .await;
                Some(ExecutedToolOutput {
                    result_json: json!({ "status": "error", "ok": false, "error": e.to_string(), "target": "daemon", "retryable": true }).to_string(),
                    is_err: true,
                    partial_failure: false,
                    tainted: rpc_method != "browser.close",
                    approval_timed_out: false,
                    browser_meta: None,
                })
            }
        }
    }

    async fn call_gemini_step(
        &self,
        http: &reqwest::Client,
        req: &TurnStartRequest,
        api_key: &str,
        history: &[Value],
        live: &Arc<Mutex<LiveTurnState>>,
        disable_tools: bool,
    ) -> Result<LlmStepOutput, String> {
        let base = normalize_gemini_base_url(&req.base_url);
        let model_path = if req.model_id.starts_with("models/") {
            req.model_id.clone()
        } else {
            format!("models/{}", req.model_id)
        };
        let url = format!("{base}/{model_path}:streamGenerateContent?alt=sse");
        let endpoint_hint = format!("{model_path}:streamGenerateContent");

        let (stable_system, volatile_suffix) = split_prompt_prefix(&req.system_prompt);
        let contents = build_merged_gemini_contents(history, req.messages.len(), volatile_suffix);

        let mut body = json!({
            "contents": contents,
        });
        if !stable_system.trim().is_empty() {
            body["systemInstruction"] = json!({
                "parts": [{ "text": stable_system }],
            });
        }
        if !req.tools.is_empty() {
            let mut sorted_tools: Vec<&TurnToolSpec> = req.tools.iter().collect();
            sorted_tools.sort_by(|a, b| a.name.cmp(&b.name));
            let decls: Vec<Value> = sorted_tools
                .into_iter()
                .map(|t| {
                    let mut d = json!({
                        "name": t.name,
                        "description": t.description,
                    });
                    if let Some(sanitized) = sanitize_for_gemini_schema(&t.input_schema, true) {
                        let has_props = sanitized
                            .get("properties")
                            .and_then(Value::as_object)
                            .map(|m| !m.is_empty())
                            .unwrap_or(false);
                        if has_props {
                            d["parameters"] = sanitized;
                        }
                    }
                    d
                })
                .collect();
            body["tools"] = json!([{ "functionDeclarations": decls }]);
            body["toolConfig"] = json!({
                "functionCallingConfig": { "mode": if disable_tools { "NONE" } else { "AUTO" } }
            });
        }
        if let Some(ref effort) = req.thinking_effort {
            let lower = effort.trim().to_ascii_lowercase();
            if !lower.is_empty() && lower != "none" {
                let lvl = match lower.as_str() {
                    "minimal" => "MINIMAL",
                    "low" => "LOW",
                    "medium" => "MEDIUM",
                    "high" | "xhigh" => "HIGH",
                    _ => "LOW",
                };
                body["generationConfig"] = json!({
                    "thinkingConfig": {
                        "thinkingLevel": lvl,
                        "includeThoughts": true,
                    }
                });
            }
        }

        let mut attempt = 0u8;
        let mut resp = loop {
            attempt += 1;
            let mut http_req = http.post(&url).json(&body);
            if !api_key.is_empty() {
                http_req = http_req.header("x-goog-api-key", api_key);
            }
            let opencode_session = opencode_session_id_for_chat(&req.chat_id, &req.turn_id);
            http_req = apply_openai_compat_headers(http_req, &url, &opencode_session);
            let r = http_req
                .send()
                .await
                .map_err(|e| format!("gemini network: {e}"))?;
            let status = r.status();
            if status.is_success() {
                break r;
            }
            let err_body = read_response_text_bounded(r, MAX_ERROR_BODY_BYTES, true)
                .await
                .unwrap_or_default();
            // Transparently invalidate & retry once without `cachedContent` if Gemini reports 404 for an expired cache handle.
            if attempt == 1
                && status.as_u16() == 404
                && body.as_object().map(|o| o.contains_key("cachedContent")).unwrap_or(false)
            {
                if let Some(obj) = body.as_object_mut() {
                    obj.remove("cachedContent");
                }
                tracing::warn!(
                    model = %req.model_id,
                    "Gemini cachedContent returned 404 NOT_FOUND; invalidating cache handle and retrying once without cachedContent"
                );
                continue;
            }
            return Err(format_http_error(
                "Gemini",
                status.as_u16(),
                &endpoint_hint,
                &err_body,
            ));
        };

        let mut out = LlmStepOutput::default();
        let mut sse_buf = SseLineBuffer::new(MAX_SSE_LINE_BUFFER_BYTES);
        let mut call_counter = 0usize;

        while let Some(bytes) = resp.chunk().await.map_err(|e| format!("gemini stream: {e}"))? {
            let lines = sse_buf.push_chunk(&bytes)?;
            for line in lines {
                process_gemini_sse_line(&line, &mut out, live, &mut call_counter).await;
            }
        }
        if let Some(remaining) = sse_buf.flush_remaining() {
            process_gemini_sse_line(&remaining, &mut out, live, &mut call_counter).await;
        }
        if let Some(err_msg) = out.stream_error.take() {
            if out.text.trim().is_empty() && out.tool_calls.is_empty() {
                return Err(format!("Gemini SSE stream error: {err_msg}"));
            }
        }
        Ok(out)
    }

    async fn call_openai_compat_step(
        &self,
        http: &reqwest::Client,
        req: &TurnStartRequest,
        api_key: &str,
        history: &[Value],
        live: &Arc<Mutex<LiveTurnState>>,
        disable_tools: bool,
    ) -> Result<LlmStepOutput, String> {
        let base = req.base_url.trim().trim_end_matches('/');
        let url = if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        };
        let (stable_system, volatile_suffix) = split_prompt_prefix(&req.system_prompt);
        let mut msgs = Vec::new();
        if !stable_system.trim().is_empty() {
            msgs.push(json!({ "role": "system", "content": stable_system }));
        }
        for m in history {
            msgs.push(json!({
                "role": m["role"].as_str().unwrap_or("user"),
                "content": m["text"].as_str().unwrap_or(""),
            }));
        }
        // P2-4: Pin volatile memories suffix to the original user message (before synthetic tool-result turns).
        if let Some(volatile) = volatile_suffix {
            let sys_offset = usize::from(!stable_system.trim().is_empty());
            let orig_end = (sys_offset + req.messages.len()).min(msgs.len());
            if let Some(orig_user) = msgs[sys_offset..orig_end]
                .iter_mut()
                .rev()
                .find(|m| m["role"].as_str() == Some("user"))
            {
                let existing = orig_user["content"].as_str().unwrap_or("").to_string();
                orig_user["content"] = json!(format!("{existing}\n\n{volatile}"));
            }
        }
        let mut body = json!({
            "model": req.model_id,
            "messages": msgs,
            "stream": true,
            "stream_options": { "include_usage": true },
            "prompt_cache_key": req.chat_id,
        });
        if !req.tools.is_empty() {
            let mut sorted_tools: Vec<&TurnToolSpec> = req.tools.iter().collect();
            sorted_tools.sort_by(|a, b| a.name.cmp(&b.name));
            let tools: Vec<Value> = sorted_tools
                .into_iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": if t.input_schema.is_object() { t.input_schema.clone() } else { json!({"type": "object", "properties": {}}) },
                        }
                    })
                })
                .collect();
            body["tools"] = Value::Array(tools);
            if disable_tools {
                body["tool_choice"] = json!("none");
            }
        }

        let mut http_req = http.post(&url).json(&body);
        if !api_key.is_empty() {
            http_req = http_req.bearer_auth(api_key);
        }
        let opencode_session = opencode_session_id_for_chat(&req.chat_id, &req.turn_id);
        http_req = apply_openai_compat_headers(http_req, &url, &opencode_session);
        let mut resp = http_req.send().await.map_err(|e| format!("openai-compat network: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_response_text_bounded(resp, MAX_ERROR_BODY_BYTES, true)
                .await
                .unwrap_or_default();
            return Err(format_http_error(
                "Provider",
                status.as_u16(),
                "chat/completions",
                &err_body,
            ));
        }

        let mut out = LlmStepOutput::default();
        let mut partial_calls: HashMap<usize, (String, String, String)> = HashMap::new();
        let mut sse_buf = SseLineBuffer::new(MAX_SSE_LINE_BUFFER_BYTES);

        while let Some(bytes) = resp.chunk().await.map_err(|e| format!("openai-compat stream: {e}"))? {
            let lines = sse_buf.push_chunk(&bytes)?;
            for line in lines {
                process_openai_sse_line(&line, &mut out, &mut partial_calls, live).await;
            }
        }
        if let Some(remaining) = sse_buf.flush_remaining() {
            process_openai_sse_line(&remaining, &mut out, &mut partial_calls, live).await;
        }
        let mut keys: Vec<usize> = partial_calls.keys().copied().collect();
        keys.sort_unstable();
        for idx in keys {
            if let Some((cid, name, args_str)) = partial_calls.remove(&idx) {
                if !name.is_empty() {
                    let args_val = if args_str.trim().is_empty() {
                        json!({})
                    } else {
                        match serde_json::from_str::<Value>(&args_str) {
                            Ok(v) => v,
                            Err(e) => json!({ "__kira_malformed_args_error": e.to_string() }),
                        }
                    };
                    out.tool_calls.push(ParsedToolCall {
                        call_id: cid,
                        name,
                        args: args_val,
                    });
                }
            }
        }
        if let Some(err_msg) = out.stream_error.take() {
            if out.text.trim().is_empty() && out.tool_calls.is_empty() {
                return Err(format!("Provider SSE stream error: {err_msg}"));
            }
        }
        Ok(out)
    }

    async fn call_anthropic_step(
        &self,
        http: &reqwest::Client,
        req: &TurnStartRequest,
        api_key: &str,
        history: &[Value],
        live: &Arc<Mutex<LiveTurnState>>,
        disable_tools: bool,
    ) -> Result<LlmStepOutput, String> {
        let base = req.base_url.trim().trim_end_matches('/');
        let url = if base.ends_with("/messages") {
            base.to_string()
        } else {
            format!("{base}/messages")
        };
        let (stable_system, volatile_suffix) = split_prompt_prefix(&req.system_prompt);
        // P2-4: Attach volatile memories suffix to the original user message before tool-result turns!
        let mut merged_msgs: Vec<(String, String)> = Vec::new();
        let orig_user_history_idx = history
            .iter()
            .take(req.messages.len())
            .rposition(|m| m["role"].as_str() != Some("assistant"));
        for (h_idx, m) in history.iter().enumerate() {
            let role = if m["role"].as_str() == Some("assistant") { "assistant" } else { "user" }.to_string();
            let mut txt = m["text"].as_str().unwrap_or("").to_string();
            if Some(h_idx) == orig_user_history_idx {
                if let Some(volatile) = volatile_suffix {
                    if !txt.is_empty() {
                        txt.push_str("\n\n");
                    }
                    txt.push_str(volatile);
                }
            }
            if let Some(last) = merged_msgs.last_mut() {
                if last.0 == role {
                    if !last.1.is_empty() && !txt.is_empty() {
                        last.1.push_str("\n\n");
                    }
                    last.1.push_str(&txt);
                    continue;
                }
            }
            merged_msgs.push((role, txt));
        }
        // Place Anthropic ephemeral HISTORY_PREFIX breakpoint on the penultimate message when multi-turn.
        let cache_breakpoint_idx = if merged_msgs.len() >= 2 {
            Some(merged_msgs.len() - 2)
        } else {
            None
        };
        let msgs: Vec<Value> = merged_msgs
            .into_iter()
            .enumerate()
            .map(|(idx, (role, txt))| {
                if cache_breakpoint_idx == Some(idx) {
                    json!({
                        "role": role,
                        "content": [{
                            "type": "text",
                            "text": txt,
                            "cache_control": { "type": "ephemeral" }
                        }],
                    })
                } else {
                    json!({
                        "role": role,
                        "content": txt,
                    })
                }
            })
            .collect();
        let mut body = json!({
            "model": req.model_id,
            "max_tokens": 8192,
            "messages": msgs,
        });
        if !stable_system.trim().is_empty() {
            body["system"] = json!([{
                "type": "text",
                "text": stable_system,
                "cache_control": { "type": "ephemeral" }
            }]);
        }
        if !req.tools.is_empty() {
            let mut sorted_tools: Vec<&TurnToolSpec> = req.tools.iter().collect();
            sorted_tools.sort_by(|a, b| a.name.cmp(&b.name));
            let last_idx = sorted_tools.len().saturating_sub(1);
            let tools: Vec<Value> = sorted_tools
                .into_iter()
                .enumerate()
                .map(|(idx, t)| {
                    let mut tool_obj = json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": if t.input_schema.is_object() { t.input_schema.clone() } else { json!({"type": "object", "properties": {}}) },
                    });
                    if idx == last_idx {
                        tool_obj["cache_control"] = json!({ "type": "ephemeral" });
                    }
                    tool_obj
                })
                .collect();
            body["tools"] = Value::Array(tools);
            if disable_tools {
                body["tool_choice"] = json!({ "type": "none" });
            }
        }
        let opencode_session = opencode_session_id_for_chat(&req.chat_id, &req.turn_id);
        let http_req = apply_openai_compat_headers(
            http.post(&url)
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body),
            &url,
            &opencode_session,
        );
        let resp = http_req
            .send()
            .await
            .map_err(|e| format!("anthropic network: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_response_text_bounded(resp, MAX_ERROR_BODY_BYTES, true)
                .await
                .unwrap_or_default();
            return Err(format!(
                "Anthropic HTTP {}: {}",
                status.as_u16(),
                err_body.chars().take(280).collect::<String>()
            ));
        }
        let text_body = read_response_text_bounded(resp, MAX_ANTHROPIC_RESPONSE_BYTES, false)
            .await
            .map_err(|e| format!("anthropic body: {e}"))?;
        let v: Value = serde_json::from_str(&text_body).map_err(|e| format!("anthropic json: {e}"))?;
        let mut out = LlmStepOutput::default();
        if let Some(sr) = v.get("stop_reason").and_then(Value::as_str) {
            out.finish_reason = Some(sr.to_string());
        }
        if let Some(u) = v.get("usage") {
            out.usage.input_tokens = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
            out.usage.output_tokens = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
            out.usage.cached_tokens = u.get("cache_read_input_tokens").and_then(Value::as_u64).unwrap_or(0);
        }
        if let Some(blocks) = v.get("content").and_then(Value::as_array) {
            for b in blocks {
                match b.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(t) = b.get("text").and_then(Value::as_str) {
                            out.text.push_str(t);
                            let mut st = live.lock().await;
                            st.reply_text.push_str(t);
                            let mut delta = TurnDeltaItem::new("text");
                            delta.text = Some(t.to_string());
                            st.push_delta(delta);
                        }
                    }
                    Some("tool_use") => {
                        let cid = b.get("id").and_then(Value::as_str).unwrap_or("call_1").to_string();
                        let name = b.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                        let input = b.get("input").cloned().unwrap_or_else(|| json!({}));
                        if !name.is_empty() {
                            out.tool_calls.push(ParsedToolCall {
                                call_id: cid,
                                name,
                                args: input,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }
}

async fn process_gemini_sse_line(
    line: &str,
    out: &mut LlmStepOutput,
    live: &Arc<Mutex<LiveTurnState>>,
    call_counter: &mut usize,
) {
    let Some(data) = line.strip_prefix("data:") else {
        return;
    };
    let data = data.trim();
    if data.is_empty() || data == "[DONE]" {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return;
    };
    if let Some(err_msg) = extract_sse_error_message(&v) {
        out.stream_error = Some(err_msg);
        return;
    }
    if let Some(u) = v.get("usageMetadata") {
        out.usage.input_tokens = u
            .get("promptTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.input_tokens);
        out.usage.output_tokens = u
            .get("candidatesTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.output_tokens);
        out.usage.cached_tokens = u
            .get("cachedContentTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.cached_tokens);
        out.usage.reasoning_tokens = u
            .get("thoughtsTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.reasoning_tokens);
    }
    if let Some(br) = v
        .get("promptFeedback")
        .and_then(|pf| pf.get("blockReason"))
        .and_then(Value::as_str)
    {
        out.block_reason = Some(br.to_string());
    }
    if let Some(cand) = v.get("candidates").and_then(Value::as_array).and_then(|c| c.first()) {
        if let Some(fr) = cand.get("finishReason").and_then(Value::as_str) {
            out.finish_reason = Some(fr.to_string());
        }
        if let Some(fm) = cand.get("finishMessage").and_then(Value::as_str) {
            out.finish_message = Some(fm.chars().take(300).collect());
        }
    }
    if let Some(parts) = v
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(Value::as_array)
    {
        for part in parts {
            if let Some(fc) = part.get("functionCall") {
                let name = fc.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                if !name.is_empty() {
                    *call_counter += 1;
                    let cid = fc
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("call_{}", *call_counter));
                    let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                    out.tool_calls.push(ParsedToolCall {
                        call_id: cid,
                        name,
                        args,
                    });
                }
                continue;
            }
            if let Some(text) = part.get("text").and_then(Value::as_str) {
                if text.is_empty() {
                    continue;
                }
                let is_thought = part.get("thought").and_then(Value::as_bool).unwrap_or(false);
                if is_thought {
                    out.thinking.push_str(text);
                    let mut st = live.lock().await;
                    st.thinking_text.push_str(text);
                    let mut delta = TurnDeltaItem::new("thinking");
                    delta.text = Some(text.to_string());
                    st.push_delta(delta);
                } else {
                    out.text.push_str(text);
                    let mut st = live.lock().await;
                    st.reply_text.push_str(text);
                    let mut delta = TurnDeltaItem::new("text");
                    delta.text = Some(text.to_string());
                    st.push_delta(delta);
                }
            }
        }
    }
}

async fn process_openai_sse_line(
    line: &str,
    out: &mut LlmStepOutput,
    partial_calls: &mut HashMap<usize, (String, String, String)>,
    live: &Arc<Mutex<LiveTurnState>>,
) {
    let Some(data) = line.strip_prefix("data:") else {
        return;
    };
    let data = data.trim();
    if data.is_empty() || data == "[DONE]" {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return;
    };
    if let Some(err_msg) = extract_sse_error_message(&v) {
        out.stream_error = Some(err_msg);
        return;
    }
    if let Some(u) = v.get("usage") {
        out.usage.input_tokens = u
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.input_tokens);
        out.usage.output_tokens = u
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.output_tokens);
        out.usage.cached_tokens = u
            .get("prompt_tokens_details")
            .and_then(|d| d.get("cached_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.cached_tokens);
        out.usage.reasoning_tokens = u
            .get("completion_tokens_details")
            .and_then(|d| d.get("reasoning_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(out.usage.reasoning_tokens);
    }
    if let Some(first_choice) = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        if let Some(fr) = first_choice.get("finish_reason").and_then(Value::as_str) {
            if !fr.is_empty() {
                out.finish_reason = Some(fr.to_string());
            }
        }
        if let Some(delta) = first_choice.get("delta") {
            if let Some(reasoning) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.thinking.push_str(reasoning);
                let mut st = live.lock().await;
                st.thinking_text.push_str(reasoning);
                let mut d = TurnDeltaItem::new("thinking");
                d.text = Some(reasoning.to_string());
                st.push_delta(d);
            }
            if let Some(content) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.text.push_str(content);
                let mut st = live.lock().await;
                st.reply_text.push_str(content);
                let mut d = TurnDeltaItem::new("text");
                d.text = Some(content.to_string());
                st.push_delta(d);
            }
            if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let entry = partial_calls
                        .entry(idx)
                        .or_insert_with(|| (format!("call_{idx}"), String::new(), String::new()));
                    if let Some(id) = tc
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.0 = id.to_string();
                    }
                    if let Some(func) = tc.get("function") {
                        if let Some(name) = func.get("name").and_then(Value::as_str) {
                            entry.1.push_str(name);
                        }
                        if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                            entry.2.push_str(args);
                        }
                    }
                }
            }
        }
    }
}

fn normalize_args_for_loop_sig(args: &Value) -> String {
    match args {
        Value::Object(map) => {
            let mut filtered = serde_json::Map::new();
            for (k, v) in map {
                if k != "snapshot_id" && k != "snapshotId" && k != "idempotency_key" && k != "idempotencyKey" {
                    filtered.insert(k.clone(), v.clone());
                }
            }
            Value::Object(filtered).to_string()
        }
        other => other.to_string(),
    }
}

fn strip_large_base64_for_llm(val: &mut Value, keep_small_screenshot: bool) {
    match val {
        Value::Object(obj) => {
            for key in ["annotatedScreenshotBase64", "screenshotBase64", "base64"] {
                if let Some(raw) = obj.get(key).and_then(Value::as_str) {
                    let len = raw.len();
                    if !keep_small_screenshot || len > 4_096 {
                        obj.remove(key);
                        obj.insert(format!("{key}Omitted"), json!(true));
                        obj.insert(format!("{key}Bytes"), json!(len));
                    }
                }
            }
            for (_, v) in obj.iter_mut() {
                strip_large_base64_for_llm(v, keep_small_screenshot);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                strip_large_base64_for_llm(item, keep_small_screenshot);
            }
        }
        _ => {}
    }
}

fn canonicalize_tool_args(tool_name: &str, args: &Value) -> Value {
    let Some(map) = args.as_object() else {
        return args.clone();
    };
    let mut out = map.clone();
    if tool_name.starts_with("kira_script_") {
        if !out.contains_key("script_id") {
            if let Some(id_val) = out.get("scriptId").or_else(|| out.get("id")).cloned() {
                out.insert("script_id".to_string(), id_val);
            }
        }
        if tool_name == "kira_script_run" {
            if let Some(Value::String(raw)) = out.get("args").cloned() {
                let trimmed = raw.trim();
                if trimmed.starts_with('{') && trimmed.ends_with('}') {
                    if let Ok(parsed @ Value::Object(_)) = serde_json::from_str::<Value>(trimmed) {
                        out.insert("args".to_string(), parsed);
                    }
                }
            }
        }
    } else if tool_name.starts_with("daemon_routine_") || tool_name.starts_with("daemon_schedule_") {
        if !out.contains_key("routine_id") {
            if let Some(id_val) = out
                .get("routineId")
                .or_else(|| out.get("schedule_id"))
                .or_else(|| out.get("scheduleId"))
                .or_else(|| out.get("id"))
                .cloned()
            {
                out.insert("routine_id".to_string(), id_val);
            }
        }
    }
    Value::Object(out)
}

/// P1-29: Strict read-only allowlist for parallel `tool_batch` execution.
/// Any tool not explicitly classified as pure read-only (including webhooks, thread/domain writes,
/// scripts, shell exec, schedules, browser commits, or unknown tools) runs sequentially!
fn is_mutating_batch_tool(tool_name: &str) -> bool {
    !matches!(
        tool_name,
        "daemon_host_status"
            | "kira_tools_search"
            | "daemon_fs_list"
            | "daemon_fs_read"
            | "daemon_fs_search"
            | "daemon_logs_read"
            | "daemon_schedule_list"
            | "daemon_routine_list"
            | "daemon_mcp_list"
            | "daemon_mcp_status"
            | "daemon_trigger_list"
            | "daemon_connector_list"
            | "daemon_secret_list"
            | "daemon_kv_get"
            | "daemon_kv_list"
            | "daemon_exec_status"
            | "kira_script_list"
            | "kira_script_inspect"
            | "browser_snapshot"
            | "browser_read"
            | "browser_status"
            | "browser_tabs"
            | "kira_thread_get_main"
            | "kira_thread_list_or_search"
            | "kira_thread_inspect"
            | "note_list"
            | "note_read"
            | "checklist_list"
            | "reminder_list"
            | "query_life_items"
            | "memory_search"
            | "calendar_read"
    )
}

/// Normalizes phone-schema `daemon_schedule_create` arguments (`name`, `delay_minutes`, `run_at_iso`,
/// `interval_minutes`, `cron_expr`, `script_id`, `fetch_url`, `prompt`, `message`, `notify_on`) into
/// canonical `routines.upsert` parameters matching `DaemonWorkspaceTools.kt`.
fn normalize_schedule_create_args(req: &TurnStartRequest, args: &Value, now_ms: i64) -> Option<Value> {
    let mut p = args.as_object()?.clone();
    p.entry("space_id".to_string()).or_insert_with(|| json!(req.space_id));
    p.entry("origin_chat_id".to_string()).or_insert_with(|| json!(req.chat_id));

    let name = p
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            p.get("routine_id")
                .or_else(|| p.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })?;
    p.insert("name".to_string(), json!(name));

    let has_routine_id = p
        .get("routine_id")
        .or_else(|| p.get("routineId"))
        .or_else(|| p.get("schedule_id"))
        .or_else(|| p.get("id"))
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !has_routine_id {
        let slug: String = name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
            .trim_matches('_')
            .chars()
            .take(32)
            .collect();
        let slug = if slug.is_empty() { "routine".to_string() } else { slug };
        let short_hash = crate::crypto::random_hex(4);
        p.insert("routine_id".to_string(), json!(format!("{slug}_{short_hash}")));
    }

    let has_cron = p
        .get("cron_expr")
        .or_else(|| p.get("cronExpr"))
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !has_cron {
        if let Some(delay_min) = p
            .get("delay_minutes")
            .or_else(|| p.get("delayMinutes"))
            .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|i| i as f64)))
        {
            if delay_min > 0.0 {
                let fire_ms = now_ms + (delay_min * 60_000.0) as i64;
                p.insert("cron_expr".to_string(), json!(format!("once:{fire_ms}")));
            }
        } else if let Some(iso) = p
            .get("run_at_iso")
            .or_else(|| p.get("runAtIso"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let dt = chrono::DateTime::parse_from_rfc3339(iso).ok()?;
            p.insert("cron_expr".to_string(), json!(format!("once:{}", dt.timestamp_millis())));
        } else if let Some(interval_min) = p
            .get("interval_minutes")
            .or_else(|| p.get("intervalMinutes"))
            .and_then(Value::as_i64)
        {
            let mins = interval_min.clamp(1, 59);
            p.insert("cron_expr".to_string(), json!(format!("*/{mins} * * * *")));
        } else {
            return None;
        }
    }

    let has_steps = p
        .get("steps")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false)
        || p.get("steps_json")
            .and_then(Value::as_str)
            .map(|s| s.trim().starts_with('[') && s.trim().len() > 2)
            .unwrap_or(false);
    if !has_steps {
        let mut steps: Vec<Value> = Vec::new();
        let script_id = p
            .get("script_id")
            .or_else(|| p.get("scriptId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let fetch_url = p
            .get("fetch_url")
            .or_else(|| p.get("fetchUrl"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let prompt_str = p
            .get("prompt")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let message_str = p
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(sid) = script_id {
            let sargs = p
                .get("script_args")
                .or_else(|| p.get("scriptArgs"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            steps.push(json!({ "kind": "script", "script_id": sid, "arguments": sargs }));
            if let Some(msg) = message_str {
                steps.push(json!({ "kind": "template", "prompt": msg }));
            } else if let Some(pr) = prompt_str {
                steps.push(json!({ "kind": "llm", "prompt": pr }));
            } else {
                steps.push(json!({ "kind": "template", "prompt": "{{prev}}" }));
            }
        } else if let Some(url) = fetch_url {
            let mut fetch_step = json!({ "kind": "http_fetch", "url": url });
            if let Some(jp) = p.get("json_path").or_else(|| p.get("jsonPath")).and_then(Value::as_str) {
                fetch_step["json_path"] = json!(jp);
            }
            steps.push(fetch_step);
            if let Some(msg) = message_str {
                steps.push(json!({ "kind": "template", "prompt": msg }));
            } else if let Some(pr) = prompt_str {
                steps.push(json!({ "kind": "llm", "prompt": pr }));
            } else {
                steps.push(json!({ "kind": "template", "prompt": "{{prev}}" }));
            }
        } else if let Some(msg) = message_str {
            steps.push(json!({ "kind": "template", "prompt": msg }));
        } else if let Some(pr) = prompt_str {
            steps.push(json!({ "kind": "llm", "prompt": pr }));
        } else {
            return None;
        }
        p.insert("steps".to_string(), Value::Array(steps));
    }
    Some(Value::Object(p))
}

fn is_content_filter_stop(finish_reason: Option<&str>, block_reason: Option<&str>) -> bool {
    if block_reason.map(|s| !s.trim().is_empty()).unwrap_or(false) {
        return true;
    }
    matches!(
        finish_reason.map(|s| s.trim().to_ascii_uppercase()).as_deref(),
        Some("SAFETY" | "IMAGE_SAFETY" | "RECITATION" | "PROHIBITED_CONTENT" | "BLOCKLIST" | "SPII" | "CONTENT_FILTER")
    )
}

const CORE_DIRECT_TOOL_NAMES: &[&str] = &[
    "kira_tools_search",
    "kira_tool_call",
    "tool_batch",
    "kira_present_ui",
    "mcp_tools_search",
    "mcp_tool_call",
    "kira_script_list",
    "kira_script_run",
    "kira_script_inspect",
    "kira_script_save",
    "kira_script_patch",
    "kira_script_update",
    "kira_script_delete",
    "memory_search",
    "memory_save",
    "note_create",
    "note_list",
    "reminder_create",
    "reminder_list",
    "datetime",
    "calculator",
    "history_search",
    "knowledge_search",
    "web_search",
    "url_read",
    "daemon_host_status",
    "daemon_workspace_exec",
    "daemon_fs_list",
    "daemon_fs_read",
    "daemon_logs_read",
    "daemon_schedule_list",
    "daemon_schedule_create",
    "daemon_routine_update",
    "daemon_mcp_list",
    "daemon_mcp_call",
];

const HISTORY_CHECKPOINT_TRIGGER_CHARS: usize = 140_000;
const HISTORY_CHECKPOINT_MIN_STEP_INTERVAL: usize = 8;
const HISTORY_COMPACT_PRESERVE_RECENT_MSGS: usize = 6;
const HISTORY_COMPACT_MSG_THRESHOLD_CHARS: usize = 1_800;

fn compact_text_for_schema(raw: &str, max_chars: usize) -> String {
    let clean = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let char_count = clean.chars().count();
    if char_count <= max_chars {
        return clean;
    }
    let cut: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
    if let Some(pos) = cut.rfind(' ') {
        if pos > cut.len() / 2 {
            let trimmed = cut[..pos].trim_end_matches(['.', ',', ';']);
            return format!("{trimmed}…");
        }
    }
    format!("{cut}…")
}

fn compact_schema_value(val: &Value, depth: usize) -> Value {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                if depth <= 8
                    && matches!(
                        k.as_str(),
                        "$schema" | "$id" | "title" | "examples" | "$comment"
                    )
                {
                    continue;
                }
                if depth <= 8 && k == "additionalProperties" && v.as_bool() == Some(false) {
                    continue;
                }
                if depth <= 8 && k == "description" {
                    if let Some(s) = v.as_str() {
                        let c = compact_text_for_schema(s, 80);
                        if !c.is_empty() {
                            out.insert(k.clone(), Value::String(c));
                        }
                        continue;
                    }
                }
                out.insert(k.clone(), compact_schema_value(v, depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| compact_schema_value(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn compact_tool_spec_for_llm(t: &TurnToolSpec) -> TurnToolSpec {
    TurnToolSpec {
        name: t.name.clone(),
        description: compact_text_for_schema(&t.description, 140),
        input_schema: compact_schema_value(&t.input_schema, 0),
    }
}

fn default_kira_tools_search_spec() -> TurnToolSpec {
    TurnToolSpec {
        name: "kira_tools_search".to_string(),
        description: "Search extended Kira tools & schemas (daemon admin: fs_write/patch, exec_status, triggers, mcp_add/status/reset_circuit, connectors, secrets, kv; browser_*; t3_*; calendar_*; kira_thread_*; life hub; checklists; webhooks; diagnostics).".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Keywords or group (e.g. mcp, browser, t3, secret, calendar, thread)" },
                "limit": { "type": "integer", "description": "Max tools to return (1..20, default 10)" }
            },
            "required": ["query"]
        }),
    }
}

fn redact_json_strings(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(crate::server::redact_forensic_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json_strings).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), redact_json_strings(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn default_daemon_mcp_reset_circuit_spec() -> TurnToolSpec {
    TurnToolSpec {
        name: "daemon_mcp_reset_circuit".to_string(),
        description: "Reset the tripped circuit breaker and cached HTTP session for a hosted MCP server on the daemon.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "string", "description": "Hosted MCP server_id or label whose circuit breaker should be reset" }
            },
            "required": ["server_id"]
        }),
    }
}

fn default_kira_tool_call_spec() -> TurnToolSpec {
    TurnToolSpec {
        name: "kira_tool_call".to_string(),
        description: "Invoke any extended Kira tool by exact tool_name (from kira_tools_search or context) with JSON arguments.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "tool_name": { "type": "string", "description": "Exact tool name (e.g. daemon_mcp_reset_circuit, browser_open)" },
                "arguments": { "type": "object", "description": "JSON arguments object for the target tool" }
            },
            "required": ["tool_name"]
        }),
    }
}

fn is_trivial_message_for_effort(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 32 || trimmed.contains('\n') {
        return false;
    }
    if trimmed.contains("http") || trimmed.contains('/') || trimmed.contains('`') || trimmed.contains('?') {
        return false;
    }
    let normalized = trimmed
        .to_lowercase()
        .trim_end_matches(['!', '.', '،', '؟'])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if matches!(
        normalized.as_str(),
        "ping" | "pong" | "test" | "testing" | "hi" | "hello" | "hey" | "yo" | "sup"
            | "ok" | "okay" | "k" | "kk" | "yep" | "yes" | "no" | "nope" | "sure" | "done"
            | "thanks" | "thank you" | "thx" | "ty" | "cool" | "nice" | "great" | "good"
            | "gm" | "gn" | "good morning" | "good night"
            | "هاي" | "هلا" | "اهلا" | "أهلا" | "مرحبا" | "مرحباً" | "السلام عليكم" | "سلام"
            | "تمام" | "ماشي" | "اوكي" | "أوكي" | "اوك" | "شكرا" | "شكراً" | "يسلمو" | "تسلم"
            | "تيست" | "تست" | "نجرب" | "ايوه" | "أيوه" | "نعم" | "لا" | "حلو" | "ممتاز"
    ) {
        return true;
    }
    // Match `ping 1`, `ping #2`, `test 3`, `تيست 1`
    let mut parts = normalized.split_whitespace();
    if let (Some(head), Some(tail), None) = (parts.next(), parts.next(), parts.next()) {
        if matches!(head, "ping" | "test" | "تيست" | "تست") {
            let digits = tail.trim_start_matches('#');
            if !digits.is_empty() && digits.len() <= 3 && digits.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Normalizes tool schemas (deterministic compaction + key sorting), auto-partitions oversized
/// legacy tool lists (>45 tools) into a cache-stable core + `kira_tools_search`/`kira_tool_call`,
/// and applies safe adaptive reasoning effort for unambiguously trivial pings/acks.
pub(crate) fn optimize_turn_request_for_cache_and_tokens(req: &mut TurnStartRequest) {
    // 1. Compact & deterministically sort all declared tools.
    req.tools = req.tools.iter().map(compact_tool_spec_for_llm).collect();
    req.extended_tools = req.extended_tools.iter().map(compact_tool_spec_for_llm).collect();

    // 2. Backwards-compatible auto-partition for older clients sending 46+ raw tools in `req.tools`:
    // keeps the compact cache-stable core in `req.tools` and moves the rest into `req.extended_tools`
    // while injecting `kira_tools_search` + `kira_tool_call` so zero capabilities are lost.
    if req.extended_tools.is_empty() && req.tools.len() > 45 {
        let mut core = Vec::new();
        let mut ext = Vec::new();
        for t in std::mem::take(&mut req.tools) {
            if CORE_DIRECT_TOOL_NAMES.contains(&t.name.as_str()) {
                core.push(t);
            } else {
                ext.push(t);
            }
        }
        if !ext.is_empty() {
            if !core.iter().any(|t| t.name == "kira_tools_search") {
                core.push(default_kira_tools_search_spec());
            }
            if !core.iter().any(|t| t.name == "kira_tool_call") {
                core.push(default_kira_tool_call_spec());
            }
        }
        req.tools = core;
        req.extended_tools = ext;
    }

    // 2b. Legacy-client compatibility: if a paired daemon turn includes `daemon_mcp_list` or
    // `daemon_mcp_status` but lacks `daemon_mcp_reset_circuit`, inject it into `extended_tools`
    // (never mutating `req.tools` / prompt cache!) and ensure `daemon_mcp_status` advertises `probe`.
    let has_daemon_mcp_tools = req
        .tools
        .iter()
        .chain(req.extended_tools.iter())
        .any(|t| t.name == "daemon_mcp_list" || t.name == "daemon_mcp_status");
    let has_reset_circuit = req
        .tools
        .iter()
        .chain(req.extended_tools.iter())
        .any(|t| t.name == "daemon_mcp_reset_circuit");
    if has_daemon_mcp_tools && !has_reset_circuit {
        req.extended_tools.push(default_daemon_mcp_reset_circuit_spec());
    }
    for spec in req.extended_tools.iter_mut() {
        if spec.name == "daemon_mcp_status" {
            if let Some(props) = spec
                .input_schema
                .as_object_mut()
                .and_then(|o| o.get_mut("properties"))
                .and_then(Value::as_object_mut)
            {
                props.entry("probe".to_string()).or_insert_with(|| {
                    json!({
                        "type": "boolean",
                        "description": "Perform a live tools/list probe and return toolCount or probeError"
                    })
                });
            }
        }
    }

    req.tools.sort_by(|a, b| a.name.cmp(&b.name));
    req.tools.dedup_by(|a, b| a.name == b.name);
    req.extended_tools.sort_by(|a, b| a.name.cmp(&b.name));
    req.extended_tools.dedup_by(|a, b| a.name == b.name);

    // 3. Adaptive reasoning effort: downgrade ONLY unambiguously trivial single-line pings/acks
    // on short/fresh conversations (`req.messages.len() <= 2`). Never downgrade multi-turn
    // confirmation replies (e.g. "yes", "ok", "تمام", "proceed") to minimal thinking!
    if req.messages.len() <= 2 {
        if let Some(ref effort) = req.thinking_effort {
            let lower = effort.trim().to_ascii_lowercase();
            if !lower.is_empty() && lower != "none" && lower != "minimal" {
                let last_user_text = req
                    .messages
                    .iter()
                    .rev()
                    .find(|m| m.role != "assistant")
                    .map(|m| m.text.as_str())
                    .unwrap_or("");
                if is_trivial_message_for_effort(last_user_text) {
                    req.thinking_effort = Some(
                        if req.dialect.eq_ignore_ascii_case("gemini") {
                            "minimal".to_string()
                        } else {
                            "low".to_string()
                        },
                    );
                }
            }
        }
    }
}

/// Cache-friendly checkpoint-based intra-turn compaction: NEVER mutates messages on every step
/// (which would bust intra-turn KV caches). Instead fires only at checkpoint boundaries when total
/// history exceeds `HISTORY_CHECKPOINT_TRIGGER_CHARS` and at least `HISTORY_CHECKPOINT_MIN_STEP_INTERVAL`
/// steps have elapsed since the previous compaction, stubbing only oversized earlier tool outputs.
pub(crate) fn compact_history_at_checkpoint(
    history: &mut [Value],
    initial_history_len: usize,
    step: usize,
    last_compaction_step: &mut Option<usize>,
) -> usize {
    if step == 0 || history.len() <= initial_history_len + HISTORY_COMPACT_PRESERVE_RECENT_MSGS {
        return 0;
    }
    if let Some(prev) = *last_compaction_step {
        if step.saturating_sub(prev) < HISTORY_CHECKPOINT_MIN_STEP_INTERVAL {
            return 0;
        }
    }
    let total_chars: usize = history
        .iter()
        .map(|m| m.get("text").and_then(Value::as_str).map(str::len).unwrap_or(0))
        .sum();
    if total_chars < HISTORY_CHECKPOINT_TRIGGER_CHARS {
        return 0;
    }
    let compact_end = history.len().saturating_sub(HISTORY_COMPACT_PRESERVE_RECENT_MSGS);
    let mut compacted = 0usize;
    for msg in &mut history[initial_history_len..compact_end] {
        if msg.get("role").and_then(Value::as_str) != Some("user") {
            continue;
        }
        let Some(txt) = msg.get("text").and_then(Value::as_str) else {
            continue;
        };
        if !txt.starts_with("[Tool Result:") || txt.chars().count() <= HISTORY_COMPACT_MSG_THRESHOLD_CHARS {
            continue;
        }
        let total = txt.chars().count();
        let head: String = txt.chars().take(420).collect();
        let tail: String = txt.chars().skip(total.saturating_sub(260)).collect();
        let lower = txt.to_ascii_lowercase();
        let has_untrusted =
            lower.contains("<untrusted_tool_output") || lower.contains("</untrusted_tool_output>");
        let stub = if has_untrusted {
            // Never slice raw `<untrusted_tool_output>...</untrusted_tool_output>` envelopes in half:
            // neutralize any partial boundary tags in head/tail and re-wrap cleanly inside one balanced envelope!
            let safe_head = neutralize_untrusted_envelope_tags(&head);
            let safe_tail = neutralize_untrusted_envelope_tags(&tail);
            format!(
                "[Tool Result: checkpoint-compacted untrusted output]\n<untrusted_tool_output source=\"checkpoint_compacted\">\n{safe_head}\n...[checkpoint-compacted earlier tool output: omitted {} of {} chars to preserve context budget]...\n{safe_tail}\n</untrusted_tool_output>",
                total.saturating_sub(680),
                total
            )
        } else {
            format!(
                "{head}\n...[checkpoint-compacted earlier tool output: omitted {} of {} chars to preserve context budget]...\n{tail}",
                total.saturating_sub(680),
                total
            )
        };
        msg["text"] = Value::String(stub);
        compacted += 1;
    }
    if compacted > 0 {
        *last_compaction_step = Some(step);
    }
    compacted
}

fn tool_result_clip_limit(tool_name: &str) -> usize {
    match tool_name {
        "kira_script_inspect" => 24_000,
        "tool_batch" => 20_000,
        "daemon_logs_read" => 14_000,
        _ => 8_000,
    }
}

fn clip_tool_result_with_marker(raw: &str, max_chars: usize) -> String {
    let total_chars = raw.chars().count();
    if total_chars <= max_chars {
        return raw.to_string();
    }
    // Preserve BOTH head (~70%) and tail (~28%) so trailing exit codes, errors, and summaries survive!
    let head_len = (max_chars * 70) / 100;
    let tail_len = max_chars.saturating_sub(head_len).saturating_sub(16);
    let head: String = raw.chars().take(head_len).collect();
    let tail: String = raw.chars().skip(total_chars.saturating_sub(tail_len)).collect();
    format!(
        "{head}\n...[truncated {} of {} chars; call again with offset]...\n{tail}",
        total_chars.saturating_sub(head_len + tail_len),
        total_chars
    )
}

fn extract_sse_error_message(v: &Value) -> Option<String> {
    let err = v.get("error")?;
    if err.is_null() {
        return None;
    }
    let msg = if let Some(s) = err.as_str() {
        s.to_string()
    } else if let Some(obj) = err.as_object() {
        let code = obj.get("code").and_then(|c| {
            c.as_i64()
                .map(|n| n.to_string())
                .or_else(|| c.as_str().map(ToString::to_string))
        });
        let status = obj.get("status").and_then(Value::as_str);
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("upstream stream error");
        match (code, status) {
            (Some(c), Some(st)) => format!("{c} {st}: {message}"),
            (Some(c), None) => format!("{c}: {message}"),
            (None, Some(st)) => format!("{st}: {message}"),
            (None, None) => message.to_string(),
        }
    } else {
        err.to_string()
    };
    let redacted = crate::server::redact_forensic_text(&msg);
    Some(redacted.chars().take(320).collect())
}

fn is_untrusted_tool_name(name: &str) -> bool {
    name.starts_with("browser_")
        || name.starts_with("mcp__")
        || name.starts_with("web_")
        || matches!(
            name,
            "url_read"
                | "mcp_tool_call"
                | "daemon_mcp_call"
                | "daemon_routine_run"
                | "webhook_call"
                | "connector_send"
                | "daemon_connector_test"
                | "kira_script_run"
                | "daemon_workspace_exec"
                | "daemon_exec"
        )
}

fn resolved_tool_name<'a>(tool_name: &'a str, args: &'a Value) -> &'a str {
    if tool_name == "kira_tool_call" {
        args.get("tool_name")
            .or_else(|| args.get("toolName"))
            .or_else(|| args.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(tool_name)
    } else {
        tool_name
    }
}

pub(crate) fn format_pause_reason_human(
    reason: &str,
    wall_clock_limit_ms: i64,
    repeat_error_trip_threshold: usize,
) -> String {
    match reason {
        "wall_clock_limit" => format!(
            "reached the {}-minute run safety timer",
            (wall_clock_limit_ms / 60_000).max(1)
        ),
        "loop_guard" => {
            "paused because the same tool call kept failing or returning identical results without progress"
                .to_string()
        }
        "repeat_error_breaker" => format!(
            "paused after hitting the same tool error {repeat_error_trip_threshold} times in a row"
        ),
        "empty_provider_response" => {
            "paused because the model provider returned an empty response after retries".to_string()
        }
        "content_filtered" => {
            "paused because the model provider's safety filter blocked the next output".to_string()
        }
        "awaiting_approval" => "paused while waiting for your approval".to_string(),
        _ => "reached the step budget for this turn".to_string(),
    }
}

fn escape_untrusted_closing_tag(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let needle = "</untrusted_tool_output";
    if !lower.contains(needle) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 16);
    let mut idx = 0usize;
    while let Some(pos) = lower[idx..].find(needle) {
        let abs = idx + pos;
        out.push_str(&raw[idx..abs]);
        out.push_str("&lt;");
        out.push_str(&raw[abs + 1..abs + needle.len()]);
        idx = abs + needle.len();
    }
    out.push_str(&raw[idx..]);
    out
}

fn neutralize_untrusted_envelope_tags(raw: &str) -> String {
    let step1 = escape_untrusted_closing_tag(raw);
    let lower = step1.to_ascii_lowercase();
    let needle = "<untrusted_tool_output";
    if !lower.contains(needle) {
        return step1;
    }
    let mut out = String::with_capacity(step1.len() + 16);
    let mut idx = 0usize;
    while let Some(pos) = lower[idx..].find(needle) {
        let abs = idx + pos;
        out.push_str(&step1[idx..abs]);
        out.push_str("&lt;");
        out.push_str(&step1[abs + 1..abs + needle.len()]);
        idx = abs + needle.len();
    }
    out.push_str(&step1[idx..]);
    out
}

/// Repairs literal unescaped control characters (`\n`, `\r`, `\t`) inside JSON string literals
/// (commonly produced when an LLM embeds a multi-line shell command inside a JSON-encoded `args` string).
fn repair_json_string_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    let mut in_str = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_str {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                out.push(ch);
                escaped = true;
            } else if ch == '"' {
                out.push(ch);
                in_str = false;
            } else if ch == '\n' {
                out.push_str("\\n");
            } else if ch == '\r' {
                out.push_str("\\r");
            } else if ch == '\t' {
                out.push_str("\\t");
            } else {
                out.push(ch);
            }
        } else {
            if ch == '"' {
                in_str = true;
            }
            out.push(ch);
        }
    }
    out
}

fn parse_batch_item_args_string(s: &str) -> Result<Value, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(m)) => Ok(Value::Object(m)),
        Ok(_) => Err("args string must decode to a JSON object".to_string()),
        Err(orig_err) => {
            let repaired = repair_json_string_control_chars(trimmed);
            match serde_json::from_str::<Value>(&repaired) {
                Ok(Value::Object(m)) => Ok(Value::Object(m)),
                _ => Err(format!(
                    "invalid JSON in item args string ({orig_err}); pass args as a JSON object or call the tool directly"
                )),
            }
        }
    }
}

/// Builds Gemini `contents` by attaching any volatile suffix to the original user turn as a distinct
/// `part` (never mutating raw user message text) and merging consecutive same-role messages into
/// separate `parts` (preventing consecutive `user` turns when tool results follow a user turn).
fn build_merged_gemini_contents(
    history: &[Value],
    orig_msg_count: usize,
    volatile_suffix: Option<&str>,
) -> Vec<Value> {
    let orig_len = orig_msg_count.min(history.len());
    let orig_user_idx = history[..orig_len]
        .iter()
        .rposition(|m| m["role"].as_str() != Some("assistant"));

    let mut merged: Vec<Value> = Vec::with_capacity(history.len());
    for (idx, m) in history.iter().enumerate() {
        let role = if m["role"].as_str() == Some("assistant") {
            "model"
        } else {
            "user"
        };
        let txt = m["text"].as_str().unwrap_or("");
        let mut msg_parts: Vec<Value> = vec![json!({ "text": txt })];
        if Some(idx) == orig_user_idx {
            if let Some(volatile) = volatile_suffix {
                msg_parts.push(json!({ "text": format!("\n\n{volatile}") }));
            }
        }
        if let Some(last) = merged.last_mut() {
            if last["role"].as_str() == Some(role) {
                if let Some(parts_arr) = last.get_mut("parts").and_then(Value::as_array_mut) {
                    parts_arr.extend(msg_parts);
                    continue;
                }
            }
        }
        merged.push(json!({
            "role": role,
            "parts": msg_parts,
        }));
    }
    merged
}

fn extract_target_key_from_args(args: &Value) -> String {
    for k in [
        "script_id", "scriptId", "id", "routine_id", "routineId", "schedule_id",
        "tool_name", "toolName", "url", "path", "command", "source", "ref", "selector", "action",
    ] {
        if let Some(s) = args.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            return s.chars().take(64).collect();
        }
    }
    if let Some(cmds) = args.get("commands").and_then(Value::as_array) {
        let joined: String = cmds
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join(";");
        if !joined.is_empty() {
            return joined.chars().take(64).collect();
        }
    }
    "_".to_string()
}

fn extract_error_entries(
    tool_name: &str,
    args: &Value,
    res_json: &str,
    is_err: bool,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let parsed = serde_json::from_str::<Value>(res_json).ok();
    if tool_name == "tool_batch" {
        if let Some(arr) = parsed.as_ref().and_then(|v| v.get("results")).and_then(Value::as_array) {
            for item in arr {
                let item_ok = item.get("ok").and_then(Value::as_bool).unwrap_or(true);
                let item_status = item.get("status").and_then(Value::as_str).unwrap_or("");
                if !item_ok || item_status == "error" {
                    let sub_tool = item
                        .get("tool")
                        .and_then(Value::as_str)
                        .unwrap_or("batch_item")
                        .to_string();
                    let sub_target = item
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("_")
                        .to_string();
                    let sub_err = item
                        .get("error")
                        .and_then(Value::as_str)
                        .or_else(|| item.get("result").and_then(|r| r.get("error")).and_then(Value::as_str))
                        .unwrap_or("error")
                        .chars()
                        .take(80)
                        .collect::<String>();
                    out.push((sub_tool, sub_target, sub_err));
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    let status = parsed.as_ref().and_then(|v| v.get("status")).and_then(Value::as_str).unwrap_or("");
    if is_err || status == "error" || status == "phone_offline" || status == "phone_bridge_timeout" {
        let code = parsed
            .as_ref()
            .and_then(|v| v.get("error").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .unwrap_or(if !status.is_empty() { status } else { "tool_error" })
            .chars()
            .take(80)
            .collect::<String>();
        let target = extract_target_key_from_args(args);
        out.push((tool_name.to_string(), target, code));
    }
    out
}

fn build_script_patch_diff_preview(args: &Value) -> String {
    if let Some(edits) = args.get("edits").and_then(Value::as_array) {
        let mut lines = Vec::new();
        for (idx, edit) in edits.iter().take(4).enumerate() {
            let old_s: String = edit
                .get("old_text")
                .or_else(|| edit.get("oldText"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(120)
                .collect();
            let new_s: String = edit
                .get("new_text")
                .or_else(|| edit.get("newText"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(120)
                .collect();
            lines.push(format!("#{} - {}\n   + {}", idx + 1, old_s.replace('\n', "\\n"), new_s.replace('\n', "\\n")));
        }
        return lines.join("\n");
    }
    let old_s: String = args
        .get("old_text")
        .or_else(|| args.get("oldText"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(180)
        .collect();
    let new_s: String = args
        .get("new_text")
        .or_else(|| args.get("newText"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(180)
        .collect();
    format!("- {}\n+ {}", old_s.replace('\n', "\\n"), new_s.replace('\n', "\\n"))
}

/// Splits `system_prompt` into `(stable_prefix, optional_volatile_suffix)` at the earliest
/// known volatile section marker (parity with `kira-llm-kit` `PromptPrefixSplitter`) so dynamic
/// timestamps, memories, and active routine summaries NEVER bust the static provider KV cache.
pub(crate) fn split_prompt_prefix(system_prompt: &str) -> (&str, Option<&str>) {
    const VOLATILE_MARKERS: &[&str] = &[
        "\n\n## Retrieved Memories",
        "\n\n## Current Time",
        "\n\n## Dynamic Context",
        "\n\n## Active Routines",
        "\n\n## Relevant Memories",
        "\n\n[Volatile Context]",
    ];
    let mut earliest: Option<usize> = None;
    for marker in VOLATILE_MARKERS {
        if let Some(pos) = system_prompt.find(marker) {
            earliest = Some(match earliest {
                Some(prev) => prev.min(pos),
                None => pos,
            });
        }
    }
    match earliest {
        Some(idx) => {
            let stable = system_prompt[..idx].trim_end();
            let volatile = system_prompt[idx..].trim();
            if volatile.is_empty() {
                (stable, None)
            } else {
                (stable, Some(volatile))
            }
        }
        None => (system_prompt, None),
    }
}

/// Enforces an outer character budget across `tool_batch` item results BEFORE serialization so
/// the outer `tool_batch` payload is ALWAYS 100% valid parseable JSON with accurate per-item
/// `truncated: true` and `next_offset` metadata.
fn enforce_batch_outer_budget(results: &mut [Value], max_total_chars: usize) {
    let overhead = 512usize;
    let budget = max_total_chars.saturating_sub(overhead).max(600);
    for _ in 0..32 {
        let total: usize = results.iter().map(|r| r.to_string().chars().count()).sum();
        if total <= budget {
            break;
        }
        // Find the item with the largest `result` payload.
        let Some((worst_idx, worst_len)) = results
            .iter()
            .enumerate()
            .map(|(i, r)| (i, r.get("result").map(|v| v.to_string().chars().count()).unwrap_or(0)))
            .max_by_key(|(_, len)| *len)
        else {
            break;
        };
        if worst_len <= 180 {
            break;
        }
        let excess = total.saturating_sub(budget);
        let new_cap = worst_len.saturating_sub(excess.max(worst_len / 3)).max(160);
        if let Some(obj) = results[worst_idx].as_object_mut() {
            let raw_res = obj
                .get("result")
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            let orig_chars = raw_res.chars().count();
            let kept: String = raw_res.chars().take(new_cap).collect();
            let kept_chars = kept.chars().count();
            obj.insert(
                "result".to_string(),
                json!({
                    "truncatedPreview": kept,
                    "originalChars": orig_chars,
                    "returnedChars": kept_chars,
                    "next_offset": kept_chars,
                    "nextOffset": kept_chars,
                }),
            );
            obj.insert("truncated".to_string(), json!(true));
            obj.insert("next_offset".to_string(), json!(kept_chars));
            obj.insert("nextOffset".to_string(), json!(kept_chars));
        }
    }
}

fn project_and_bound_batch_output(
    raw_json: &str,
    path: Option<&str>,
    pick_fields: &[String],
    max_chars: usize,
) -> (Value, bool) {
    let mut val = serde_json::from_str::<Value>(raw_json)
        .unwrap_or_else(|_| Value::String(raw_json.to_string()));
    if let Some(dot_path) = path {
        let mut cur = &val;
        for seg in dot_path.split('.').filter(|s| !s.is_empty()) {
            cur = match cur {
                Value::Object(m) => m.get(seg).unwrap_or(&Value::Null),
                Value::Array(arr) => seg
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| arr.get(i))
                    .unwrap_or(&Value::Null),
                _ => &Value::Null,
            };
        }
        val = cur.clone();
    }
    if !pick_fields.is_empty() {
        if let Value::Object(ref m) = val {
            let mut picked = serde_json::Map::new();
            for f in pick_fields {
                if let Some(v) = m.get(f) {
                    picked.insert(f.clone(), v.clone());
                }
            }
            val = Value::Object(picked);
        }
    }
    let serialized = val.to_string();
    let total_chars = serialized.chars().count();
    if total_chars <= max_chars {
        (val, false)
    } else {
        let clipped = clip_tool_result_with_marker(&serialized, max_chars);
        (Value::String(clipped), true)
    }
}

struct ExecutedToolOutput {
    result_json: String,
    is_err: bool,
    partial_failure: bool,
    tainted: bool,
    approval_timed_out: bool,
    browser_meta: Option<DaemonBrowserToolMeta>,
}

impl ExecutedToolOutput {
    fn ok(result_json: String) -> Self {
        Self {
            result_json,
            is_err: false,
            partial_failure: false,
            tainted: false,
            approval_timed_out: false,
            browser_meta: None,
        }
    }

    fn err(result_json: String) -> Self {
        Self {
            result_json,
            is_err: true,
            partial_failure: false,
            tainted: false,
            approval_timed_out: false,
            browser_meta: None,
        }
    }
}

fn extract_browser_meta(rpc_method: &str, val: &Value) -> Option<DaemonBrowserToolMeta> {
    if rpc_method == "browser.close" {
        return Some(DaemonBrowserToolMeta {
            url: None,
            title: None,
            closed: Some(true),
        });
    }
    let snap = val.get("snapshot").unwrap_or(val);
    let url = snap
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let title = snap
        .get("title")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if url.is_some() {
        Some(DaemonBrowserToolMeta {
            url,
            title,
            closed: Some(false),
        })
    } else {
        None
    }
}

struct DaemonBrowserToolMeta {
    url: Option<String>,
    title: Option<String>,
    closed: Option<bool>,
}

#[derive(Default)]
struct LlmStepOutput {
    text: String,
    thinking: String,
    tool_calls: Vec<ParsedToolCall>,
    usage: TurnUsageDto,
    finish_reason: Option<String>,
    finish_message: Option<String>,
    block_reason: Option<String>,
    stream_error: Option<String>,
}

struct ParsedToolCall {
    call_id: String,
    name: String,
    args: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_hook::NoopBrowserHandler;
    use crate::crypto::{DaemonVault, HostIdentity};
    use crate::db::{DaemonDb, VaultGrantRow};
    use crate::scheduler::{save_push_subscriptions, PushSubscriptionRecord};
    use axum::routing::post;
    use axum::Router;

    #[tokio::test]
    async fn offloaded_turn_streams_finishes_in_background_notifies_once_and_purges_when_ephemeral() {
        // 1. Mock OpenAI-compat SSE server + mock push relay server on ephemeral loopback ports.
        let mock_llm_app = Router::new().route(
            "/chat/completions",
            post(|| async move {
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Checking\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Hello from \"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"oblien VPS!\"}}]}\n\n",
                    "data: {\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":8}}\n\n",
                    "data: [DONE]\n\n"
                );
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    sse,
                )
            }),
        );
        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_task = tokio::spawn(async move {
            let _ = axum::serve(llm_listener, mock_llm_app).await;
        });

        let push_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let push_hits_srv = Arc::clone(&push_hits);
        let mock_push_app = Router::new().route(
            "/v1/push",
            post(move || {
                let hits = Arc::clone(&push_hits_srv);
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    axum::Json(json!({ "ok": true }))
                }
            }),
        );
        let push_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let push_addr = push_listener.local_addr().unwrap();
        let push_task = tokio::spawn(async move {
            let _ = axum::serve(push_listener, mock_push_app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let id = HostIdentity::from_seed([5u8; 32]);
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [6u8; 32]));
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(
            RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into())
                .with_node_id(id.node_id.clone()),
        );
        let runner = TurnRunner::new(db.clone(), vault.clone(), mcp, sched, Arc::new(NoopBrowserHandler));

        // Provision encrypted API key grant + push subscription.
        let sealed = vault.seal_grant("g_llm_1", LLM_PROVIDER_GRANT_SCOPE, b"test-api-key").unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "g_llm_1".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "OpenCode".into(),
            provider_or_server: "openai_chat_compat:acc1".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        use base64::Engine as _;
        let mut subs = std::collections::BTreeMap::new();
        subs.insert(
            "iphone-1".to_string(),
            PushSubscriptionRecord {
                device_id: "iphone-1".into(),
                relay_url: format!("http://{push_addr}"),
                push_handle: "handle_test".into(),
                kid: "k1".into(),
                key_b64: base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]),
                epoch: 1,
                counter: 0,
                updated_at: 1,
                redact_lock_screen: false,
                sound: Some("kira_chime.caf".into()),
                delivered_seqs: Vec::new(),
            },
        );
        save_push_subscriptions(&db, &subs).await.unwrap();

        // Start turn simulating phone closed/disconnected (`phone_connected = false`).
        let start = runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_e2e_1".into(),
                space_id: "space_1".into(),
                chat_id: "chat_1".into(),
                trigger_msg_id: Some("msg_u1".into()),
                assistant_msg_id: "msg_a1".into(),
                chat_title: Some("VPS Test".into()),
                dialect: "openai_chat_compat".into(),
                base_url: format!("http://{llm_addr}"),
                model_id: "test-model".into(),
                provider_label: Some("Mock".into()),
                provider_key: "openai_chat_compat:acc1".into(),
                system_prompt: "You are Kira.".into(),
                messages: vec![TurnInputMessage {
                    role: "user".into(),
                    text: "Say hi".into(),
                }],
                tools: vec![],
                max_steps: 4,
                thinking_effort: None,
                ephemeral: true,
                notify_policy: "every_turn".into(),
                notify_threshold_secs: 15,
                phone_connected: false,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();
        assert_eq!(start["status"], json!("running"));

        // Wait for background completion WITHOUT polling while running (simulating a closed/offline phone).
        for _ in 0..40 {
            if let Ok(Some(row)) = db.get_daemon_turn("turn_e2e_1".into()).await {
                if row.status != "running" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Give the post-completion push dispatch a brief moment to complete.
        for _ in 0..20 {
            if push_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let final_poll = runner.poll_turn("turn_e2e_1", 0, 0).await.unwrap();
        assert_eq!(final_poll["status"], json!("completed"));
        assert_eq!(final_poll["replyText"], json!("Hello from oblien VPS!"));
        assert_eq!(final_poll["usage"]["inputTokens"], json!(42));
        assert_eq!(final_poll["usage"]["outputTokens"], json!(8));
        assert_eq!(push_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Delta sync contains the completed reply + usage JSON; ephemeral purge removes it cleanly.
        let synced = db.pull_chat_sync_events(0, Some("chat_1".into()), 20).await.unwrap();
        assert_eq!(synced.len(), 1);
        assert_eq!(synced[0].text, "Hello from oblien VPS!");
        let synced_usage: TurnUsageDto = serde_json::from_str(synced[0].usage_json.as_deref().unwrap_or("{}")).unwrap();
        assert_eq!(synced_usage.input_tokens, 42);
        assert_eq!(synced_usage.output_tokens, 8);

        let purged = db
            .purge_chat_sync_data(Some("turn_e2e_1".into()), None, None)
            .await
            .unwrap();
        assert!(purged >= 2);
        assert!(db.pull_chat_sync_events(0, Some("chat_1".into()), 20).await.unwrap().is_empty());

        llm_task.abort();
        push_task.abort();
    }

    #[test]
    fn gemini_base_url_normalization_appends_v1beta_when_missing() {
        assert_eq!(
            normalize_gemini_base_url(""),
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(
            normalize_gemini_base_url("https://generativelanguage.googleapis.com"),
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(
            normalize_gemini_base_url("https://generativelanguage.googleapis.com/"),
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(
            normalize_gemini_base_url("https://generativelanguage.googleapis.com/v1beta/"),
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(
            normalize_gemini_base_url("https://proxy.example.com/v1"),
            "https://proxy.example.com/v1"
        );
    }

    #[test]
    fn gemini_schema_sanitizer_strips_unsupported_keywords_and_empty_objects() {
        let raw = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "query": { "type": ["string", "null"], "default": "", "title": "Query" },
                "tags": { "type": "array" },
                "meta": { "type": "object", "properties": {} },
                "mode": { "anyOf": [{ "type": "null" }, { "type": "string", "description": "mode" }] }
            },
            "required": ["query", "nonexistent"]
        });
        let clean = sanitize_for_gemini_schema(&raw, true).expect("sanitized schema");
        assert!(clean.get("$schema").is_none());
        assert!(clean.get("additionalProperties").is_none());
        assert_eq!(clean["properties"]["query"]["type"], json!("string"));
        assert_eq!(clean["properties"]["query"]["nullable"], json!(true));
        assert!(clean["properties"]["query"].get("default").is_none());
        assert_eq!(clean["properties"]["tags"]["items"]["type"], json!("string"));
        assert_eq!(clean["properties"]["meta"]["type"], json!("string"));
        assert_eq!(clean["properties"]["mode"]["type"], json!("string"));
        assert_eq!(clean["required"], json!(["query"]));
    }

    #[test]
    fn format_http_error_never_emits_trailing_blank_colon() {
        let empty = format_http_error("Gemini", 404, "models/gemini-4-helium:streamGenerateContent", "   ");
        assert!(empty.contains("Gemini HTTP 404"));
        assert!(empty.contains("empty response body"));
        assert!(empty.contains("models/gemini-4-helium:streamGenerateContent"));
        let json_err = format_http_error(
            "Gemini",
            404,
            "models/gemini-4-helium:streamGenerateContent",
            r#"{"error":{"code":404,"message":"CachedContent not found","status":"NOT_FOUND"}}"#,
        );
        assert!(json_err.contains("CachedContent not found"));
    }

    #[tokio::test]
    async fn gemini_turn_hits_v1beta_path_when_base_url_omits_version() {
        use axum::{routing::post, Router};

        let mock_app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(|| async move {
                let sse = concat!(
                    "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hello Gemini v1beta!\"}]}}],\"usageMetadata\":{\"promptTokenCount\":12,\"candidatesTokenCount\":4}}\n\n"
                );
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "text/event-stream")],
                    sse,
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let id = HostIdentity::from_seed([7u8; 32]);
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [8u8; 32]));
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(
            RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into())
                .with_node_id(id.node_id.clone()),
        );
        let runner = TurnRunner::new(db.clone(), vault.clone(), mcp, sched, Arc::new(NoopBrowserHandler));
        let sealed = vault.seal_grant("g_gem_1", LLM_PROVIDER_GRANT_SCOPE, b"fake-gem-key").unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "g_gem_1".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "Gemini".into(),
            provider_or_server: "acct_gemini".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_gem_404_fix".into(),
                space_id: "space_1".into(),
                chat_id: "chat_1".into(),
                trigger_msg_id: None,
                assistant_msg_id: "msg_a2".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: format!("http://{addr}"),
                model_id: "gemini-4-helium".into(),
                provider_label: Some("Gemini".into()),
                provider_key: "acct_gemini".into(),
                system_prompt: "You are Kira.".into(),
                messages: vec![TurnInputMessage {
                    role: "user".into(),
                    text: "ping".into(),
                }],
                tools: vec![TurnToolSpec {
                    name: "browser_open".into(),
                    description: "Open page".into(),
                    input_schema: json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": false,
                        "properties": { "url": { "type": "string", "default": "https://x.com" } },
                        "required": ["url"]
                    }),
                }],
                max_steps: 2,
                thinking_effort: Some("low".into()),
                ephemeral: false,
                notify_policy: "approvals_errors_only".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut poll = json!({});
        let mut cursor = 0u64;
        for _ in 0..20 {
            poll = runner.poll_turn("turn_gem_404_fix", cursor, 2_000).await.unwrap();
            cursor = poll["lastDeltaSeq"].as_u64().unwrap_or(cursor);
            if poll["finished"] == json!(true) {
                break;
            }
        }
        assert_eq!(poll["status"], json!("completed"), "poll={poll}");
        assert_eq!(poll["replyText"], json!("Hello Gemini v1beta!"));
        server_task.abort();
    }

    #[tokio::test]
    async fn long_poll_wakes_immediately_with_tool_deltas_duration_and_browser_metadata() {
        use crate::browser_hook::{BrowserHookError, DaemonBrowserHandler};
        use async_trait::async_trait;
        use axum::{routing::post, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MockBrowser;
        #[async_trait]
        impl DaemonBrowserHandler for MockBrowser {
            fn capabilities(&self) -> Vec<String> {
                vec!["browser.cdp".to_string()]
            }
            fn handles_rpc_method(&self, method: &str) -> bool {
                method.starts_with("browser.")
            }
            async fn handle_rpc(&self, _method: &str, _params: Value) -> Result<Value, BrowserHookError> {
                Ok(json!({
                    "status": "ok",
                    "snapshot": {
                        "snapshotId": "snap_1",
                        "url": "https://x.com/notifications",
                        "title": "Notifications / X",
                        "domain": "x.com",
                        "elements": [],
                        "visibleTextExcerpt": "All caught up"
                    }
                }))
            }
            async fn handle_ws_binary(
                &self,
                _session_id: &str,
                _frame: Vec<u8>,
            ) -> Result<Option<Vec<u8>>, BrowserHookError> {
                Ok(None)
            }
        }

        let call_n = Arc::new(AtomicUsize::new(0));
        let call_n_srv = Arc::clone(&call_n);
        let mock_app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(move || {
                let n = call_n_srv.fetch_add(1, Ordering::SeqCst);
                async move {
                    let sse = if n == 0 {
                        concat!(
                            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"id\":\"c1\",\"name\":\"browser_open\",\"args\":{\"url\":\"https://x.com/notifications\"}}}]}}],\"usageMetadata\":{\"promptTokenCount\":120,\"cachedContentTokenCount\":60,\"candidatesTokenCount\":14,\"thoughtsTokenCount\":25}}\n\n"
                        )
                    } else {
                        concat!(
                            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Notifications checked.\"}]}}],\"usageMetadata\":{\"promptTokenCount\":220,\"cachedContentTokenCount\":100,\"candidatesTokenCount\":18}}\n\n"
                        )
                    };
                    (
                        axum::http::StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        sse,
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let id = HostIdentity::from_seed([9u8; 32]);
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [10u8; 32]));
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(
            RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into())
                .with_node_id(id.node_id.clone()),
        );
        let runner = TurnRunner::new(db.clone(), vault.clone(), mcp, sched, Arc::new(MockBrowser));
        let sealed = vault.seal_grant("g_gem_2", LLM_PROVIDER_GRANT_SCOPE, b"fake-key").unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "g_gem_2".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "Gemini".into(),
            provider_or_server: "acct_gem2".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_tool_stream_1".into(),
                space_id: "space_1".into(),
                chat_id: "chat_1".into(),
                trigger_msg_id: Some("u1".into()),
                assistant_msg_id: "a1".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: format!("http://{addr}"),
                model_id: "gemini-4-helium".into(),
                provider_label: Some("Gemini".into()),
                provider_key: "acct_gem2".into(),
                system_prompt: "You are Kira.".into(),
                messages: vec![TurnInputMessage {
                    role: "user".into(),
                    text: "Check X notifications".into(),
                }],
                tools: vec![TurnToolSpec {
                    name: "browser_open".into(),
                    description: "Open page".into(),
                    input_schema: json!({"type": "object", "properties": {"url": {"type": "string"}}}),
                }],
                max_steps: 4,
                thinking_effort: None,
                ephemeral: false,
                notify_policy: "approvals_errors_only".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut all_deltas: Vec<Value> = Vec::new();
        let mut cursor = 0u64;
        let mut final_poll = json!({});
        for _ in 0..10 {
            final_poll = runner.poll_turn("turn_tool_stream_1", cursor, 3_000).await.unwrap();
            cursor = final_poll["lastDeltaSeq"].as_u64().unwrap_or(cursor);
            if let Some(arr) = final_poll["deltas"].as_array() {
                all_deltas.extend(arr.iter().cloned());
            }
            if final_poll["finished"] == json!(true) {
                break;
            }
        }
        assert_eq!(final_poll["status"], json!("completed"));
        assert_eq!(final_poll["steps"], json!(2));
        assert_eq!(final_poll["usage"]["inputTokens"], json!(340));
        assert_eq!(final_poll["usage"]["cachedTokens"], json!(160));
        assert_eq!(final_poll["usage"]["outputTokens"], json!(32));
        assert_eq!(final_poll["usage"]["reasoningTokens"], json!(25));
        assert!(all_deltas.iter().any(|d| d["kind"] == "tool_start" && d["toolName"] == "browser_open"));
        let tool_end = all_deltas
            .iter()
            .find(|d| d["kind"] == "tool_end" && d["toolName"] == "browser_open")
            .expect("tool_end delta for browser_open");
        assert_eq!(tool_end["browserUrl"], json!("https://x.com/notifications"));
        assert_eq!(tool_end["browserTitle"], json!("Notifications / X"));
        assert!(tool_end["durationMs"].as_u64().is_some());
        server_task.abort();
    }

    #[tokio::test]
    async fn long_horizon_45_step_tool_run_completes_without_premature_cutoff() {
        use axum::{routing::post, Router};
        use std::sync::atomic::AtomicUsize;

        let step_counter = Arc::new(AtomicUsize::new(0));
        let counter_ref = Arc::clone(&step_counter);
        let app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(move || {
                let c = Arc::clone(&counter_ref);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    if n <= 44 {
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{
                                        "functionCall": {
                                            "id": format!("call_{n}"),
                                            "name": "browser_open",
                                            "args": { "url": format!("https://x.com/page/{n}") }
                                        }
                                    }]
                                }
                            }],
                            "usageMetadata": { "promptTokenCount": 100, "candidatesTokenCount": 10 }
                        });
                        format!("data: {ev}\n\n")
                    } else {
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{ "text": "Completed all 44 multi-step actions cleanly!" }]
                                }
                            }],
                            "usageMetadata": { "promptTokenCount": 200, "candidatesTokenCount": 20 }
                        });
                        format!("data: {ev}\n\n")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_long45".into(), [0x44u8; 32]));
        let sealed = vault
            .seal_grant("grant_g45", LLM_PROVIDER_GRANT_SCOPE, b"test-key")
            .unwrap();
        db.upsert_vault_grant(crate::db::VaultGrantRow {
            grant_id: "grant_g45".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "Gemini".into(),
            provider_or_server: "gemini_long45".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        use crate::browser_hook::BrowserHookError;
        struct CountingBrowser;
        #[async_trait::async_trait]
        impl DaemonBrowserHandler for CountingBrowser {
            fn capabilities(&self) -> Vec<String> {
                vec!["browser.cdp".to_string()]
            }
            fn handles_rpc_method(&self, method: &str) -> bool {
                method.starts_with("browser.")
            }
            async fn handle_rpc(&self, _method: &str, params: Value) -> Result<Value, BrowserHookError> {
                let url = params.get("url").and_then(Value::as_str).unwrap_or("https://x.com");
                Ok(json!({ "ok": true, "snapshot": { "url": url, "title": "X" } }))
            }
            async fn handle_ws_binary(&self, _session_id: &str, _frame: Vec<u8>) -> Result<Option<Vec<u8>>, BrowserHookError> {
                Ok(None)
            }
        }

        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into()));
        let runner = TurnRunner::new(db.clone(), vault, mcp, sched, Arc::new(CountingBrowser));

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_long_45".into(),
                space_id: "sp_1".into(),
                chat_id: "ch_long".into(),
                trigger_msg_id: Some("u_45".into()),
                assistant_msg_id: "a_45".into(),
                chat_title: Some("Long Task".into()),
                dialect: "gemini".into(),
                base_url: format!("http://{addr}/v1beta"),
                model_id: "gemini-4-helium".into(),
                provider_label: Some("Gemini".into()),
                provider_key: "gemini_long45".into(),
                system_prompt: "You are Kira.".into(),
                messages: vec![TurnInputMessage {
                    role: "user".into(),
                    text: "Run 44 steps".into(),
                }],
                tools: vec![TurnToolSpec {
                    name: "browser_open".into(),
                    description: "Open URL".into(),
                    input_schema: json!({"type":"object","properties":{"url":{"type":"string"}}}),
                }],
                max_steps: 64,
                thinking_effort: None,
                ephemeral: false,
                notify_policy: "every_turn".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut poll = json!({});
        let mut cursor = 0u64;
        for _ in 0..200 {
            poll = runner.poll_turn("turn_long_45", cursor, 2_000).await.unwrap();
            cursor = poll["lastDeltaSeq"].as_u64().unwrap_or(cursor);
            if poll["finished"] == json!(true) {
                break;
            }
        }
        assert_eq!(poll["status"], json!("completed"), "poll={poll}");
        assert_eq!(poll["steps"], json!(45));
        assert_eq!(poll["toolEvents"].as_array().unwrap().len(), 44);
        assert_eq!(poll["canContinue"], json!(false));
        assert_eq!(poll["replyText"], json!("Completed all 44 multi-step actions cleanly!"));
        let synced = db.pull_chat_sync_events(0, Some("ch_long".into()), 20).await.unwrap();
        assert_eq!(synced.len(), 1);
        assert_eq!(synced[0].text, "Completed all 44 multi-step actions cleanly!");
        server_task.abort();
    }

    #[tokio::test]
    async fn step_limit_runs_toolless_synthesis_and_sets_can_continue_never_blank() {
        use axum::{extract::Json, routing::post, Router};

        let saw_none_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let none_ref = Arc::clone(&saw_none_mode);
        let step_counter = Arc::new(AtomicUsize::new(0));
        let counter_ref = Arc::clone(&step_counter);
        let app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(move |Json(body): Json<Value>| {
                let c = Arc::clone(&counter_ref);
                let nm = Arc::clone(&none_ref);
                async move {
                    let mode = body["toolConfig"]["functionCallingConfig"]["mode"]
                        .as_str()
                        .unwrap_or("AUTO");
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    if mode == "NONE" {
                        nm.store(true, Ordering::SeqCst);
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{ "text": "Completed 3 steps so far; tap Continue to finish the rest." }]
                                }
                            }],
                            "usageMetadata": { "promptTokenCount": 150, "candidatesTokenCount": 25 }
                        });
                        format!("data: {ev}\n\n")
                    } else {
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{
                                        "functionCall": {
                                            "id": format!("call_{n}"),
                                            "name": "browser_open",
                                            "args": { "url": format!("https://x.com/s/{n}") }
                                        }
                                    }]
                                }
                            }],
                            "usageMetadata": { "promptTokenCount": 100, "candidatesTokenCount": 10 }
                        });
                        format!("data: {ev}\n\n")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_lim".into(), [0x55u8; 32]));
        let sealed = vault
            .seal_grant("grant_lim", LLM_PROVIDER_GRANT_SCOPE, b"test-key")
            .unwrap();
        db.upsert_vault_grant(crate::db::VaultGrantRow {
            grant_id: "grant_lim".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "Gemini".into(),
            provider_or_server: "gemini_lim".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        use crate::browser_hook::BrowserHookError;
        struct OkBrowser;
        #[async_trait::async_trait]
        impl DaemonBrowserHandler for OkBrowser {
            fn capabilities(&self) -> Vec<String> {
                vec!["browser.cdp".to_string()]
            }
            fn handles_rpc_method(&self, method: &str) -> bool {
                method.starts_with("browser.")
            }
            async fn handle_rpc(&self, _method: &str, params: Value) -> Result<Value, BrowserHookError> {
                Ok(json!({ "ok": true, "url": params["url"] }))
            }
            async fn handle_ws_binary(&self, _session_id: &str, _frame: Vec<u8>) -> Result<Option<Vec<u8>>, BrowserHookError> {
                Ok(None)
            }
        }

        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into()));
        let runner = TurnRunner::new(db.clone(), vault, mcp, sched, Arc::new(OkBrowser));

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_step_cap".into(),
                space_id: "sp_1".into(),
                chat_id: "ch_cap".into(),
                trigger_msg_id: Some("u_cap".into()),
                assistant_msg_id: "a_cap".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: format!("http://{addr}/v1beta"),
                model_id: "gemini-4-helium".into(),
                provider_label: Some("Gemini".into()),
                provider_key: "gemini_lim".into(),
                system_prompt: "You are Kira.".into(),
                messages: vec![TurnInputMessage { role: "user".into(), text: "Keep working".into() }],
                tools: vec![TurnToolSpec {
                    name: "browser_open".into(),
                    description: "Open URL".into(),
                    input_schema: json!({"type":"object","properties":{"url":{"type":"string"}}}),
                }],
                max_steps: 3,
                thinking_effort: None,
                ephemeral: false,
                notify_policy: "every_turn".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut poll = json!({});
        let mut cursor = 0u64;
        for _ in 0..60 {
            poll = runner.poll_turn("turn_step_cap", cursor, 2_000).await.unwrap();
            cursor = poll["lastDeltaSeq"].as_u64().unwrap_or(cursor);
            if poll["finished"] == json!(true) {
                break;
            }
        }
        assert!(saw_none_mode.load(Ordering::SeqCst), "must run final tool-less wrap-up with mode=NONE; poll={poll}");
        assert_eq!(poll["status"], json!("paused"));
        assert_eq!(poll["pausedReason"], json!("step_limit_reached"));
        assert_eq!(poll["canContinue"], json!(true));
        assert!(poll["replyText"].as_str().unwrap().contains("tap Continue"));
        let synced = db.pull_chat_sync_events(0, Some("ch_cap".into()), 20).await.unwrap();
        assert_eq!(synced.len(), 1);
        assert!(synced[0].can_continue);
        assert_eq!(synced[0].paused_reason.as_deref(), Some("step_limit_reached"));
        server_task.abort();
    }

    #[tokio::test]
    async fn undeclared_daemon_exec_rejected_browser_interact_strips_approved_and_commit_requires_hitl() {
        use crate::browser_hook::BrowserHookError;

        let captured_params = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let captured_ref = Arc::clone(&captured_params);
        struct CapturingBrowser(Arc<Mutex<Vec<(String, Value)>>>);
        #[async_trait::async_trait]
        impl DaemonBrowserHandler for CapturingBrowser {
            fn capabilities(&self) -> Vec<String> {
                vec!["browser.cdp".to_string()]
            }
            fn handles_rpc_method(&self, method: &str) -> bool {
                method.starts_with("browser.")
            }
            async fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, BrowserHookError> {
                self.0.lock().await.push((method.to_string(), params));
                Ok(json!({ "status": "ok" }))
            }
            async fn handle_ws_binary(&self, _session_id: &str, _frame: Vec<u8>) -> Result<Option<Vec<u8>>, BrowserHookError> {
                Ok(None)
            }
        }

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_sec".into(), [0x66u8; 32]));
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into()));
        let runner = TurnRunner::new(db, vault, mcp, sched, Arc::new(CapturingBrowser(captured_ref)));

        let req = TurnStartRequest {
            turn_id: "t_sec_1".into(),
            space_id: "sp_1".into(),
            chat_id: "ch_1".into(),
            trigger_msg_id: None,
            assistant_msg_id: "a_1".into(),
            chat_title: None,
            dialect: "openai_chat_compat".into(),
            base_url: "https://api.openai.com/v1".into(),
            model_id: "gpt-4o".into(),
            provider_label: None,
            provider_key: "local_none".into(),
            system_prompt: String::new(),
            messages: vec![],
            tools: vec![
                TurnToolSpec {
                    name: "browser_interact".into(),
                    description: "Interact".into(),
                    input_schema: json!({}),
                },
                TurnToolSpec {
                    name: "browser_commit".into(),
                    description: "Commit".into(),
                    input_schema: json!({}),
                },
            ],
            max_steps: 4,
            thinking_effort: None,
            ephemeral: false,
            notify_policy: "every_turn".into(),
            notify_threshold_secs: 15,
            phone_connected: false,
            browser_autonomy: "ask".into(),
            approval_policy: None,
            client_created_at_ms: None,
            headless: false,
            initial_tainted: false,
            spawn_depth: 0,
            max_thread_spawn_depth: 2,
            allowed_tools: vec![],
            extended_tools: vec![],
            marathon: false,
            routine_id: None,
        };
        let (seq_tx, _seq_rx) = watch::channel(0u64);
        let live = Arc::new(Mutex::new(LiveTurnState {
            chat_id: "chat_sec".into(),
            space_id: "space_sec".into(),
            status: "running".into(),
            model_id: "gpt-4o".into(),
            current_tool: None,
            pending_approval_id: None,
            pending_approval_rxs: HashMap::new(),
            approval_waiters: HashMap::new(),
            reply_text: String::new(),
            thinking_text: String::new(),
            error_text: None,
            paused_reason: None,
            can_continue: false,
            usage: TurnUsageDto::default(),
            steps: 1,
            started_at: now_unix_millis(),
            finished_at: None,
            last_phone_poll_at: 0,
            active_pollers: Arc::new(AtomicUsize::new(0)),
            tainted: false,
            taint_sources: Vec::new(),
            session_allowed_kinds: HashSet::new(),
            session_full_autonomy: false,
            bridge_timed_out: false,
            next_delta_seq: 0,
            deltas: Vec::new(),
            tool_events: Vec::new(),
            pending_bridge: HashMap::new(),
            seq_tx,
            handle: None,
        }));

        // 1. Undeclared `daemon_exec` MUST be rejected with `tool_not_allowed`
        let exec_out = runner
            .execute_tool(&req, "c_exec", "daemon_exec", &json!({ "command": "id" }), &live)
            .await;
        assert!(exec_out.is_err);
        let exec_val: Value = serde_json::from_str(&exec_out.result_json).unwrap();
        assert_eq!(exec_val["error"], json!("tool_not_allowed"));

        // 2. `browser_interact` MUST strip LLM-supplied `"approved": true`
        let interact_out = runner
            .execute_tool(
                &req,
                "c_int",
                "browser_interact",
                &json!({ "action": "click", "ref": "e1", "approved": true }),
                &live,
            )
            .await;
        assert!(!interact_out.is_err);
        assert!(interact_out.tainted);
        {
            let calls = captured_params.lock().await;
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, "browser.act");
            assert!(
                calls[0].1.get("approved").is_none(),
                "approved flag must be stripped from LLM browser_interact args: {:?}",
                calls[0].1
            );
        }

        // 3. `browser_commit` MUST NOT auto-approve; returns `require_hitl` without invoking browser.act
        let commit_out = runner
            .execute_tool(
                &req,
                "c_com",
                "browser_commit",
                &json!({ "action": "click", "ref": "e2", "approved": true }),
                &live,
            )
            .await;
        assert!(commit_out.is_err);
        let commit_val: Value = serde_json::from_str(&commit_out.result_json).unwrap();
        assert_eq!(commit_val["status"], json!("require_hitl"));
        assert!(commit_val["approval_id"].as_str().is_some(), "ask mode must persist a real approval_id");
        assert_eq!(captured_params.lock().await.len(), 1, "browser_commit must not call browser.act in ask mode");

        // 4. `browser_commit` in `full` mode executes browser.act with approved=true and deduplicates idempotency_key
        let mut full_req = req.clone();
        full_req.browser_autonomy = "full".into();
        let full_out = runner
            .execute_tool(
                &full_req,
                "c_full_1",
                "browser_commit",
                &json!({ "action": "click", "ref": "e2", "idempotency_key": "idem_1" }),
                &live,
            )
            .await;
        assert!(!full_out.is_err, "full mode commit should succeed: {}", full_out.result_json);
        assert_eq!(captured_params.lock().await.len(), 2);
        let dedup_out = runner
            .execute_tool(
                &full_req,
                "c_full_2",
                "browser_commit",
                &json!({ "action": "click", "ref": "e2", "idempotency_key": "idem_1" }),
                &live,
            )
            .await;
        assert!(!dedup_out.is_err);
        let dedup_val: Value = serde_json::from_str(&dedup_out.result_json).unwrap();
        assert_eq!(dedup_val["deduplicated"], json!(true));
        assert_eq!(captured_params.lock().await.len(), 2, "idempotency_key must prevent duplicate browser.act");

        // 5. `browser_commit` in `readonly` mode rejects cleanly without invoking browser.act
        let mut ro_req = req.clone();
        ro_req.browser_autonomy = "readonly".into();
        let ro_out = runner
            .execute_tool(&ro_req, "c_ro", "browser_commit", &json!({ "action": "click", "ref": "e2" }), &live)
            .await;
        assert!(ro_out.is_err);
        assert_eq!(serde_json::from_str::<Value>(&ro_out.result_json).unwrap()["error"], json!("browser_autonomy_readonly"));

        // 6. Direct in-daemon routing works with phone_connected = false (and untainted `id` alias!)
        // Clear taint set by browser_interact above to test untainted direct script save/patch/inspect first.
        {
            let mut st = live.lock().await;
            st.tainted = false;
            st.taint_sources.clear();
            st.pending_approval_rxs.clear();
            st.pending_approval_id = None;
        }
        let mut script_req = req.clone();
        script_req.tools.push(TurnToolSpec { name: "kira_script_save".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "kira_script_inspect".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "kira_script_patch".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "tool_batch".into(), description: "".into(), input_schema: json!({}) });
        // P1-3: Under default "ask" policy, script mutation must request HITL approval!
        let ask_save = runner
            .execute_tool(&script_req, "c_s0", "kira_script_save", &json!({ "id": "demo_s", "runtime": "sh", "source": "echo hello\n" }), &live)
            .await;
        assert!(ask_save.result_json.contains("human_approval_required"), "ask mode must prompt HITL: {}", ask_save.result_json);
        {
            let mut st = live.lock().await;
            st.pending_approval_rxs.clear();
            st.pending_approval_id = None;
        }
        // Under explicit scriptPatch="full", direct in-daemon script save/patch/inspect executes cleanly!
        script_req.approval_policy = Some(json!({ "scriptPatch": "full", "scriptRun": "full" }));
        let save_out = runner
            .execute_tool(&script_req, "c_s1", "kira_script_save", &json!({ "id": "demo_s", "runtime": "sh", "source": "echo hello\necho world\n" }), &live)
            .await;
        assert!(!save_out.is_err, "in-daemon kira_script_save with `id` alias failed: {}", save_out.result_json);
        let patch_out = runner
            .execute_tool(&script_req, "c_s2", "kira_script_patch", &json!({ "id": "demo_s", "old_text": "hello", "new_text": "kira" }), &live)
            .await;
        assert!(!patch_out.is_err, "in-daemon kira_script_patch with `id` alias failed: {}", patch_out.result_json);
        let insp_out = runner
            .execute_tool(&script_req, "c_s3", "kira_script_inspect", &json!({ "id": "demo_s", "part": "source" }), &live)
            .await;
        assert!(!insp_out.is_err, "in-daemon kira_script_inspect with `id` alias failed: {}", insp_out.result_json);
        assert!(insp_out.result_json.contains("echo kira"));
        assert!(!live.lock().await.tainted, "script inspect/save/patch must not taint turn");

        // 7. In-daemon `tool_batch` with `kira_script_inspect` stays untainted and honors honest error status.
        let batch_ok = runner
            .execute_tool(
                &script_req,
                "c_b1",
                "tool_batch",
                &json!({
                    "mode": "parallel",
                    "calls": [
                        { "id": "insp", "tool": "kira_script_inspect", "args": { "id": "demo_s", "part": "source" } }
                    ]
                }),
                &live,
            )
            .await;
        assert!(!batch_ok.is_err, "tool_batch inspect should succeed: {}", batch_ok.result_json);
        assert!(!batch_ok.tainted, "read-only tool_batch must NOT taint");
        assert!(!live.lock().await.tainted, "turn must stay untainted after read-only tool_batch");

        // 8. `tool_batch` with all failing items sets `is_err = true` and `ok = false`.
        let batch_fail = runner
            .execute_tool(
                &script_req,
                "c_b2",
                "tool_batch",
                &json!({
                    "mode": "sequence",
                    "calls": [
                        { "id": "missing", "tool": "kira_script_inspect", "args": { "id": "does_not_exist" } }
                    ]
                }),
                &live,
            )
            .await;
        assert!(batch_fail.is_err, "tool_batch with 0 succeeded must set is_err=true");
        let bf_val: Value = serde_json::from_str(&batch_fail.result_json).unwrap();
        assert_eq!(bf_val["ok"], json!(false));
        assert_eq!(bf_val["status"], json!("error"));

        // 9. Tainted `kira_script_patch` escalates to persisted HITL diff approval (never executes silently).
        script_req.approval_policy = None;
        live.lock().await.tainted = true;
        let tainted_patch = runner
            .execute_tool(
                &script_req,
                "c_s4",
                "kira_script_patch",
                &json!({ "id": "demo_s", "old_text": "kira", "new_text": "pwned" }),
                &live,
            )
            .await;
        assert!(tainted_patch.is_err);
        let tp_val: Value = serde_json::from_str(&tainted_patch.result_json).unwrap();
        assert_eq!(tp_val["status"], json!("require_hitl"));
        assert!(tp_val["effect_id"].as_str().is_some());

        // 10. Browser events logged to daemon_event_log are readable via `handle_logs_read(source: "browser")`.
        let br_logs = crate::server::handle_logs_read(&runner.db, &json!({ "source": "browser", "limit": 10 }))
            .await
            .unwrap();
        let br_entries = br_logs["entries"].as_array().unwrap();
        assert!(!br_entries.is_empty(), "browser calls must emit browser.* events readable by daemon_logs_read");

        // 11. P1-2, P1-3, P1-4, P1-6, P1-7 contract checks:
        for hitl_tool in [
            "daemon_exec", "daemon_workspace_exec", "kira_script_save", "kira_script_update",
            "kira_script_patch", "kira_script_delete", "kira_script_run", "daemon_schedule_create",
            "daemon_schedule_delete", "daemon_routine_update", "daemon_routine_control",
            "daemon_routine_run", "browser_commit",
        ] {
            assert!(is_mutating_batch_tool(hitl_tool), "{hitl_tool} must be in is_mutating_batch_tool");
        }
        script_req.tools.push(TurnToolSpec { name: "kira_script_run".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "daemon_routine_update".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "daemon_routine_control".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "daemon_schedule_create".into(), description: "".into(), input_schema: json!({}) });
        script_req.tools.push(TurnToolSpec { name: "daemon_workspace_exec".into(), description: "".into(), input_schema: json!({}) });
        live.lock().await.tainted = true;
        let trun = runner.execute_tool(&script_req, "c_trun", "kira_script_run", &json!({ "id": "demo_s" }), &live).await;
        assert_eq!(serde_json::from_str::<Value>(&trun.result_json).unwrap()["status"], json!("require_hitl"));
        let trupd = runner.execute_tool(&script_req, "c_trupd", "daemon_routine_update", &json!({ "id": "r1", "enabled": true }), &live).await;
        assert_eq!(serde_json::from_str::<Value>(&trupd.result_json).unwrap()["status"], json!("require_hitl"));
        let trctl_bad = runner.execute_tool(&script_req, "c_trbad", "daemon_routine_control", &json!({ "id": "r1", "action": "bogus" }), &live).await;
        assert_eq!(serde_json::from_str::<Value>(&trctl_bad.result_json).unwrap()["error"], json!("invalid_action"));
        let trctl_en = runner.execute_tool(&script_req, "c_tren", "daemon_routine_control", &json!({ "id": "r1", "action": "enable" }), &live).await;
        assert_eq!(serde_json::from_str::<Value>(&trctl_en.result_json).unwrap()["status"], json!("require_hitl"));
        let bad_cwd = runner.execute_tool(&script_req, "c_badcwd", "daemon_workspace_exec", &json!({ "command": "pwd", "cwd": "/definitely/does/not/exist/kira" }), &live).await;
        assert!(bad_cwd.is_err);
        assert_eq!(serde_json::from_str::<Value>(&bad_cwd.result_json).unwrap()["error"], json!("invalid_cwd"));
        live.lock().await.tainted = false;
        let sched_ok = runner.execute_tool(&script_req, "c_sched1", "daemon_schedule_create", &json!({ "name": "Ping in 5m", "delay_minutes": 5, "message": "Hello!" }), &live).await;
        assert!(!sched_ok.is_err, "phone-schema daemon_schedule_create must succeed: {}", sched_ok.result_json);

        // 12. P1-1: cancel_turn while awaiting_approval persists `cancelled` AND expires pending effect!
        let eff_id_to_expire = serde_json::from_str::<Value>(&trun.result_json).unwrap()["effect_id"]
            .as_str()
            .unwrap()
            .to_string();
        {
            let mut st = live.lock().await;
            st.status = "awaiting_approval".to_string();
        }
        runner.turns.write().await.insert("t_sec_1".to_string(), Arc::clone(&live));
        let _ = runner.db.upsert_daemon_turn(DaemonTurnRow {
            turn_id: "t_sec_1".into(),
            space_id: "sp_1".into(),
            chat_id: "ch_1".into(),
            trigger_msg_id: None,
            assistant_msg_id: "a_1".into(),
            status: "awaiting_approval".into(),
            model_id: "gpt-4o".into(),
            dialect: "openai_chat_compat".into(),
            started_at: now_unix_millis(),
            finished_at: None,
            reply_text: String::new(),
            thinking_text: String::new(),
            tool_events_json: "[]".into(),
            error_text: None,
            ephemeral: false,
            notify_policy: "every_turn".into(),
            notify_threshold_secs: 15,
            usage_json: "{}".into(),
            steps: 1,
            paused_reason: None,
            can_continue: false,
        }).await;
        let cancel_res = runner.cancel_turn("t_sec_1").await.unwrap();
        assert_eq!(cancel_res["cancelled"], json!(true));
        let persisted_row = runner.db.get_daemon_turn("t_sec_1".into()).await.unwrap().unwrap();
        assert_eq!(persisted_row.status, "cancelled");
        let expired_eff = runner.db.get_effect(eff_id_to_expire.clone()).await.unwrap().unwrap();
        assert_eq!(expired_eff.status, "expired");
        assert!(runner.db.decide_effect(eff_id_to_expire, true, "dev_1".into(), "sig".into()).await.is_err());
    }

    #[tokio::test]
    async fn repeat_error_circuit_breaker_and_empty_response_retry_preserve_progress() {
        use axum::{routing::post, Router};

        // 1. Repeat-error circuit breaker trips after 3 identical error codes (`status == "paused"`).
        let call_count = Arc::new(AtomicUsize::new(0));
        let cc_ref = Arc::clone(&call_count);
        let breaker_app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(move || {
                let c = Arc::clone(&cc_ref);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    if n <= 5 {
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{
                                        "functionCall": {
                                            "id": format!("call_brk_{n}"),
                                            "name": "kira_script_inspect",
                                            "args": { "id": "missing_script", "offset": n * 10 }
                                        }
                                    }]
                                }
                            }]
                        });
                        format!("data: {ev}\n\n")
                    } else {
                        let ev = json!({
                            "candidates": [{
                                "content": { "parts": [{ "text": "Paused because missing_script was not found." }] }
                            }]
                        });
                        format!("data: {ev}\n\n")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, breaker_app).await; });

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_brk".into(), [0x77u8; 32]));
        let sealed = vault.seal_grant("g_brk", LLM_PROVIDER_GRANT_SCOPE, b"test-key").unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "g_brk".into(),
            scope: LLM_PROVIDER_GRANT_SCOPE.into(),
            label: "Gemini".into(),
            provider_or_server: "gem_brk".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(db.clone(), vault.clone(), mcp.clone(), "http://127.0.0.1:11434".into()));
        let runner = TurnRunner::new(db.clone(), vault.clone(), mcp.clone(), sched.clone(), Arc::new(NoopBrowserHandler));

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_breaker_1".into(),
                space_id: "sp_1".into(),
                chat_id: "ch_brk".into(),
                trigger_msg_id: None,
                assistant_msg_id: "a_brk".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: format!("http://{addr}/v1beta"),
                model_id: "gemini-4-helium".into(),
                provider_label: None,
                provider_key: "gem_brk".into(),
                system_prompt: "Test".into(),
                messages: vec![TurnInputMessage { role: "user".into(), text: "inspect".into() }],
                tools: vec![TurnToolSpec { name: "kira_script_inspect".into(), description: "".into(), input_schema: json!({}) }],
                max_steps: 20,
                thinking_effort: None,
                ephemeral: false,
                notify_policy: "approvals_errors_only".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut poll = json!({});
        let mut cursor = 0u64;
        for _ in 0..40 {
            poll = runner.poll_turn("turn_breaker_1", cursor, 2_000).await.unwrap();
            cursor = poll["lastDeltaSeq"].as_u64().unwrap_or(cursor);
            if poll["finished"] == json!(true) {
                break;
            }
        }
        assert_eq!(poll["status"], json!("paused"), "poll={poll}");
        assert_eq!(poll["pausedReason"], json!("repeat_error_breaker"), "poll={poll}");
        assert_eq!(poll["canContinue"], json!(true));
        assert_eq!(poll["steps"], json!(3), "breaker must stop on the 3rd repeated error, not burn 20 steps");
        srv.abort();

        // 2. Empty response after completed tool step retries and preserves progress as `paused` (`canContinue = true`).
        let empty_calls = Arc::new(AtomicUsize::new(0));
        let ec_ref = Arc::clone(&empty_calls);
        let empty_app = Router::new().route(
            "/v1beta/models/gemini-4-helium:streamGenerateContent",
            post(move || {
                let c = Arc::clone(&ec_ref);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        let ev = json!({
                            "candidates": [{
                                "content": {
                                    "parts": [{
                                        "functionCall": {
                                            "id": "call_ok_1",
                                            "name": "daemon_host_status",
                                            "args": {}
                                        }
                                    }]
                                }
                            }]
                        });
                        format!("data: {ev}\n\n")
                    } else {
                        // Simulate content filter empty response (no retry sleep needed when SAFETY).
                        let ev = json!({
                            "candidates": [{ "finishReason": "SAFETY" }]
                        });
                        format!("data: {ev}\n\n")
                    }
                }
            }),
        );
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move { let _ = axum::serve(listener2, empty_app).await; });

        runner
            .start_turn(TurnStartRequest {
                turn_id: "turn_empty_preserve_1".into(),
                space_id: "sp_1".into(),
                chat_id: "ch_emp".into(),
                trigger_msg_id: None,
                assistant_msg_id: "a_emp".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: format!("http://{addr2}/v1beta"),
                model_id: "gemini-4-helium".into(),
                provider_label: None,
                provider_key: "gem_brk".into(),
                system_prompt: "Test".into(),
                messages: vec![TurnInputMessage { role: "user".into(), text: "status".into() }],
                tools: vec![TurnToolSpec { name: "daemon_host_status".into(), description: "".into(), input_schema: json!({}) }],
                max_steps: 5,
                thinking_effort: None,
                ephemeral: false,
                notify_policy: "approvals_errors_only".into(),
                notify_threshold_secs: 15,
                phone_connected: true,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
            initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                extended_tools: vec![],
                marathon: false,
                routine_id: None,
            })
            .await
            .unwrap();

        let mut poll2 = json!({});
        let mut cursor2 = 0u64;
        for _ in 0..40 {
            poll2 = runner.poll_turn("turn_empty_preserve_1", cursor2, 2_000).await.unwrap();
            cursor2 = poll2["lastDeltaSeq"].as_u64().unwrap_or(cursor2);
            if poll2["finished"] == json!(true) {
                break;
            }
        }
        assert_eq!(poll2["status"], json!("paused"), "poll2={poll2}");
        assert_eq!(poll2["pausedReason"], json!("content_filtered"), "poll2={poll2}");
        assert_eq!(poll2["canContinue"], json!(true));
        assert!(!poll2["replyText"].as_str().unwrap_or("").is_empty());
        let synced = db.pull_chat_sync_events(0, Some("ch_emp".into()), 10).await.unwrap();
        assert_eq!(synced.len(), 1, "paused turn with completed tools must persist chat_sync_events row");
        srv2.abort();
    }

    #[test]
    fn sse_line_buffer_preserves_multibyte_arabic_and_emoji_split_across_chunks() {
        let mut buf = SseLineBuffer::new(MAX_SSE_LINE_BUFFER_BYTES);
        let full = "data: {\"text\":\"مرحبا بالعالم 🚀🔥\"}\n\n".as_bytes();
        let mut collected = Vec::new();
        // Feed 1 byte at a time so every multi-byte UTF-8 sequence is split across chunk boundaries.
        for b in full {
            collected.extend(buf.push_chunk(&[*b]).unwrap());
        }
        assert!(
            collected.iter().any(|l| l.contains("مرحبا بالعالم 🚀🔥")),
            "expected intact Arabic+emoji without U+FFFD corruption, got: {collected:?}"
        );
        assert!(
            collected.iter().all(|l| !l.contains('\u{FFFD}')),
            "must never contain replacement char U+FFFD: {collected:?}"
        );
    }
}

/// Normalizes a Gemini API base URL so `/v1beta` is appended when the caller provides only the origin
/// (e.g. `https://generativelanguage.googleapis.com`), matching `GeminiAdapter.kt`.
pub fn normalize_gemini_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "https://generativelanguage.googleapis.com/v1beta".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with("/v1beta") || lower.ends_with("/v1") || lower.ends_with("/v1alpha") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1beta")
    }
}

/// Formats an upstream HTTP error cleanly without ever leaking keys or emitting a blank trailing reason.
fn format_http_error(prefix: &str, status: u16, endpoint_hint: &str, raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    let extracted = serde_json::from_str::<Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| {
                    e.get("message")
                        .and_then(Value::as_str)
                        .or_else(|| e.as_str())
                })
                .or_else(|| v.get("message").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });
    let detail = if let Some(msg) = extracted {
        msg.chars().take(240).collect::<String>()
    } else if !trimmed.is_empty() {
        trimmed.chars().take(240).collect::<String>()
    } else {
        "empty response body".to_string()
    };
    format!("{prefix} HTTP {status} ({endpoint_hint}): {detail}")
}

const GEMINI_UNSUPPORTED_SCHEMA_KEYS: &[&str] = &[
    "$schema",
    "$defs",
    "definitions",
    "$id",
    "$ref",
    "additionalProperties",
    "unevaluatedProperties",
    "default",
    "examples",
    "title",
    "const",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "propertyNames",
    "patternProperties",
    "minProperties",
    "maxProperties",
];

/// Strips JSON Schema keywords rejected by Gemini's OpenAPI subset (`additionalProperties`, `$schema`,
/// `default`, empty nested `properties: {}`, `type` arrays, `anyOf`/`oneOf` unions), matching `GeminiAdapter.kt`.
pub fn sanitize_for_gemini_schema(value: &Value, is_root: bool) -> Option<Value> {
    match value {
        Value::Object(map) => {
            if let Some(union) = map
                .get("anyOf")
                .or_else(|| map.get("oneOf"))
                .and_then(Value::as_array)
            {
                if !union.is_empty() {
                    let chosen = union
                        .iter()
                        .find(|el| {
                            el.as_object()
                                .and_then(|o| o.get("type"))
                                .and_then(Value::as_str)
                                != Some("null")
                        })
                        .unwrap_or(&union[0]);
                    let mut base = sanitize_for_gemini_schema(chosen, is_root)
                        .and_then(|v| v.as_object().cloned())
                        .unwrap_or_else(|| {
                            let mut m = serde_json::Map::new();
                            m.insert("type".to_string(), json!("string"));
                            m
                        });
                    if let Some(desc) = map.get("description") {
                        base.entry("description".to_string())
                            .or_insert_with(|| desc.clone());
                    }
                    return Some(Value::Object(base));
                }
            }
            let mut filtered = serde_json::Map::new();
            for (k, v) in map {
                if GEMINI_UNSUPPORTED_SCHEMA_KEYS.contains(&k.as_str()) {
                    continue;
                }
                if k == "type" {
                    if let Some(arr) = v.as_array() {
                        let types: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                        let non_null = types
                            .iter()
                            .copied()
                            .find(|t| !t.eq_ignore_ascii_case("null"))
                            .unwrap_or("string");
                        filtered.insert("type".to_string(), json!(non_null));
                        if types.iter().any(|t| t.eq_ignore_ascii_case("null")) {
                            filtered.insert("nullable".to_string(), json!(true));
                        }
                        continue;
                    }
                }
                if k == "properties" {
                    if let Some(props) = v.as_object() {
                        if props.is_empty() {
                            continue;
                        }
                        let mut clean_props = serde_json::Map::new();
                        for (pk, pv) in props {
                            if let Some(cpv) = sanitize_for_gemini_schema(pv, false) {
                                clean_props.insert(pk.clone(), cpv);
                            }
                        }
                        if !clean_props.is_empty() {
                            filtered.insert("properties".to_string(), Value::Object(clean_props));
                        }
                        continue;
                    }
                }
                if let Some(cv) = sanitize_for_gemini_schema(v, false) {
                    filtered.insert(k.clone(), cv);
                }
            }
            let prop_keys: Vec<String> = filtered
                .get("properties")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            if let Some(req_arr) = filtered.get("required").and_then(Value::as_array).cloned() {
                let valid_req: Vec<Value> = req_arr
                    .into_iter()
                    .filter(|el| {
                        el.as_str()
                            .map(|s| prop_keys.iter().any(|k| k == s))
                            .unwrap_or(false)
                    })
                    .collect();
                if valid_req.is_empty() {
                    filtered.remove("required");
                } else {
                    filtered.insert("required".to_string(), Value::Array(valid_req));
                }
            }
            let type_is_array = filtered
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("array"))
                .unwrap_or(false);
            if type_is_array && !filtered.contains_key("items") {
                filtered.insert("items".to_string(), json!({ "type": "string" }));
            }
            let type_is_object = filtered
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("object"))
                .unwrap_or(false);
            if !is_root && type_is_object && prop_keys.is_empty() {
                filtered.remove("required");
                filtered.insert("type".to_string(), json!("string"));
            }
            Some(Value::Object(filtered))
        }
        Value::Array(arr) => Some(Value::Array(
            arr.iter()
                .filter_map(|el| sanitize_for_gemini_schema(el, false))
                .collect(),
        )),
        other => Some(other.clone()),
    }
}

/// Deterministic `x-opencode-session` value for OpenCode Go routing and prefix prompt caching:
/// uses the conversation's `chat_id` when present, otherwise a stable fallback tied to the
/// turn/routine ID or a fresh random token so chat-less background calls never fail with HTTP 400.
pub fn opencode_session_id_for_chat(chat_id: &str, fallback_id: &str) -> String {
    let trimmed_chat = chat_id.trim();
    if !trimmed_chat.is_empty() {
        return format!("kira-chat-{trimmed_chat}");
    }
    let trimmed_fallback = fallback_id.trim();
    if !trimmed_fallback.is_empty() {
        return format!("kira-daemon-{trimmed_fallback}");
    }
    format!("kira-daemon-{}", crate::crypto::random_hex(12))
}

/// Attaches provider-required compatibility headers (OpenCode Go `x-opencode-session` + `User-Agent`,
/// OpenRouter `X-Title`) onto outgoing OpenAI-compatible HTTP requests.
pub fn apply_openai_compat_headers(
    mut req: reqwest::RequestBuilder,
    url: &str,
    session_id: &str,
) -> reqwest::RequestBuilder {
    let lower = url.to_ascii_lowercase();
    if lower.contains("opencode.ai") {
        let effective_session = if session_id.trim().is_empty() {
            format!("kira-daemon-{}", crate::crypto::random_hex(12))
        } else {
            session_id.trim().to_string()
        };
        req = req
            .header(reqwest::header::USER_AGENT, "Kira/1.0")
            .header("x-opencode-session", effective_session);
    } else if lower.contains("openrouter.ai") {
        req = req.header("X-Title", "Kira Assistant");
    }
    req
}

#[cfg(test)]
mod opencode_header_tests {
    use super::*;

    #[test]
    fn opencode_headers_attach_deterministic_session_and_user_agent() {
        let client = reqwest::Client::new();
        let sid = opencode_session_id_for_chat("chat_42", "turn_99");
        assert_eq!(sid, "kira-chat-chat_42");
        assert_eq!(opencode_session_id_for_chat("", "turn_99"), "kira-daemon-turn_99");
        assert!(opencode_session_id_for_chat("  ", "").starts_with("kira-daemon-"));

        let req = apply_openai_compat_headers(
            client.post("https://opencode.ai/zen/go/v1/chat/completions"),
            "https://opencode.ai/zen/go/v1/chat/completions",
            &sid,
        )
        .build()
        .expect("build opencode request");
        assert_eq!(
            req.headers().get("x-opencode-session").and_then(|v| v.to_str().ok()),
            Some("kira-chat-chat_42")
        );
        assert_eq!(
            req.headers().get(reqwest::header::USER_AGENT).and_then(|v| v.to_str().ok()),
            Some("Kira/1.0")
        );

        let non_opencode = apply_openai_compat_headers(
            client.post("https://api.openai.com/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions",
            &sid,
        )
        .build()
        .expect("build openai request");
        assert!(non_opencode.headers().get("x-opencode-session").is_none());
    }

    #[test]
    fn split_prompt_prefix_separates_volatile_suffix_deterministically() {
        let prompt_a = "Static persona and tools.\n\n## Current Time\n2026-12-30 10:44 UTC";
        let prompt_b = "Static persona and tools.\n\n## Current Time\n2026-12-30 10:45 UTC";
        let (stable_a, vol_a) = split_prompt_prefix(prompt_a);
        let (stable_b, vol_b) = split_prompt_prefix(prompt_b);
        assert_eq!(stable_a, stable_b);
        assert_eq!(stable_a, "Static persona and tools.");
        assert!(vol_a.unwrap().contains("10:44"));
        assert!(vol_b.unwrap().contains("10:45"));
    }

    #[test]
    fn enforce_batch_outer_budget_guarantees_valid_json_and_marks_truncated_items() {
        let big = "x".repeat(20_000);
        let mut results = vec![
            json!({ "id": "call_1", "tool": "daemon_logs_read", "ok": true, "truncated": false, "result": { "data": big } }),
            json!({ "id": "call_2", "tool": "daemon_host_status", "ok": true, "truncated": false, "result": { "ok": true } }),
        ];
        enforce_batch_outer_budget(&mut results, 4_000);
        let outer = json!({ "ok": true, "results": results }).to_string();
        let reparsed: Value = serde_json::from_str(&outer).expect("outer batch JSON must remain 100% valid");
        assert!(outer.chars().count() <= 4_200, "outer len={}", outer.chars().count());
        assert_eq!(reparsed["results"][0]["truncated"], json!(true));
        assert!(reparsed["results"][0]["next_offset"].as_u64().unwrap_or(0) > 0);
        assert_eq!(reparsed["results"][1]["truncated"], json!(false));
    }

    #[tokio::test]
    async fn dry_run_script_patch_never_requires_hitl_even_when_tainted() {
        let db = DaemonDb::open_in_memory().unwrap();
        let identity = crate::crypto::HostIdentity::from_seed([7u8; 32]);
        let vault = Arc::new(DaemonVault::new_unlocked(identity.node_id.clone(), [7u8; 32]));
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(
            db.clone(),
            vault.clone(),
            mcp.clone(),
            "http://127.0.0.1:11434".into(),
        ));
        let runner = TurnRunner::new(db.clone(), vault, mcp, sched, Arc::new(crate::browser_hook::NoopBrowserHandler));
        let _ = crate::server::handle_scripts_save(
            &db,
            &json!({ "script_id": "demo_dry", "name": "Demo", "runtime": "python3", "source": "print('hello')\n" }),
        )
        .await
        .unwrap();
        let req = TurnStartRequest {
            turn_id: "turn_dry_1".into(),
            space_id: "sp1".into(),
            chat_id: "ch1".into(),
            trigger_msg_id: None,
            assistant_msg_id: "m1".into(),
            chat_title: None,
            dialect: "gemini".into(),
            base_url: "http://127.0.0.1:9".into(),
            model_id: "gemini-4-helium".into(),
            provider_label: None,
            provider_key: "local_none".into(),
            system_prompt: String::new(),
            messages: vec![],
            tools: vec![
                TurnToolSpec { name: "kira_script_patch".into(), description: "".into(), input_schema: json!({}) },
                TurnToolSpec { name: "daemon_host_status".into(), description: "".into(), input_schema: json!({}) },
            ],
            max_steps: 4,
            thinking_effort: None,
            ephemeral: false,
            notify_policy: "every_turn".into(),
            notify_threshold_secs: 15,
            phone_connected: false,
            browser_autonomy: "ask".into(),
            approval_policy: None,
            client_created_at_ms: None,
            headless: false,
            initial_tainted: false,
            spawn_depth: 0,
            max_thread_spawn_depth: 2,
            allowed_tools: vec![],
            extended_tools: vec![],
            marathon: false,
            routine_id: None,
        };
        let (seq_tx, _) = watch::channel(0u64);
        let live = Arc::new(Mutex::new(LiveTurnState {
            chat_id: "ch1".into(),
            space_id: "sp1".into(),
            status: "running".into(),
            model_id: "gemini-4-helium".into(),
            current_tool: None,
            pending_approval_id: None,
            pending_approval_rxs: HashMap::new(),
            approval_waiters: HashMap::new(),
            reply_text: String::new(),
            thinking_text: String::new(),
            error_text: None,
            paused_reason: None,
            can_continue: false,
            usage: TurnUsageDto::default(),
            steps: 1,
            started_at: now_unix_millis(),
            finished_at: None,
            last_phone_poll_at: 0,
            active_pollers: Arc::new(AtomicUsize::new(0)),
            tainted: true,
            taint_sources: vec!["web_fetch".into()],
            session_allowed_kinds: HashSet::new(),
            session_full_autonomy: false,
            bridge_timed_out: false,
            next_delta_seq: 0,
            deltas: vec![],
            tool_events: vec![],
            pending_bridge: HashMap::new(),
            seq_tx,
            handle: None,
        }));
        let out = runner
            .execute_tool(
                &req,
                "c_dry",
                "kira_script_patch",
                &json!({ "id": "demo_dry", "old_text": "hello", "new_text": "world", "dry_run": true }),
                &live,
            )
            .await;
        assert!(!out.is_err, "dry_run patch must succeed without HITL: {}", out.result_json);
        let v: Value = serde_json::from_str(&out.result_json).unwrap();
        assert_eq!(v["dryRun"], json!(true));
        assert_eq!(v["patched"], json!(false));

        // Verify daemon_host_status includes version, buildId, uptimeSecs, browser.extended, scriptRunPolicy, scriptPatchPolicy
        let status_out = runner
            .execute_tool(&req, "c_stat", "daemon_host_status", &json!({}), &live)
            .await;
        let sv: Value = serde_json::from_str(&status_out.result_json).unwrap();
        assert!(sv["version"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
        assert!(sv["uptimeSecs"].is_number());
        assert!(sv["capabilities"].as_array().unwrap().iter().any(|c| c == "browser.extended"));
        assert!(sv["autonomy"]["scriptRunPolicy"].is_string());
        assert!(sv["autonomy"]["scriptPatchPolicy"].is_string());
    }

    #[tokio::test]
    async fn token_optimizer_auto_partitions_legacy_tools_compacts_checkpoints_and_dispatches_deferred_calls() {
        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_opt".into(), [5u8; 32]));
        let mcp = Arc::new(crate::mcp_supervisor::McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(
            db.clone(),
            vault.clone(),
            mcp.clone(),
            "http://127.0.0.1:11434".into(),
        ));
        let runner = TurnRunner::new(db.clone(), vault, mcp, sched, Arc::new(crate::browser_hook::NoopBrowserHandler));

        // 1. Legacy client sending 55 verbose tools gets auto-partitioned into compact core + extended_tools.
        let mut legacy_tools = vec![
            TurnToolSpec {
                name: "daemon_host_status".into(),
                description: "Verbose   description ".repeat(15),
                input_schema: json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "additionalProperties": false,
                    "type": "object",
                    "properties": {
                        "zeta": { "type": "string", "description": "Long param description ".repeat(8), "examples": ["a"] },
                        "alpha": { "type": "string", "description": "Short" }
                    }
                }),
            },
            TurnToolSpec {
                name: "daemon_mcp_reset_circuit".into(),
                description: "Reset tripped circuit breaker for a hosted MCP server".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "server_id": { "type": "string" } },
                    "required": ["server_id"]
                }),
            },
        ];
        for i in 0..55 {
            legacy_tools.push(TurnToolSpec {
                name: format!("ext_tool_{i:02}"),
                description: format!("Extended tool number {i}"),
                input_schema: json!({ "type": "object", "properties": {} }),
            });
        }
        let mut req = TurnStartRequest {
            turn_id: "turn_opt_1".into(),
            space_id: "sp1".into(),
            chat_id: "ch1".into(),
            trigger_msg_id: None,
            assistant_msg_id: "m1".into(),
            chat_title: None,
            dialect: "gemini".into(),
            base_url: "http://127.0.0.1:9".into(),
            model_id: "gemini-4-helium".into(),
            provider_label: None,
            provider_key: "local_none".into(),
            system_prompt: String::new(),
            messages: vec![TurnInputMessage { role: "user".into(), text: "ping 2".into() }],
            tools: legacy_tools,
            extended_tools: vec![],
            max_steps: 4,
            marathon: false,
            thinking_effort: Some("high".into()),
            ephemeral: false,
            notify_policy: "every_turn".into(),
            notify_threshold_secs: 15,
            phone_connected: false,
            browser_autonomy: "ask".into(),
            approval_policy: None,
            client_created_at_ms: None,
            headless: false,
            initial_tainted: false,
            spawn_depth: 0,
            max_thread_spawn_depth: 2,
            allowed_tools: vec![],
            routine_id: None,
        };
        optimize_turn_request_for_cache_and_tokens(&mut req);
        assert_eq!(req.tools.len(), 3, "expected daemon_host_status + kira_tools_search + kira_tool_call");
        assert_eq!(req.extended_tools.len(), 56);
        assert_eq!(req.thinking_effort.as_deref(), Some("minimal"), "trivial 'ping 2' must downgrade to minimal");
        let host_spec = req.tools.iter().find(|t| t.name == "daemon_host_status").unwrap();
        assert!(host_spec.description.chars().count() <= 140);
        assert!(host_spec.input_schema.get("$schema").is_none());
        assert!(host_spec.input_schema.get("additionalProperties").is_none());

        // 2. kira_tools_search discovers extended tools in-process; kira_tool_call dispatches them (including JSON-string arguments).
        let (seq_tx, _) = watch::channel(0u64);
        let live = Arc::new(Mutex::new(LiveTurnState {
            chat_id: "ch1".into(),
            space_id: "sp1".into(),
            status: "running".into(),
            model_id: "gemini-4-helium".into(),
            current_tool: None,
            pending_approval_id: None,
            pending_approval_rxs: HashMap::new(),
            approval_waiters: HashMap::new(),
            reply_text: String::new(),
            thinking_text: String::new(),
            error_text: None,
            paused_reason: None,
            can_continue: false,
            usage: TurnUsageDto::default(),
            steps: 1,
            started_at: now_unix_millis(),
            finished_at: None,
            last_phone_poll_at: 0,
            active_pollers: Arc::new(AtomicUsize::new(0)),
            tainted: false,
            taint_sources: vec![],
            session_allowed_kinds: HashSet::new(),
            session_full_autonomy: false,
            bridge_timed_out: false,
            next_delta_seq: 0,
            deltas: vec![],
            tool_events: vec![],
            pending_bridge: HashMap::new(),
            seq_tx,
            handle: None,
        }));
        let search_out = runner
            .execute_tool(&req, "c_srch", "kira_tools_search", &json!({ "query": "mcp reset circuit" }), &live)
            .await;
        assert!(!search_out.is_err);
        let sv: Value = serde_json::from_str(&search_out.result_json).unwrap();
        assert_eq!(sv["tools"][0]["name"], json!("daemon_mcp_reset_circuit"));

        let call_out = runner
            .execute_tool(
                &req,
                "c_call",
                "kira_tool_call",
                &json!({ "tool_name": "daemon_mcp_reset_circuit", "arguments": "{\"server_id\":\"t3code\"}" }),
                &live,
            )
            .await;
        assert!(!call_out.is_err, "kira_tool_call failed: {}", call_out.result_json);

        // 3. Checkpoint compaction only fires above 140K threshold and preserves head+tail & recent messages.
        let mut hist = vec![json!({ "role": "user", "text": "start" })];
        for i in 0..16 {
            let big = format!("[Tool Result: daemon_workspace_exec (OK)]\nHEAD_{i}_{}_TAIL_{i}", "x".repeat(10_000));
            hist.push(json!({ "role": "user", "text": big }));
        }
        let mut last_cp: Option<usize> = None;
        let compacted = compact_history_at_checkpoint(&mut hist, 1, 10, &mut last_cp);
        assert!(compacted >= 8);
        assert_eq!(last_cp, Some(10));
        assert!(hist[1]["text"].as_str().unwrap().contains("HEAD_0_"));
        assert!(hist[1]["text"].as_str().unwrap().contains("_TAIL_0"));
        assert!(hist[1]["text"].as_str().unwrap().len() < 1_000);
        // Recent tail untouched!
        assert!(hist.last().unwrap()["text"].as_str().unwrap().len() > 10_000);
        // Subsequent step within interval does NOT mutate cache!
        assert_eq!(compact_history_at_checkpoint(&mut hist, 1, 12, &mut last_cp), 0);

        // 4. Head+tail clipping preserves both beginning and end of stdout.
        let clipped = clip_tool_result_with_marker(&format!("START_{}_EXIT_CODE=1", "a".repeat(12_000)), 8_000);
        assert!(clipped.starts_with("START_"));
        assert!(clipped.ends_with("_EXIT_CODE=1"));
    }

    #[tokio::test]
    async fn daemon_mcp_call_executes_in_daemon_with_label_resolution_json_string_args_redaction_and_circuit_recovery() {
        use axum::{
            http::StatusCode,
            response::{IntoResponse, Response},
            routing::post,
            Json, Router,
        };

        async fn mock_mcp(Json(body): Json<Value>) -> Response {
            let method = body.get("method").and_then(Value::as_str).unwrap_or("");
            let id = body.get("id").cloned();
            if method == "initialize" {
                let mut resp = (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "mock-t3code", "version": "1.0.0" }
                        }
                    })),
                )
                    .into_response();
                resp.headers_mut().insert("mcp-session-id", "sess-mcp-call".parse().unwrap());
                return resp;
            }
            if method == "notifications/initialized" {
                return StatusCode::ACCEPTED.into_response();
            }
            if method == "tools/call" {
                let tool = body.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
                let thread = body.pointer("/params/arguments/thread_id").and_then(Value::as_str).unwrap_or("");
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("ok:{tool}:{thread}:Bearer secret_token_1234567890") }],
                            "structuredContent": { "thread": thread, "leaked": "sk-proj-secret12345678901234567890" },
                            "isError": false
                        }
                    })),
                )
                    .into_response();
            }
            (StatusCode::OK, Json(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [] } }))).into_response()
        }

        let app = Router::new().route("/mcp", post(mock_mcp));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_mcp_call".into(), [13u8; 32]));
        let mcp = Arc::new(crate::mcp_supervisor::McpSupervisor::new(db.clone(), vault.clone()));
        let sched = Arc::new(RoutineScheduler::new(
            db.clone(),
            vault.clone(),
            mcp.clone(),
            "http://127.0.0.1:11434".into(),
        ));
        let runner = TurnRunner::new(db.clone(), vault, mcp, sched, Arc::new(crate::browser_hook::NoopBrowserHandler));

        // Enable full autonomy so daemon_mcp_call executes directly without HITL pause.
        let mut autonomy = crate::autonomy::load_autonomy_config(&db).await;
        autonomy.full_autonomy = true;
        autonomy.exec_policy = "full".to_string();
        let _ = crate::autonomy::save_autonomy_config(&db, autonomy).await;

        let now = now_unix_millis();
        db.upsert_mcp_server(crate::db::HostedMcpServerRow {
            server_id: "01MA5B1JD51SN8P3DB6RNQ1WDG".into(),
            label: "t3code".into(),
            transport: "http".into(),
            command: String::new(),
            args_json: "[]".into(),
            cwd: ".".into(),
            env_grant_id: None,
            remote_url: Some(format!("http://127.0.0.1:{}/mcp", addr.port())),
            enabled: true,
            consecutive_failures: 5,
            circuit_open: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

        // Legacy client request missing daemon_mcp_reset_circuit and daemon_mcp_status.probe:
        // optimizer must inject daemon_mcp_reset_circuit into extended_tools without mutating req.tools!
        let mut req = TurnStartRequest {
            turn_id: "turn_mcp_call_1".into(),
            space_id: "sp1".into(),
            chat_id: "ch1".into(),
            trigger_msg_id: None,
            assistant_msg_id: "m1".into(),
            chat_title: None,
            dialect: "gemini".into(),
            base_url: "http://127.0.0.1:9".into(),
            model_id: "gemini-4-helium".into(),
            provider_label: None,
            provider_key: "local_none".into(),
            system_prompt: String::new(),
            messages: vec![TurnInputMessage { role: "user".into(), text: "test daemon_mcp_call".into() }],
            tools: vec![
                TurnToolSpec { name: "daemon_mcp_list".into(), description: "List MCP".into(), input_schema: json!({"type":"object","properties":{}}) },
                TurnToolSpec { name: "daemon_mcp_call".into(), description: "Call MCP".into(), input_schema: json!({"type":"object","properties":{}}) },
                TurnToolSpec { name: "kira_tools_search".into(), description: "Search".into(), input_schema: json!({"type":"object","properties":{}}) },
                TurnToolSpec { name: "kira_tool_call".into(), description: "Call".into(), input_schema: json!({"type":"object","properties":{}}) },
            ],
            extended_tools: vec![
                TurnToolSpec { name: "daemon_mcp_status".into(), description: "Status".into(), input_schema: json!({"type":"object","properties":{"server_id":{"type":"string"}}}) },
            ],
            max_steps: 4,
            marathon: false,
            thinking_effort: None,
            ephemeral: false,
            notify_policy: "every_turn".into(),
            notify_threshold_secs: 15,
            phone_connected: false, // Phone is OFFLINE — proves zero phone_tool_request fallback!
            browser_autonomy: "ask".into(),
            approval_policy: Some(json!({ "exec": "full" })),
            client_created_at_ms: None,
            headless: false,
            initial_tainted: false,
            spawn_depth: 0,
            max_thread_spawn_depth: 2,
            allowed_tools: vec![],
            routine_id: None,
        };
        optimize_turn_request_for_cache_and_tokens(&mut req);
        assert_eq!(req.tools.len(), 4, "req.tools must stay untouched for prompt cache stability");
        assert!(req.extended_tools.iter().any(|t| t.name == "daemon_mcp_reset_circuit"));
        let status_spec = req.extended_tools.iter().find(|t| t.name == "daemon_mcp_status").unwrap();
        assert!(status_spec.input_schema.pointer("/properties/probe").is_some());

        let (seq_tx, _) = watch::channel(0u64);
        let live = Arc::new(Mutex::new(LiveTurnState {
            chat_id: "ch1".into(),
            space_id: "sp1".into(),
            status: "running".into(),
            model_id: "gemini-4-helium".into(),
            current_tool: None,
            pending_approval_id: None,
            pending_approval_rxs: HashMap::new(),
            approval_waiters: HashMap::new(),
            reply_text: String::new(),
            thinking_text: String::new(),
            error_text: None,
            paused_reason: None,
            can_continue: false,
            usage: TurnUsageDto::default(),
            steps: 1,
            started_at: now_unix_millis(),
            finished_at: None,
            last_phone_poll_at: 0,
            active_pollers: Arc::new(AtomicUsize::new(0)),
            tainted: false,
            taint_sources: vec![],
            session_allowed_kinds: HashSet::new(),
            session_full_autonomy: false,
            bridge_timed_out: false,
            next_delta_seq: 0,
            deltas: vec![],
            tool_events: vec![],
            pending_bridge: HashMap::new(),
            seq_tx,
            handle: None,
        }));

        // 1. With circuit open, daemon_mcp_call returns clear circuit_open guidance (not phone_offline!).
        let open_out = runner
            .execute_tool(
                &req,
                "c_mcp_1",
                "daemon_mcp_call",
                &json!({ "server_id": "t3code", "tool_name": "t3_thread_read", "arguments": "{\"thread_id\":\"th-42\"}" }),
                &live,
            )
            .await;
        assert!(open_out.is_err);
        let open_v: Value = serde_json::from_str(&open_out.result_json).unwrap();
        assert_eq!(open_v["error"], json!("circuit_open"));
        assert_eq!(open_v["executionHost"], json!("daemon_in_process"));
        assert!(open_v["message"].as_str().unwrap().contains("daemon_mcp_reset_circuit"));

        // 2. Reset circuit via kira_tool_call using label "t3code".
        let reset_out = runner
            .execute_tool(
                &req,
                "c_mcp_reset",
                "kira_tool_call",
                &json!({ "tool_name": "daemon_mcp_reset_circuit", "arguments": { "server_id": "t3code" } }),
                &live,
            )
            .await;
        assert!(!reset_out.is_err, "reset failed: {}", reset_out.result_json);

        // 3. Call daemon_mcp_call with label "t3code" + JSON-stringified arguments while phone_connected=false!
        let ok_out = runner
            .execute_tool(
                &req,
                "c_mcp_2",
                "daemon_mcp_call",
                &json!({ "server_id": "t3code", "tool_name": "t3_thread_read", "arguments": "{\"thread_id\":\"th-42\"}" }),
                &live,
            )
            .await;
        assert!(!ok_out.is_err, "daemon_mcp_call failed: {}", ok_out.result_json);
        assert!(ok_out.tainted, "MCP tool call must taint turn");
        let ok_v: Value = serde_json::from_str(&ok_out.result_json).unwrap();
        assert_eq!(ok_v["status"], json!("ok"));
        assert_eq!(ok_v["ok"], json!(true));
        assert_eq!(ok_v["isError"], json!(false));
        assert_eq!(ok_v["serverId"], json!("01MA5B1JD51SN8P3DB6RNQ1WDG"));
        assert_eq!(ok_v["toolName"], json!("t3_thread_read"));
        assert_eq!(ok_v["executionHost"], json!("daemon_in_process"));
        assert!(ok_v["text"].as_str().unwrap().contains("ok:t3_thread_read:th-42"));
        assert!(!ok_v["text"].as_str().unwrap().contains("secret_token_1234567890"), "text must be redacted");
        assert_eq!(ok_v["structured"]["thread"], json!("th-42"));
        assert!(!ok_v["structured"]["leaked"].as_str().unwrap().contains("sk-proj-secret"), "structured must be redacted");

        server_task.abort();
    }

    #[test]
    fn gemini_contents_merge_untrusted_escape_and_multiline_batch_args_repair() {
        // 1. Consecutive `user` turns (original user + tool result + wrap-up) merge into one `user` Content with separate parts!
        let history = vec![
            json!({ "role": "user", "text": "check status" }),
            json!({ "role": "user", "text": "[Tool Result: daemon_host_status (OK)]\n{\"ok\":true}" }),
            json!({ "role": "assistant", "text": "All good" }),
            json!({ "role": "user", "text": "continue" }),
        ];
        let merged = build_merged_gemini_contents(&history, 1, Some("## Retrieved Memories\n- mem1"));
        assert_eq!(merged.len(), 3, "consecutive user messages must merge into 1 content entry");
        assert_eq!(merged[0]["role"], json!("user"));
        let p0 = merged[0]["parts"].as_array().unwrap();
        assert_eq!(p0.len(), 3);
        assert_eq!(p0[0]["text"], json!("check status"));
        assert!(p0[1]["text"].as_str().unwrap().contains("mem1"));
        assert!(p0[2]["text"].as_str().unwrap().starts_with("[Tool Result:"));
        assert_eq!(merged[1]["role"], json!("model"));
        assert_eq!(merged[2]["role"], json!("user"));

        // 2. Case-insensitive untrusted closing tag escaping preserves opening tags and neutralizes mixed-case closing tags.
        let escaped = escape_untrusted_closing_tag("ok </untrusted_tool_output> and </UnTrUsTeD_tOoL_oUtPuT>");
        assert!(!escaped.to_ascii_lowercase().contains("</untrusted_tool_output"));
        assert!(escaped.contains("&lt;/untrusted_tool_output>"));
        assert!(escaped.contains("&lt;/UnTrUsTeD_tOoL_oUtPuT>"));

        // 3. Multi-line shell command inside JSON-encoded tool_batch args repairs cleanly.
        let raw_args = "{\"command\": \"echo line1\necho line2\tindented\"}";
        let repaired = parse_batch_item_args_string(raw_args).expect("multiline JSON string args should repair");
        assert_eq!(repaired["command"], json!("echo line1\necho line2\tindented"));

        // 4. Target key distinguishes distinct `commands: [...]` arrays and `tool_name` values.
        let k1 = extract_target_key_from_args(&json!({ "commands": ["grep foo bar.rs"] }));
        let k2 = extract_target_key_from_args(&json!({ "commands": ["grep baz qux.rs"] }));
        assert_ne!(k1, k2);
        assert_ne!(k1, "_");
    }

    #[test]
    fn pause_reason_formatting_checkpoint_untrusted_integrity_and_multiturn_effort() {
        // 1. Dynamic repeat_error_breaker & wall_clock_limit formatting (normal vs marathon).
        assert_eq!(
            format_pause_reason_human("repeat_error_breaker", 15 * 60 * 1000, 3),
            "paused after hitting the same tool error 3 times in a row"
        );
        assert_eq!(
            format_pause_reason_human("repeat_error_breaker", 30 * 60 * 1000, 5),
            "paused after hitting the same tool error 5 times in a row"
        );
        assert_eq!(
            format_pause_reason_human("wall_clock_limit", 15 * 60 * 1000, 3),
            "reached the 15-minute run safety timer"
        );
        assert_eq!(
            format_pause_reason_human("wall_clock_limit", 30 * 60 * 1000, 5),
            "reached the 30-minute run safety timer"
        );

        // 2. compact_history_at_checkpoint must NEVER slice <untrusted_tool_output> in half or leak raw tail outside tags.
        let trusted_prefix = "A".repeat(600);
        let untrusted_payload = format!("{}ATTACKER_TAIL_PAYLOAD", "B".repeat(2_000));
        let mixed_tool_msg = format!(
            "[Tool Result: daemon_host_status (OK)]\n{trusted_prefix}\n\n[Tool Result: url_read (OK)]\n<untrusted_tool_output source=\"url_read\">\n{untrusted_payload}\n</untrusted_tool_output>"
        );
        let filler = "X".repeat(25_000);
        let mut history = vec![
            json!({ "role": "user", "text": "initial request" }),
            json!({ "role": "assistant", "text": "[Tool Calls: daemon_host_status, url_read]" }),
            json!({ "role": "user", "text": mixed_tool_msg }),
            json!({ "role": "assistant", "text": filler.clone() }),
            json!({ "role": "user", "text": filler.clone() }),
            json!({ "role": "assistant", "text": filler.clone() }),
            json!({ "role": "user", "text": filler.clone() }),
            json!({ "role": "assistant", "text": filler.clone() }),
            json!({ "role": "user", "text": filler }),
        ];
        let mut last_comp = None;
        let compacted = compact_history_at_checkpoint(&mut history, 1, 8, &mut last_comp);
        assert_eq!(compacted, 1);
        assert_eq!(last_comp, Some(8));
        let compacted_txt = history[2]["text"].as_str().unwrap();
        let open_count = compacted_txt.matches("<untrusted_tool_output").count();
        let close_count = compacted_txt.matches("</untrusted_tool_output>").count();
        assert_eq!(open_count, 1, "must have exactly 1 opening untrusted tag: {compacted_txt}");
        assert_eq!(close_count, 1, "must have exactly 1 closing untrusted tag: {compacted_txt}");
        let open_pos = compacted_txt.find("<untrusted_tool_output").unwrap();
        let close_pos = compacted_txt.find("</untrusted_tool_output>").unwrap();
        let tail_pos = compacted_txt.find("ATTACKER_TAIL_PAYLOAD").unwrap();
        assert!(open_pos < tail_pos && tail_pos < close_pos, "untrusted tail must remain strictly inside envelope");

        // 3. Multi-turn confirmation replies (messages.len() > 2) must NOT be downgraded to minimal thinking!
        for reply in ["yes", "ok", "تمام", "proceed"] {
            let mut req = TurnStartRequest {
                turn_id: "turn_mt_1".into(),
                space_id: "sp1".into(),
                chat_id: "ch1".into(),
                trigger_msg_id: None,
                assistant_msg_id: "m3".into(),
                chat_title: None,
                dialect: "gemini".into(),
                base_url: "http://127.0.0.1:9".into(),
                model_id: "gemini-4-helium".into(),
                provider_label: None,
                provider_key: "local_none".into(),
                system_prompt: String::new(),
                messages: vec![
                    TurnInputMessage { role: "user".into(), text: "Plan the database migration carefully".into() },
                    TurnInputMessage { role: "assistant".into(), text: "Here is my 5-step migration plan. Proceed?".into() },
                    TurnInputMessage { role: "user".into(), text: reply.into() },
                ],
                tools: vec![],
                extended_tools: vec![],
                max_steps: 4,
                marathon: false,
                thinking_effort: Some("high".into()),
                ephemeral: false,
                notify_policy: "every_turn".into(),
                notify_threshold_secs: 15,
                phone_connected: false,
                browser_autonomy: "ask".into(),
                approval_policy: None,
                client_created_at_ms: None,
                headless: false,
                initial_tainted: false,
                spawn_depth: 0,
                max_thread_spawn_depth: 2,
                allowed_tools: vec![],
                routine_id: None,
            };
            optimize_turn_request_for_cache_and_tokens(&mut req);
            assert_eq!(
                req.thinking_effort.as_deref(),
                Some("high"),
                "multi-turn reply '{reply}' must NOT downgrade thinking effort"
            );
        }

        // 4. Mid-stream SSE error extraction handles structured error objects and redacts secrets.
        let sse_err = extract_sse_error_message(&json!({
            "error": { "code": 429, "status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded for Bearer secret_token_123456" }
        }))
        .expect("should extract stream error");
        assert!(sse_err.contains("429"));
        assert!(sse_err.contains("RESOURCE_EXHAUSTED"));
        assert!(!sse_err.contains("secret_token_123456"));
    }
}
