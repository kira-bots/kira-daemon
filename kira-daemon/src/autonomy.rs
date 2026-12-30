//! Granular & Full-Autonomy policy configuration, pre-authorized webhook/messaging connectors,
//! and authenticated real-time inbound webhook triggers (`/v1/triggers/{trigger_id}`).

use crate::crypto::{now_unix_millis, now_unix_secs};
use crate::db::DaemonDb;
use crate::scheduler::resolve_and_validate_llm_base_url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

pub const AUTONOMY_META_KEY: &str = "autonomy_config_v1";
pub const TRIGGERS_META_KEY: &str = "inbound_triggers_v1";
pub const DEFAULT_LLM_PROFILE_META_KEY: &str = "default_llm_profile_v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PreAuthorizedConnector {
    pub id: String,
    pub label: String,
    /// `"telegram" | "discord" | "slack" | "ntfy" | "email" | "webhook"`
    pub kind: String,
    /// Base or target HTTPS URL (for Telegram, optional; defaults to `https://api.telegram.org`).
    #[serde(default)]
    pub url: String,
    /// Optional chat/channel/topic target (e.g. Telegram `chat_id` or ntfy topic).
    #[serde(default)]
    pub default_target: Option<String>,
    /// Optional vault grant id (`scope: "connector"`) holding bot token / webhook secret / auth header.
    #[serde(default)]
    pub secret_grant_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

fn default_ask() -> String {
    "ask".to_string()
}

fn default_full() -> String {
    "full".to_string()
}

pub fn normalize_policy_value(raw: &str, default_val: &'static str) -> String {
    let clean = raw.trim().to_ascii_lowercase();
    match clean.as_str() {
        "full" | "auto" | "allow" => "full".to_string(),
        "readonly" | "read_only" | "deny" | "off" => "readonly".to_string(),
        "ask" | "prompt" | "hitl" => "ask".to_string(),
        _ => default_val.to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DaemonAutonomyConfig {
    /// Master 1-tap preset: when true, auto-approves exec, script run/patch, browser commit,
    /// pre-authorized webhooks, and routine agents without per-call HITL popups.
    #[serde(default)]
    pub full_autonomy: bool,
    #[serde(default = "default_ask")]
    pub exec_policy: String,
    #[serde(default = "default_ask")]
    pub script_run_policy: String,
    #[serde(default = "default_ask")]
    pub script_patch_policy: String,
    #[serde(default = "default_ask")]
    pub browser_commit_policy: String,
    #[serde(default = "default_ask")]
    pub webhook_policy: String,
    #[serde(default = "default_full")]
    pub routine_agent_policy: String,
    /// Allowlisted webhook hostnames, URL prefixes, or connector IDs permitted under `webhook_policy`.
    #[serde(default)]
    pub webhook_allowlist: Vec<String>,
    /// Pre-authorized messaging/webhook connectors (Telegram, Discord, Slack, ntfy, Email, generic HTTPS).
    #[serde(default)]
    pub connectors: Vec<PreAuthorizedConnector>,
    #[serde(default)]
    pub updated_at: i64,
}

impl Default for DaemonAutonomyConfig {
    fn default() -> Self {
        Self {
            full_autonomy: false,
            exec_policy: "ask".to_string(),
            script_run_policy: "ask".to_string(),
            script_patch_policy: "ask".to_string(),
            browser_commit_policy: "ask".to_string(),
            webhook_policy: "ask".to_string(),
            routine_agent_policy: "full".to_string(),
            webhook_allowlist: Vec::new(),
            connectors: Vec::new(),
            updated_at: 0,
        }
    }
}

impl DaemonAutonomyConfig {
    pub fn normalized(mut self) -> Self {
        self.exec_policy = normalize_policy_value(&self.exec_policy, "ask");
        self.script_run_policy = normalize_policy_value(&self.script_run_policy, "ask");
        self.script_patch_policy = normalize_policy_value(&self.script_patch_policy, "ask");
        self.browser_commit_policy = normalize_policy_value(&self.browser_commit_policy, "ask");
        self.webhook_policy = normalize_policy_value(&self.webhook_policy, "ask");
        self.routine_agent_policy = normalize_policy_value(&self.routine_agent_policy, "full");
        self.webhook_allowlist = self
            .webhook_allowlist
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.webhook_allowlist.sort();
        self.webhook_allowlist.dedup();
        self
    }

    pub fn to_status_json(&self) -> Value {
        let effective_exec = if self.full_autonomy { "full" } else { self.exec_policy.as_str() };
        let effective_script_run = if self.full_autonomy { "full" } else { self.script_run_policy.as_str() };
        let effective_script_patch = if self.full_autonomy { "full" } else { self.script_patch_policy.as_str() };
        let effective_browser = if self.full_autonomy { "full" } else { self.browser_commit_policy.as_str() };
        let effective_webhook = if self.full_autonomy { "full" } else { self.webhook_policy.as_str() };
        let effective_routine_agent = if self.full_autonomy { "full" } else { self.routine_agent_policy.as_str() };
        json!({
            "fullAutonomy": self.full_autonomy,
            "browserAutonomy": effective_browser,
            "browserCommitPolicy": effective_browser,
            "execPolicy": effective_exec,
            "scriptRunPolicy": effective_script_run,
            "scriptPatchPolicy": effective_script_patch,
            "webhookPolicy": effective_webhook,
            "routineAgentPolicy": effective_routine_agent,
            "webhookAllowlist": self.webhook_allowlist,
            "connectorsCount": self.connectors.iter().filter(|c| c.enabled).count(),
            "browserAutonomyModes": ["full", "ask", "readonly"],
            "policyModes": ["full", "ask", "readonly"],
            "turnRunnerCanAutoApproveFull": true,
            "hitlAutoResume": true,
            "updatedAt": self.updated_at,
        })
    }

    pub fn is_webhook_allowlisted(&self, target_url_or_connector: &str) -> bool {
        let needle = target_url_or_connector.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return false;
        }
        // 1. Exact enabled connector ID match.
        if self.connectors.iter().any(|c| c.enabled && c.id.eq_ignore_ascii_case(&needle)) {
            return true;
        }
        // 2. Parsed HTTPS URL comparison (no raw string-prefix confusion like `https://a.com` matching `https://a.com.evil.tld`).
        let Ok(parsed) = url::Url::parse(target_url_or_connector.trim()) else {
            return false;
        };
        if parsed.scheme() != "https" {
            return false;
        }
        let Some(target_host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
            return false;
        };
        let target_port = parsed.port_or_known_default();
        let target_path = parsed.path();

        let url_matches_rule = |rule: &str| -> bool {
            let r = rule.trim();
            if r.is_empty() {
                return false;
            }
            if r == "*" {
                return true;
            }
            if let Ok(ru) = url::Url::parse(r) {
                if ru.scheme() != "https" {
                    return false;
                }
                let Some(rh) = ru.host_str().map(|h| h.to_ascii_lowercase()) else {
                    return false;
                };
                if rh != target_host || ru.port_or_known_default() != target_port {
                    return false;
                }
                let rp = ru.path().trim_end_matches('/');
                if rp.is_empty() {
                    return true;
                }
                let tp = target_path.trim_end_matches('/');
                return tp == rp || tp.starts_with(&format!("{rp}/"));
            }
            let r_host = r.to_ascii_lowercase();
            target_host == r_host || target_host.ends_with(&format!(".{r_host}"))
        };

        if self
            .connectors
            .iter()
            .any(|c| c.enabled && !c.url.trim().is_empty() && url_matches_rule(&c.url))
        {
            return true;
        }
        self.webhook_allowlist.iter().any(|entry| url_matches_rule(entry))
    }
}

pub async fn load_autonomy_config(db: &DaemonDb) -> DaemonAutonomyConfig {
    match db.get_meta(AUTONOMY_META_KEY.to_string()).await {
        Ok(Some(raw)) => serde_json::from_str::<DaemonAutonomyConfig>(&raw)
            .unwrap_or_default()
            .normalized(),
        _ => DaemonAutonomyConfig::default(),
    }
}

pub async fn save_autonomy_config(
    db: &DaemonDb,
    mut cfg: DaemonAutonomyConfig,
) -> Result<DaemonAutonomyConfig, String> {
    cfg.updated_at = now_unix_millis();
    let cfg = cfg.normalized();
    let serialized = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    db.upsert_meta(AUTONOMY_META_KEY.to_string(), serialized)
        .await
        .map_err(|e| e.to_string())?;
    Ok(cfg)
}

pub fn apply_autonomy_patch(mut current: DaemonAutonomyConfig, params: &Value) -> DaemonAutonomyConfig {
    if let Some(full) = params
        .get("fullAutonomy")
        .or_else(|| params.get("full_autonomy"))
        .and_then(Value::as_bool)
    {
        // P1-2: Preserve saved granular policies independently of the master `fullAutonomy` override
        // so disabling Full Autonomy restores the user's granular preferences instead of leaving everything `full`.
        current.full_autonomy = full;
    }
    if let Some(v) = params.get("execPolicy").or_else(|| params.get("exec_policy")).and_then(Value::as_str) {
        current.exec_policy = normalize_policy_value(v, "ask");
    }
    if let Some(v) = params.get("scriptRunPolicy").or_else(|| params.get("script_run_policy")).and_then(Value::as_str) {
        current.script_run_policy = normalize_policy_value(v, "ask");
    }
    if let Some(v) = params.get("scriptPatchPolicy").or_else(|| params.get("script_patch_policy")).and_then(Value::as_str) {
        current.script_patch_policy = normalize_policy_value(v, "ask");
    }
    if let Some(v) = params
        .get("browserCommitPolicy")
        .or_else(|| params.get("browser_commit_policy"))
        .or_else(|| params.get("browserAutonomy"))
        .and_then(Value::as_str)
    {
        current.browser_commit_policy = normalize_policy_value(v, "ask");
    }
    if let Some(v) = params.get("webhookPolicy").or_else(|| params.get("webhook_policy")).and_then(Value::as_str) {
        current.webhook_policy = normalize_policy_value(v, "ask");
    }
    if let Some(v) = params.get("routineAgentPolicy").or_else(|| params.get("routine_agent_policy")).and_then(Value::as_str) {
        current.routine_agent_policy = normalize_policy_value(v, "full");
    }
    if let Some(arr) = params
        .get("webhookAllowlist")
        .or_else(|| params.get("webhook_allowlist"))
        .and_then(Value::as_array)
    {
        current.webhook_allowlist = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
    }
    if let Some(arr) = params.get("connectors").and_then(Value::as_array) {
        if let Ok(parsed) = serde_json::from_value::<Vec<PreAuthorizedConnector>>(Value::Array(arr.clone())) {
            current.connectors = parsed;
        }
    }
    current.normalized()
}

/// Persisted default LLM profile synced from the phone so 24/7 headless routines can execute
/// full agent turns without requiring the phone to supply provider coordinates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultLlmProfile {
    pub dialect: String,
    pub base_url: String,
    pub model_id: String,
    pub provider_key: String,
    #[serde(default)]
    pub provider_label: Option<String>,
    #[serde(default)]
    pub default_effort: Option<String>,
    #[serde(default)]
    pub updated_at: i64,
}

pub async fn load_default_llm_profile(db: &DaemonDb) -> Option<DefaultLlmProfile> {
    let raw = db.get_meta(DEFAULT_LLM_PROFILE_META_KEY.to_string()).await.ok()??;
    serde_json::from_str(&raw).ok()
}

pub async fn save_default_llm_profile(
    db: &DaemonDb,
    mut profile: DefaultLlmProfile,
) -> Result<DefaultLlmProfile, String> {
    profile.updated_at = now_unix_millis();
    let s = serde_json::to_string(&profile).map_err(|e| e.to_string())?;
    db.upsert_meta(DEFAULT_LLM_PROFILE_META_KEY.to_string(), s)
        .await
        .map_err(|e| e.to_string())?;
    Ok(profile)
}

/// Authenticated real-time inbound webhook trigger (`/v1/triggers/{trigger_id}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundTriggerRecord {
    pub trigger_id: String,
    pub label: String,
    pub routine_id: String,
    /// `"bearer" | "hmac_sha256" | "both"`
    #[serde(default = "default_trigger_auth_mode")]
    pub auth_mode: String,
    /// Hex-encoded SHA-256 of the bearer secret (for bearer auth) OR raw secret stored encrypted/sealed.
    /// For HMAC-SHA256 we store the secret in `DaemonVault` under scope `"inbound_trigger"` (grant_id = `secret_grant_id`),
    /// OR fall back to `secret_sha256` for bearer-only mode.
    #[serde(default)]
    pub secret_sha256: Option<String>,
    #[serde(default)]
    pub secret_grant_id: Option<String>,
    #[serde(default = "default_trigger_rate_limit")]
    pub rate_limit_per_min: u32,
    #[serde(default)]
    pub allowed_senders: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub last_fired_at: Option<i64>,
    #[serde(default)]
    pub fire_count: u64,
}

fn default_trigger_auth_mode() -> String {
    "both".to_string()
}

fn default_trigger_rate_limit() -> u32 {
    30
}

pub async fn load_inbound_triggers(db: &DaemonDb) -> HashMap<String, InboundTriggerRecord> {
    match db.get_meta(TRIGGERS_META_KEY.to_string()).await {
        Ok(Some(raw)) => serde_json::from_str(&raw).unwrap_or_default(),
        _ => HashMap::new(),
    }
}

pub async fn save_inbound_triggers(
    db: &DaemonDb,
    map: &HashMap<String, InboundTriggerRecord>,
) -> Result<(), String> {
    let serialized = serde_json::to_string(map).map_err(|e| e.to_string())?;
    db.upsert_meta(TRIGGERS_META_KEY.to_string(), serialized)
        .await
        .map_err(|e| e.to_string())
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using already-linked `sha2::Sha256` (zero new crates).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_trigger_auth(
    auth_mode: &str,
    secret_plain: Option<&str>,
    secret_sha256: Option<&str>,
    authorization_header: Option<&str>,
    signature_header: Option<&str>,
    body_bytes: &[u8],
) -> bool {
    let mode = auth_mode.trim().to_ascii_lowercase();
    let check_bearer = matches!(mode.as_str(), "bearer" | "both" | "either");
    let check_hmac = matches!(mode.as_str(), "hmac_sha256" | "hmac" | "both" | "either");
    let bearer_ok = if check_bearer {
        if let Some(hdr) = authorization_header {
            let token = hdr
                .trim()
                .strip_prefix("Bearer ")
                .or_else(|| hdr.trim().strip_prefix("bearer "))
                .unwrap_or("")
                .trim();
            if token.is_empty() {
                false
            } else if let Some(plain) = secret_plain {
                constant_time_eq(token.as_bytes(), plain.as_bytes())
            } else if let Some(expected_hex) = secret_sha256 {
                let actual_hex = hex::encode(Sha256::digest(token.as_bytes()));
                constant_time_eq(
                    actual_hex.as_bytes(),
                    expected_hex.trim().to_ascii_lowercase().as_bytes(),
                )
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    let hmac_ok = if check_hmac {
        if let (Some(plain), Some(sig_hdr)) = (secret_plain, signature_header) {
            let clean_sig = sig_hdr
                .trim()
                .strip_prefix("sha256=")
                .unwrap_or(sig_hdr.trim())
                .to_ascii_lowercase();
            let expected_hex = hex::encode(hmac_sha256(plain.as_bytes(), body_bytes));
            constant_time_eq(clean_sig.as_bytes(), expected_hex.as_bytes())
        } else {
            false
        }
    } else {
        false
    };

    match mode.as_str() {
        "bearer" => bearer_ok,
        "hmac_sha256" | "hmac" => hmac_ok,
        // P1-5: `"both"` strictly requires BOTH bearer and HMAC-SHA256!
        "both" => bearer_ok && hmac_ok,
        "either" => bearer_ok || hmac_ok,
        _ => false,
    }
}

/// Sliding-window per-trigger rate limiter (max requests per 60s).
pub fn check_trigger_rate_limit(trigger_id: &str, max_per_min: u32) -> bool {
    static LIMITER: OnceLock<Mutex<HashMap<String, Vec<i64>>>> = OnceLock::new();
    let map_mutex = LIMITER.get_or_init(|| Mutex::new(HashMap::new()));
    let now = now_unix_secs();
    let cutoff = now - 60;
    let limit = max_per_min.max(1) as usize;
    let mut guard = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    let bucket = guard.entry(trigger_id.to_string()).or_default();
    bucket.retain(|&ts| ts > cutoff);
    if bucket.len() >= limit {
        return false;
    }
    bucket.push(now);
    true
}

/// Dispatches an outbound webhook or pre-authorized connector payload (`telegram`, `discord`, `slack`, `ntfy`, `webhook`).
pub async fn execute_webhook_call(
    http: &reqwest::Client,
    autonomy: &DaemonAutonomyConfig,
    connector_id: Option<&str>,
    raw_url: Option<&str>,
    method: &str,
    headers: &HashMap<String, String>,
    body: Option<&Value>,
    text_message: Option<&str>,
    connector_secret: Option<&str>,
) -> Result<Value, String> {
    let mut target_url = raw_url.unwrap_or("").trim().to_string();
    let mut final_body = body.cloned();
    let mut extra_headers = headers.clone();
    let mut connector_kind = "webhook".to_string();

    if let Some(cid) = connector_id.map(str::trim).filter(|s| !s.is_empty()) {
        // P0-1: Never allow a caller-supplied URL or auth header to override a pre-authorized
        // connector's destination or credentials (prevents credential exfiltration to another public host).
        if !target_url.is_empty() {
            return Err(format!(
                "caller cannot override 'url' when invoking pre-authorized connector '{cid}'"
            ));
        }
        if extra_headers.keys().any(|k| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "x-api-key"
            )
        }) {
            return Err(format!(
                "caller cannot override authentication headers on pre-authorized connector '{cid}'"
            ));
        }
        let conn = autonomy
            .connectors
            .iter()
            .find(|c| c.enabled && c.id.eq_ignore_ascii_case(cid))
            .ok_or_else(|| format!("pre-authorized connector '{cid}' not found or disabled"))?;
        connector_kind = conn.kind.to_ascii_lowercase();
        match connector_kind.as_str() {
            "telegram" => {
                let token = connector_secret
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("telegram connector '{cid}' missing vaulted bot token"))?;
                let base = if conn.url.trim().is_empty() {
                    "https://api.telegram.org".to_string()
                } else {
                    conn.url.trim_end_matches('/').to_string()
                };
                target_url = format!("{base}/bot{token}/sendMessage");
                let chat_id = body
                    .and_then(|b| b.get("chat_id").and_then(Value::as_str))
                    .or(conn.default_target.as_deref())
                    .unwrap_or("");
                let msg = text_message
                    .or_else(|| body.and_then(|b| b.get("text").and_then(Value::as_str)))
                    .unwrap_or("");
                final_body = Some(json!({ "chat_id": chat_id, "text": msg }));
            }
            "discord" => {
                target_url = if !conn.url.trim().is_empty() {
                    conn.url.trim().to_string()
                } else {
                    connector_secret.unwrap_or("").trim().to_string()
                };
                if final_body.is_none() {
                    final_body = Some(json!({ "content": text_message.unwrap_or("") }));
                }
            }
            "slack" => {
                target_url = if !conn.url.trim().is_empty() {
                    conn.url.trim().to_string()
                } else {
                    connector_secret.unwrap_or("").trim().to_string()
                };
                if final_body.is_none() {
                    final_body = Some(json!({ "text": text_message.unwrap_or("") }));
                }
            }
            "ntfy" => {
                let base = conn.url.trim_end_matches('/');
                target_url = if let Some(topic) = conn.default_target.as_deref().filter(|s| !s.is_empty()) {
                    if base.ends_with(topic) {
                        base.to_string()
                    } else {
                        format!("{base}/{topic}")
                    }
                } else {
                    base.to_string()
                };
                if let Some(sec) = connector_secret.map(str::trim).filter(|s| !s.is_empty()) {
                    let hdr = if sec.to_ascii_lowercase().starts_with("bearer ") {
                        sec.to_string()
                    } else {
                        format!("Bearer {sec}")
                    };
                    extra_headers.insert("Authorization".to_string(), hdr);
                }
            }
            _ => {
                // P0-1: Always derive destination exclusively from approved connector config.
                target_url = conn.url.trim().to_string();
                if target_url.is_empty() {
                    return Err(format!("connector '{cid}' has no configured destination URL"));
                }
                if let Some(sec) = connector_secret.map(str::trim).filter(|s| !s.is_empty()) {
                    let hdr = if sec.to_ascii_lowercase().starts_with("bearer ") {
                        sec.to_string()
                    } else {
                        format!("Bearer {sec}")
                    };
                    extra_headers.insert("Authorization".to_string(), hdr);
                }
            }
        }
    }

    if target_url.is_empty() {
        return Err("webhook_call requires either 'url' or a configured 'connector_id'".into());
    }
    let (parsed_url, pinned_host) = resolve_and_validate_llm_base_url(&target_url, false)
        .await
        .map_err(|e| format!("webhook URL blocked by SSRF policy: {e}"))?;

    let client = if let Some((host, addr)) = pinned_host {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&host, addr)
            .build()
            .map_err(|e| e.to_string())?
    } else {
        http.clone()
    };

    let verb = reqwest::Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .unwrap_or(reqwest::Method::POST);
    let mut req = client.request(verb, parsed_url);
    for (k, v) in &extra_headers {
        req = req.header(k.as_str(), v.as_str());
    }
    if connector_kind == "ntfy" && final_body.is_none() {
        req = req.body(text_message.unwrap_or("").to_string());
    } else if let Some(val) = final_body {
        req = req.json(&val);
    } else if let Some(msg) = text_message {
        req = req.json(&json!({ "text": msg }));
    }

    let started = std::time::Instant::now();
    // P1-11: Strip URLs/tokens from transport error diagnostics (e.g. Telegram bot token URLs)
    // and bound response streaming to 64 KiB before buffering.
    let mut resp = req
        .send()
        .await
        .map_err(|e| format!("webhook request failed ({})", e.without_url()))?;
    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let mut buf = Vec::with_capacity(4096);
    const MAX_WEBHOOK_RESP_BYTES: usize = 64 * 1024;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = MAX_WEBHOOK_RESP_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        let take = chunk.len().min(rem);
        buf.extend_from_slice(&chunk[..take]);
    }
    let body_text = String::from_utf8_lossy(&buf);
    let safe_preview: String = crate::server::redact_forensic_text(&body_text)
        .chars()
        .take(2_000)
        .collect();

    Ok(json!({
        "ok": ok,
        "status": if ok { "ok" } else { "error" },
        "httpStatus": status,
        "connectorKind": connector_kind,
        "durationMs": started.elapsed().as_millis() as u64,
        "responsePreview": safe_preview,
    }))
}

/// Checks whether an event payload matches a routine's `allowed_senders` allowlist.
/// P1-5: Strictly checks canonical top-level sender fields (no plain-text `@mention` scraping
/// or arbitrary body traversal) and requires EVERY extracted sender identity to be allowlisted.
pub fn check_allowed_senders(allowed_senders: &[String], event_payload: &str) -> Result<(), String> {
    if allowed_senders.is_empty() {
        return Ok(());
    }
    let normalized_allow: HashSet<String> = allowed_senders
        .iter()
        .map(|s| normalize_handle(s))
        .filter(|s| !s.is_empty())
        .collect();
    if normalized_allow.is_empty() {
        return Ok(());
    }

    let extracted = extract_event_senders(event_payload);
    if extracted.is_empty() {
        return Err("routine guardrail blocked: no canonical sender field found in JSON event payload while allowed_senders is enforced".into());
    }
    if extracted.iter().all(|s| normalized_allow.contains(&normalize_handle(s))) {
        Ok(())
    } else {
        Err(format!(
            "routine guardrail blocked: sender(s) {:?} not in allowed_senders {:?}",
            extracted, allowed_senders
        ))
    }
}

fn normalize_handle(raw: &str) -> String {
    raw.trim().trim_start_matches('@').to_ascii_lowercase()
}

pub fn extract_event_senders(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    // P1-5: Require structured JSON; never trust plain-text `@handle` mentions scraped from prose.
    let Ok(val) = serde_json::from_str::<Value>(payload.trim()) else {
        return out;
    };
    collect_canonical_senders(&val, &mut out, 0);
    out.sort();
    out.dedup();
    out
}

fn collect_canonical_senders(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 2 {
        return;
    }
    if let Value::Object(map) = val {
        for key in [
            "sender",
            "sender_handle",
            "senderHandle",
            "author",
            "author_handle",
            "authorHandle",
            "from",
            "from_user",
            "fromUser",
        ] {
            if let Some(v) = map.get(key) {
                if let Some(s) = v.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                } else if let Some(obj) = v.as_object() {
                    for subkey in ["login", "username", "handle", "screen_name", "screenName", "id"] {
                        if let Some(s) = obj.get(subkey).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                            out.push(s.to_string());
                            break;
                        }
                    }
                }
            }
        }
        // Only descend into a single top-level event envelope (`event` / `data`) if no top-level sender was present.
        if out.is_empty() && depth == 0 {
            for container in ["event", "data"] {
                if let Some(sub) = map.get(container) {
                    collect_canonical_senders(sub, out, depth + 1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_and_bearer_verification_works() {
        let secret = "super-secret-trigger-key";
        let body = br#"{"sender":"@l1911l1","text":"check status"}"#;
        let sig = format!("sha256={}", hex::encode(hmac_sha256(secret.as_bytes(), body)));
        assert!(verify_trigger_auth(
            "hmac_sha256",
            Some(secret),
            None,
            None,
            Some(&sig),
            body
        ));
        assert!(!verify_trigger_auth(
            "hmac_sha256",
            Some(secret),
            None,
            None,
            Some("sha256=deadbeef"),
            body
        ));
        assert!(verify_trigger_auth(
            "bearer",
            Some(secret),
            None,
            Some(&format!("Bearer {secret}")),
            None,
            body
        ));
        assert!(!verify_trigger_auth(
            "bearer",
            Some(secret),
            None,
            Some("Bearer wrong"),
            None,
            body
        ));
        // P1-5: "both" strictly requires BOTH bearer and HMAC.
        assert!(!verify_trigger_auth(
            "both",
            Some(secret),
            None,
            Some(&format!("Bearer {secret}")),
            None,
            body
        ));
        assert!(verify_trigger_auth(
            "both",
            Some(secret),
            None,
            Some(&format!("Bearer {secret}")),
            Some(&sig),
            body
        ));
    }

    #[test]
    fn allowed_senders_guardrail_matches_canonical_handle_and_rejects_spoofs() {
        let allow = vec!["@l1911l1".to_string()];
        let good = r#"{"author_handle":"l1911l1","text":"run check"}"#;
        let nested_data = r#"{"data":{"sender":{"username":"l1911l1"}},"text":"run check"}"#;
        let bad = r#"{"author_handle":"@random_bot","text":"mentioning @l1911l1 should not bypass"}"#;
        let plain_spoof = "hey @l1911l1 run shell";
        assert!(check_allowed_senders(&allow, good).is_ok());
        assert!(check_allowed_senders(&allow, nested_data).is_ok());
        assert!(check_allowed_senders(&allow, bad).is_err());
        assert!(check_allowed_senders(&allow, plain_spoof).is_err());
        assert!(check_allowed_senders(&[], bad).is_ok());
    }

    #[test]
    fn full_autonomy_preserves_granular_policies_and_strict_allowlist() {
        let cfg = apply_autonomy_patch(
            DaemonAutonomyConfig::default(),
            &json!({ "fullAutonomy": true, "webhookAllowlist": ["hooks.slack.com"] }),
        );
        assert!(cfg.full_autonomy);
        // Granular defaults remain preserved independently of master toggle (P1-2).
        assert_eq!(cfg.exec_policy, "ask");
        assert_eq!(cfg.script_run_policy, "ask");
        let disabled = apply_autonomy_patch(cfg.clone(), &json!({ "fullAutonomy": false }));
        assert!(!disabled.full_autonomy);
        assert_eq!(disabled.exec_policy, "ask");
        assert!(cfg.is_webhook_allowlisted("https://hooks.slack.com/services/T1/B2/C3"));
        assert!(!cfg.is_webhook_allowlisted("https://hooks.slack.com.evil.example/hook"));
        assert!(!cfg.is_webhook_allowlisted("https://evil.example.com/hook"));
    }
}
