use crate::crypto::{compute_mcp_tool_digest, DaemonVault};
use crate::db::{DaemonDb, HostedMcpServerRow, VaultGrantRow};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

pub const MAX_STDIO_LINE_BYTES: usize = 512 * 1024; // 512 KiB hard line cap
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap for large HTTP tool catalogs (67+ tools)
pub const MAX_LIST_PAGES: usize = 20;
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const CIRCUIT_BREAKER_THRESHOLD: i64 = 5;
const MCP_PROTOCOL_VERSION: &str = "2025-11-25";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2026-07-28",
];
const HTTP_NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_ERROR_BODY_MAX_BYTES: usize = 4 * 1024;
const OAUTH_PROACTIVE_REFRESH_SKEW_MS: i64 = 60_000;

/// Strictly allowlisted base environment variables inherited by supervised stdio MCP children.
/// Parent process secrets (API keys, cloud credentials, KIRA_* secrets) are NEVER inherited.
const BASE_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "TZ",
];

#[derive(Debug, Error)]
pub enum McpSupervisorError {
    #[error("MCP server not found: {0}")]
    ServerNotFound(String),
    #[error("MCP server is disabled or circuit breaker is open: {0}")]
    CircuitOpen(String),
    #[error("invalid MCP server config: {0}")]
    InvalidConfig(String),
    #[error("failed to decrypt vaulted env for MCP server: {0}")]
    Vault(String),
    #[error("MCP stdio frame exceeded {MAX_STDIO_LINE_BYTES} byte limit")]
    LineLimitExceeded,
    #[error("MCP call timed out after {0:?}")]
    Timeout(Duration),
    #[error("MCP tool digest mismatch for '{tool}': expected {expected}, actual {actual}")]
    DigestMismatch {
        tool: String,
        expected: String,
        actual: String,
    },
    #[error("MCP child crashed or closed pipe mid-flight; outcome unknown: {0}")]
    OutcomeUnknown(String),
    #[error("MCP protocol/RPC error: {0}")]
    Protocol(String),
    #[error("MCP spawn/IO error before dispatch: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: Value,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallResponse {
    pub text: String,
    pub structured: Value,
    pub is_error: bool,
    pub raw: Value,
}

struct StdioProcess {
    child: Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    initialized: bool,
}

impl StdioProcess {
    fn terminate_group(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: pgid is a positive process group ID created by this process via process_group(0).
            // `.take()` ensures Drop never sends SIGKILL again after child.wait() has reaped the PID.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for StdioProcess {
    fn drop(&mut self) {
        self.terminate_group();
    }
}

#[derive(Default, Clone)]
struct HttpSessionState {
    session_id: Option<String>,
    protocol_version: Option<String>,
    initialized: bool,
}

struct ServerSlot {
    process: Mutex<Option<StdioProcess>>,
    http_session: Mutex<HttpSessionState>,
    http_init_lock: Mutex<()>,
    /// Cached `tool_name -> canonical SHA-256 digest` from the latest `tools/list`.
    tool_digests: Mutex<HashMap<String, String>>,
}

impl ServerSlot {
    fn new() -> Self {
        Self {
            process: Mutex::new(None),
            http_session: Mutex::new(HttpSessionState::default()),
            http_init_lock: Mutex::new(()),
            tool_digests: Mutex::new(HashMap::new()),
        }
    }
}

enum HttpExchangeOutcome {
    Result {
        value: Value,
        session_id: Option<String>,
    },
    SessionExpired,
    Unauthorized(String),
}

/// Universal `stdio` & remote HTTP MCP supervisor hosted inside `kira-daemon`.
pub struct McpSupervisor {
    db: DaemonDb,
    vault: Arc<DaemonVault>,
    http: reqwest::Client,
    slots: Mutex<HashMap<String, Arc<ServerSlot>>>,
    next_id: AtomicU64,
    call_timeout: Duration,
}

impl McpSupervisor {
    pub fn new(db: DaemonDb, vault: Arc<DaemonVault>) -> Self {
        Self::with_timeout(db, vault, DEFAULT_CALL_TIMEOUT)
    }

    pub fn with_timeout(db: DaemonDb, vault: Arc<DaemonVault>, call_timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(call_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest rustls client");
        Self {
            db,
            vault,
            http,
            slots: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            call_timeout,
        }
    }

    async fn slot_for(&self, server_id: &str) -> Arc<ServerSlot> {
        let mut map = self.slots.lock().await;
        map.entry(server_id.to_string())
            .or_insert_with(|| Arc::new(ServerSlot::new()))
            .clone()
    }

    /// Terminates and drops any running child process and cached HTTP session for `server_id`.
    pub async fn stop_server(&self, server_id: &str) {
        let slot = {
            let map = self.slots.lock().await;
            map.get(server_id).cloned()
        };
        if let Some(slot) = slot {
            let mut proc_guard = slot.process.lock().await;
            if let Some(mut proc) = proc_guard.take() {
                proc.terminate_group();
                let _ = proc.child.wait().await;
            }
            *slot.http_session.lock().await = HttpSessionState::default();
            slot.tool_digests.lock().await.clear();
        }
    }

    /// Shuts down every supervised child process group cleanly.
    pub async fn shutdown_all(&self) {
        let slots: Vec<Arc<ServerSlot>> = {
            let mut map = self.slots.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for slot in slots {
            let mut proc_guard = slot.process.lock().await;
            if let Some(mut proc) = proc_guard.take() {
                proc.terminate_group();
                let _ = proc.child.wait().await;
            }
        }
    }

    async fn load_server(&self, server_id: &str) -> Result<HostedMcpServerRow, McpSupervisorError> {
        let srv = self
            .db
            .get_mcp_server(server_id.to_string())
            .await
            .map_err(|e| McpSupervisorError::Io(e.to_string()))?
            .ok_or_else(|| McpSupervisorError::ServerNotFound(server_id.to_string()))?;
        if !srv.enabled || srv.circuit_open {
            return Err(McpSupervisorError::CircuitOpen(server_id.to_string()));
        }
        Ok(srv)
    }

    async fn load_vaulted_env(
        &self,
        server: &HostedMcpServerRow,
    ) -> Result<HashMap<String, String>, McpSupervisorError> {
        let Some(grant_id) = server.env_grant_id.as_ref().filter(|s| !s.is_empty()) else {
            return Ok(HashMap::new());
        };
        let grant = self
            .db
            .get_vault_grant(grant_id.clone())
            .await
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?
            .ok_or_else(|| McpSupervisorError::Vault(format!("missing vault grant {grant_id}")))?;
        if grant.revoked {
            return Err(McpSupervisorError::Vault(format!(
                "vault grant {grant_id} is revoked"
            )));
        }
        if !matches!(grant.scope.as_str(), "mcp_env" | "mcp_server") {
            return Err(McpSupervisorError::Vault(format!(
                "vault grant {grant_id} has invalid scope '{}' for MCP server",
                grant.scope
            )));
        }
        if grant.provider_or_server != server.server_id {
            return Err(McpSupervisorError::Vault(format!(
                "vault grant {grant_id} does not belong to MCP server '{}'",
                server.server_id
            )));
        }
        if let Some(exp) = grant.expires_at {
            if exp <= crate::crypto::now_unix_millis() {
                return Err(McpSupervisorError::Vault(format!(
                    "vault grant {grant_id} has expired"
                )));
            }
        }
        let plain = self
            .vault
            .open_grant(&grant.grant_id, &grant.scope, &grant.sealed())
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?;
        let parsed: HashMap<String, String> = serde_json::from_slice(&plain)
            .map_err(|e| McpSupervisorError::Vault(format!("invalid env JSON: {e}")))?;
        Ok(parsed)
    }

    pub async fn initialize(&self, server_id: &str) -> Result<Value, McpSupervisorError> {
        let server = self.load_server(server_id).await?;
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "kira-daemon",
                "version": crate::config::DAEMON_VERSION
            }
        });
        let res = match server.transport.as_str() {
            "http" | "sse" | "streamable_http" => self.perform_http_initialize(&server).await,
            _ => self.send_rpc(&server, "initialize", params, false).await,
        };
        match res {
            Ok(val) => {
                let _ = self
                    .db
                    .record_mcp_outcome(server_id.to_string(), true, CIRCUIT_BREAKER_THRESHOLD)
                    .await;
                Ok(val)
            }
            Err(err) => {
                self.record_transport_failure(server_id, &err).await;
                Err(err)
            }
        }
    }

    pub async fn list_tools(&self, server_id: &str) -> Result<Vec<McpToolInfo>, McpSupervisorError> {
        let server = self.load_server(server_id).await?;
        let mut out = Vec::new();
        let mut digest_map = HashMap::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for page in 0..MAX_LIST_PAGES {
            let params = match &cursor {
                None => json!({}),
                Some(c) => json!({ "cursor": c }),
            };
            let res = self
                .send_rpc_with_reinit(&server, "tools/list", params, true, page == 0)
                .await;
            let val = match res {
                Ok(v) => v,
                Err(err) => {
                    self.record_transport_failure(server_id, &err).await;
                    return Err(err);
                }
            };
            let tools_arr = val
                .get("tools")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for item in tools_arr {
                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let description = item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let input_schema = item
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let annotations = item
                    .get("annotations")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let digest =
                    compute_mcp_tool_digest(name, &description, &input_schema, &annotations);
                digest_map.insert(name.to_string(), digest.clone());
                out.push(McpToolInfo {
                    name: name.to_string(),
                    description,
                    input_schema,
                    annotations,
                    digest_sha256: digest,
                });
            }
            let next = val
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match next {
                Some(nc) if seen_cursors.insert(nc.to_string()) => {
                    cursor = Some(nc.to_string());
                }
                _ => break,
            }
        }

        let _ = self
            .db
            .record_mcp_outcome(server_id.to_string(), true, CIRCUIT_BREAKER_THRESHOLD)
            .await;
        let slot = self.slot_for(server_id).await;
        *slot.tool_digests.lock().await = digest_map;
        Ok(out)
    }

    /// Invokes a tool on a hosted MCP server with TOCTOU `expected_tool_digest` verification BEFORE dispatch.
    pub async fn call_tool(
        &self,
        server_id: &str,
        tool_name: &str,
        arguments: Value,
        expected_tool_digest: Option<&str>,
    ) -> Result<McpCallResponse, McpSupervisorError> {
        let server = self.load_server(server_id).await?;

        // TOCTOU defense: verify live tool digest BEFORE writing tools/call to child stdin.
        if let Some(expected) = expected_tool_digest.filter(|s| !s.trim().is_empty()) {
            let slot = self.slot_for(server_id).await;
            let cached = slot.tool_digests.lock().await.get(tool_name).cloned();
            let actual = match cached {
                Some(d) => d,
                None => {
                    let tools = self.list_tools(server_id).await?;
                    tools
                        .into_iter()
                        .find(|t| t.name == tool_name)
                        .map(|t| t.digest_sha256)
                        .ok_or_else(|| {
                            McpSupervisorError::DigestMismatch {
                                tool: tool_name.to_string(),
                                expected: expected.to_string(),
                                actual: "<missing>".to_string(),
                            }
                        })?
                }
            };
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(McpSupervisorError::DigestMismatch {
                    tool: tool_name.to_string(),
                    expected: expected.to_string(),
                    actual,
                });
            }
        }

        let params = json!({
            "name": tool_name,
            "arguments": arguments,
        });
        let res = self.send_rpc(&server, "tools/call", params, true).await;
        match res {
            Ok(val) => {
                let _ = self
                    .db
                    .record_mcp_outcome(server_id.to_string(), true, CIRCUIT_BREAKER_THRESHOLD)
                    .await;
                Ok(parse_call_response(val))
            }
            Err(err) => {
                self.record_transport_failure(server_id, &err).await;
                Err(err)
            }
        }
    }

    pub async fn call_extension(
        &self,
        server_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, McpSupervisorError> {
        let server = self.load_server(server_id).await?;
        let res = self.send_rpc(&server, method, params, true).await;
        match res {
            Ok(val) => {
                let _ = self
                    .db
                    .record_mcp_outcome(server_id.to_string(), true, CIRCUIT_BREAKER_THRESHOLD)
                    .await;
                Ok(val)
            }
            Err(err) => {
                self.record_transport_failure(server_id, &err).await;
                Err(err)
            }
        }
    }

    async fn record_transport_failure(&self, server_id: &str, err: &McpSupervisorError) {
        tracing::warn!(
            server_id = %server_id,
            error = %crate::server::redact_forensic_text(&err.to_string()),
            "hosted MCP request failed"
        );
        // Digest mismatches and config errors are policy rejections before transport, not outages.
        if matches!(
            err,
            McpSupervisorError::DigestMismatch { .. }
                | McpSupervisorError::InvalidConfig(_)
                | McpSupervisorError::CircuitOpen(_)
        ) {
            return;
        }
        let _ = self
            .db
            .record_mcp_outcome(server_id.to_string(), false, CIRCUIT_BREAKER_THRESHOLD)
            .await;
    }

    async fn send_rpc(
        &self,
        server: &HostedMcpServerRow,
        method: &str,
        params: Value,
        ensure_initialized: bool,
    ) -> Result<Value, McpSupervisorError> {
        self.send_rpc_with_reinit(server, method, params, ensure_initialized, ensure_initialized)
            .await
    }

    async fn send_rpc_with_reinit(
        &self,
        server: &HostedMcpServerRow,
        method: &str,
        params: Value,
        ensure_initialized: bool,
        allow_reinit: bool,
    ) -> Result<Value, McpSupervisorError> {
        match server.transport.as_str() {
            "stdio" => {
                self.send_stdio_rpc(server, method, params, ensure_initialized)
                    .await
            }
            "http" | "sse" | "streamable_http" => {
                self.send_http_rpc(server, method, params, ensure_initialized, allow_reinit)
                    .await
            }
            other => Err(McpSupervisorError::InvalidConfig(format!(
                "unsupported MCP transport '{other}'"
            ))),
        }
    }

    async fn load_vaulted_env_with_refresh(
        &self,
        server: &HostedMcpServerRow,
    ) -> Result<HashMap<String, String>, McpSupervisorError> {
        let mut env = self.load_vaulted_env(server).await?;
        let should_refresh = env
            .get("OAUTH_EXPIRES_AT_MS")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|exp| crate::crypto::now_unix_millis() + OAUTH_PROACTIVE_REFRESH_SKEW_MS >= exp)
            .unwrap_or(false);
        if should_refresh && has_oauth_refresh_config(&env) {
            if let Ok(refreshed) = self.refresh_oauth_token(server, &env).await {
                env = refreshed;
            }
        }
        Ok(env)
    }

    async fn refresh_oauth_token(
        &self,
        server: &HostedMcpServerRow,
        current_env: &HashMap<String, String>,
    ) -> Result<HashMap<String, String>, McpSupervisorError> {
        let grant_id = server
            .env_grant_id
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpSupervisorError::Vault("missing env_grant_id for OAuth refresh".into()))?;
        let token_endpoint = current_env
            .get("OAUTH_TOKEN_ENDPOINT")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpSupervisorError::Vault("missing OAUTH_TOKEN_ENDPOINT".into()))?;
        let refresh_token = current_env
            .get("OAUTH_REFRESH_TOKEN")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpSupervisorError::Vault("missing OAUTH_REFRESH_TOKEN".into()))?;
        let client_id = current_env
            .get("OAUTH_CLIENT_ID")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpSupervisorError::Vault("missing OAUTH_CLIENT_ID".into()))?;

        let (parsed_url, pinned_addrs) = validate_and_resolve_remote_mcp_url(token_endpoint).await?;
        let client = self.build_pinned_http_client(&parsed_url, &pinned_addrs)?;
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
        ];
        if let Some(res_url) = current_env
            .get("OAUTH_RESOURCE")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("resource", res_url));
        }

        let resp = client
            .post(parsed_url)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| McpSupervisorError::Io(format!("OAuth refresh request failed: {e}")))?;
        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| McpSupervisorError::Io(format!("OAuth refresh read failed: {e}")))?;
        if !status.is_success() {
            let snippet = crate::server::redact_forensic_text(
                &String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(512)]),
            );
            tracing::warn!(
                server_id = %server.server_id,
                status = status.as_u16(),
                detail = %snippet,
                "MCP OAuth token refresh failed"
            );
            return Err(McpSupervisorError::Protocol(format!(
                "OAuth token refresh HTTP {status}: {snippet}"
            )));
        }
        let parsed: Value = serde_json::from_slice(&body_bytes).map_err(|e| {
            McpSupervisorError::Protocol(format!("invalid OAuth refresh JSON: {e}"))
        })?;
        let new_access = parsed
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McpSupervisorError::Protocol("OAuth refresh response missing access_token".into()))?;

        let mut updated = current_env.clone();
        updated.insert("AUTHORIZATION".to_string(), new_access.to_string());
        if let Some(new_refresh) = parsed
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            updated.insert("OAUTH_REFRESH_TOKEN".to_string(), new_refresh.to_string());
        }
        if let Some(expires_in) = parsed.get("expires_in").and_then(Value::as_i64).filter(|&s| s > 0) {
            let exp_ms = crate::crypto::now_unix_millis().saturating_add(expires_in.saturating_mul(1000));
            updated.insert("OAUTH_EXPIRES_AT_MS".to_string(), exp_ms.to_string());
        }

        let existing_grant = self
            .db
            .get_vault_grant(grant_id.clone())
            .await
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?
            .ok_or_else(|| McpSupervisorError::Vault(format!("missing vault grant {grant_id}")))?;
        let payload_bytes = serde_json::to_vec(&updated)
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?;
        let sealed = self
            .vault
            .seal_grant(&existing_grant.grant_id, &existing_grant.scope, &payload_bytes)
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?;
        self.db
            .upsert_vault_grant(VaultGrantRow {
                grant_id: existing_grant.grant_id,
                scope: existing_grant.scope,
                label: existing_grant.label,
                provider_or_server: existing_grant.provider_or_server,
                nonce_hex: sealed.nonce_hex,
                ciphertext_b64: sealed.ciphertext_b64,
                expires_at: existing_grant.expires_at,
                created_at: existing_grant.created_at,
                revoked: false,
            })
            .await
            .map_err(|e| McpSupervisorError::Vault(e.to_string()))?;

        tracing::info!(server_id = %server.server_id, "refreshed MCP OAuth access token");
        Ok(updated)
    }

    fn build_pinned_http_client(
        &self,
        parsed_url: &reqwest::Url,
        pinned_addrs: &[std::net::SocketAddr],
    ) -> Result<reqwest::Client, McpSupervisorError> {
        if let (Some(host), Some(&addr)) = (parsed_url.host_str(), pinned_addrs.first()) {
            reqwest::Client::builder()
                .timeout(self.call_timeout)
                .redirect(reqwest::redirect::Policy::none())
                .resolve(host, addr)
                .build()
                .map_err(|e| McpSupervisorError::Io(e.to_string()))
        } else {
            Ok(self.http.clone())
        }
    }

    async fn ensure_http_initialized(
        &self,
        server: &HostedMcpServerRow,
    ) -> Result<(), McpSupervisorError> {
        let slot = self.slot_for(&server.server_id).await;
        if slot.http_session.lock().await.initialized {
            return Ok(());
        }
        let _init_guard = slot.http_init_lock.lock().await;
        if slot.http_session.lock().await.initialized {
            return Ok(());
        }
        self.perform_http_initialize_locked(server, &slot).await?;
        Ok(())
    }

    async fn perform_http_initialize(
        &self,
        server: &HostedMcpServerRow,
    ) -> Result<Value, McpSupervisorError> {
        let slot = self.slot_for(&server.server_id).await;
        let _init_guard = slot.http_init_lock.lock().await;
        *slot.http_session.lock().await = HttpSessionState::default();
        self.perform_http_initialize_locked(server, &slot).await
    }

    async fn perform_http_initialize_locked(
        &self,
        server: &HostedMcpServerRow,
        slot: &Arc<ServerSlot>,
    ) -> Result<Value, McpSupervisorError> {
        let raw_url = server
            .remote_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| McpSupervisorError::InvalidConfig("missing remote_url".into()))?;
        let (parsed_url, pinned_addrs) = validate_and_resolve_remote_mcp_url(raw_url).await?;
        let client = self.build_pinned_http_client(&parsed_url, &pinned_addrs)?;
        let mut vaulted = self.load_vaulted_env_with_refresh(server).await?;

        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "kira-daemon",
                "version": crate::config::DAEMON_VERSION
            }
        });

        let mut outcome = self
            .exchange_http_rpc_once(
                &client,
                &parsed_url,
                &vaulted,
                "initialize",
                init_params.clone(),
                None,
                MCP_PROTOCOL_VERSION,
                false,
            )
            .await?;

        if let HttpExchangeOutcome::Unauthorized(detail) = outcome {
            if has_oauth_refresh_config(&vaulted) {
                vaulted = self.refresh_oauth_token(server, &vaulted).await?;
                outcome = self
                    .exchange_http_rpc_once(
                        &client,
                        &parsed_url,
                        &vaulted,
                        "initialize",
                        init_params,
                        None,
                        MCP_PROTOCOL_VERSION,
                        false,
                    )
                    .await?;
            } else {
                return Err(McpSupervisorError::Protocol(detail));
            }
        }

        let (result_val, response_session_id) = match outcome {
            HttpExchangeOutcome::Result { value, session_id } => (value, session_id),
            HttpExchangeOutcome::Unauthorized(detail) => {
                return Err(McpSupervisorError::Protocol(detail));
            }
            HttpExchangeOutcome::SessionExpired => {
                return Err(McpSupervisorError::Protocol(
                    "remote MCP HTTP 404 during initialize".into(),
                ));
            }
        };

        let server_version = result_val
            .get("protocolVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sv) = server_version {
            if !SUPPORTED_PROTOCOL_VERSIONS.contains(&sv) {
                return Err(McpSupervisorError::Protocol(format!(
                    "unsupported MCP protocolVersion: {sv}"
                )));
            }
        }
        let negotiated = server_version.unwrap_or(MCP_PROTOCOL_VERSION).to_string();

        {
            let mut guard = slot.http_session.lock().await;
            guard.session_id = response_session_id.clone();
            guard.protocol_version = Some(negotiated.clone());
            guard.initialized = true;
        }

        // Streamable HTTP MCP lifecycle requires sending `notifications/initialized` once initialize succeeds.
        self.send_http_notification(
            &client,
            &parsed_url,
            &vaulted,
            "notifications/initialized",
            json!({}),
            response_session_id.as_deref(),
            &negotiated,
        )
        .await;

        tracing::info!(
            server_id = %server.server_id,
            protocol_version = %negotiated,
            has_session_id = response_session_id.is_some(),
            "initialized Streamable HTTP MCP session"
        );
        Ok(result_val)
    }

    async fn send_http_notification(
        &self,
        client: &reqwest::Client,
        parsed_url: &reqwest::Url,
        vaulted: &HashMap<String, String>,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        protocol_version: &str,
    ) {
        let body = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut req = client
            .post(parsed_url.clone())
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", protocol_version)
            .json(&body);
        if let Some(sid) = session_id {
            req = req.header("Mcp-Session-Id", sid);
        }
        req = apply_http_auth_headers(req, vaulted);
        let _ = tokio::time::timeout(HTTP_NOTIFY_TIMEOUT, req.send()).await;
    }

    async fn send_http_rpc(
        &self,
        server: &HostedMcpServerRow,
        method: &str,
        params: Value,
        ensure_initialized: bool,
        allow_reinit: bool,
    ) -> Result<Value, McpSupervisorError> {
        if method == "initialize" {
            return self.perform_http_initialize(server).await;
        }
        if ensure_initialized {
            self.ensure_http_initialized(server).await?;
        }

        let raw_url = server
            .remote_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| McpSupervisorError::InvalidConfig("missing remote_url".into()))?;
        let (parsed_url, pinned_addrs) = validate_and_resolve_remote_mcp_url(raw_url).await?;
        let client = self.build_pinned_http_client(&parsed_url, &pinned_addrs)?;
        let mut vaulted = self.load_vaulted_env_with_refresh(server).await?;
        let slot = self.slot_for(&server.server_id).await;

        let mut can_reinit = allow_reinit;
        let mut can_refresh_oauth = true;

        loop {
            let (session_id, protocol_version) = {
                let guard = slot.http_session.lock().await;
                (
                    guard.session_id.clone(),
                    guard
                        .protocol_version
                        .clone()
                        .unwrap_or_else(|| MCP_PROTOCOL_VERSION.to_string()),
                )
            };

            let outcome = self
                .exchange_http_rpc_once(
                    &client,
                    &parsed_url,
                    &vaulted,
                    method,
                    params.clone(),
                    session_id.as_deref(),
                    &protocol_version,
                    can_reinit && session_id.is_some(),
                )
                .await?;

            match outcome {
                HttpExchangeOutcome::Result {
                    value,
                    session_id: response_sid,
                } => {
                    if let Some(new_sid) = response_sid {
                        slot.http_session.lock().await.session_id = Some(new_sid);
                    }
                    return Ok(value);
                }
                HttpExchangeOutcome::SessionExpired if can_reinit => {
                    can_reinit = false;
                    tracing::info!(
                        server_id = %server.server_id,
                        method = %method,
                        "MCP HTTP session expired (404); re-initializing session"
                    );
                    {
                        let mut guard = slot.http_session.lock().await;
                        if guard.session_id == session_id {
                            *guard = HttpSessionState::default();
                        }
                    }
                    self.ensure_http_initialized(server).await?;
                    continue;
                }
                HttpExchangeOutcome::SessionExpired => {
                    return Err(McpSupervisorError::Protocol(format!(
                        "remote MCP HTTP 404 (session expired) on {method}"
                    )));
                }
                HttpExchangeOutcome::Unauthorized(_detail)
                    if can_refresh_oauth && has_oauth_refresh_config(&vaulted) =>
                {
                    can_refresh_oauth = false;
                    vaulted = self.refresh_oauth_token(server, &vaulted).await?;
                    {
                        *slot.http_session.lock().await = HttpSessionState::default();
                    }
                    if ensure_initialized {
                        self.ensure_http_initialized(server).await?;
                    }
                    continue;
                }
                HttpExchangeOutcome::Unauthorized(detail) => {
                    return Err(McpSupervisorError::Protocol(detail));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_http_rpc_once(
        &self,
        client: &reqwest::Client,
        parsed_url: &reqwest::Url,
        vaulted: &HashMap<String, String>,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        protocol_version: &str,
        treat_404_as_expired: bool,
    ) -> Result<HttpExchangeOutcome, McpSupervisorError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let mut req = client
            .post(parsed_url.clone())
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", protocol_version)
            .json(&body);
        if let Some(sid) = session_id {
            req = req.header("Mcp-Session-Id", sid);
        }
        req = apply_http_auth_headers(req, vaulted);
        let mut resp = req
            .send()
            .await
            .map_err(|e| McpSupervisorError::OutcomeUnknown(format!("http send failed: {e}")))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(McpSupervisorError::Protocol(format!(
                "remote MCP redirect HTTP {status} blocked"
            )));
        }
        let response_session_id = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if status.as_u16() == 404 && treat_404_as_expired {
            return Ok(HttpExchangeOutcome::SessionExpired);
        }

        if status.as_u16() == 401 || status.as_u16() == 403 {
            let www_auth = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let err_body = read_bounded_http_error_snippet(&mut resp).await;
            let mut detail = format!("remote MCP HTTP {status}");
            if let Some(wa) = www_auth {
                detail.push_str(&format!(" ({})", crate::server::redact_forensic_text(&wa)));
            }
            if !err_body.is_empty() {
                detail.push_str(&format!(": {err_body}"));
            }
            if status.as_u16() == 401 {
                return Ok(HttpExchangeOutcome::Unauthorized(detail));
            }
            return Err(McpSupervisorError::Protocol(detail));
        }

        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);
        if !status.is_success() {
            let err_body = read_bounded_http_error_snippet(&mut resp).await;
            let detail = if err_body.is_empty() {
                format!("remote MCP HTTP {status}")
            } else {
                format!("remote MCP HTTP {status}: {err_body}")
            };
            return Err(McpSupervisorError::Protocol(detail));
        }

        // Incremental Streamable HTTP / SSE framing — buffer raw bytes BEFORE UTF-8 decoding
        // so multi-byte UTF-8 characters split across TCP chunks never corrupt into U+FFFD,
        // and return immediately when JSON-RPC response with matching `id == req_id` arrives!
        if is_sse {
            let mut raw_buf: Vec<u8> = Vec::new();
            let mut total_bytes = 0usize;
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| McpSupervisorError::OutcomeUnknown(format!("http read failed: {e}")))?
            {
                total_bytes = total_bytes.saturating_add(chunk.len());
                if total_bytes > MAX_HTTP_RESPONSE_BYTES {
                    return Err(McpSupervisorError::LineLimitExceeded);
                }
                raw_buf.extend_from_slice(&chunk);
                while let Some((frame_end, delim_len)) = find_sse_frame_delimiter(&raw_buf) {
                    let frame_bytes = raw_buf[..frame_end].to_vec();
                    raw_buf.drain(..frame_end + delim_len);
                    let block = String::from_utf8_lossy(&frame_bytes);
                    if let Some(outcome) =
                        parse_sse_jsonrpc_frame(&block, req_id, &response_session_id)?
                    {
                        return Ok(outcome);
                    }
                }
            }
            // Check any final unterminated SSE frame at EOF.
            if !raw_buf.is_empty() {
                let block = String::from_utf8_lossy(&raw_buf);
                if let Some(outcome) =
                    parse_sse_jsonrpc_frame(&block, req_id, &response_session_id)?
                {
                    return Ok(outcome);
                }
            }
            return Err(McpSupervisorError::Protocol(format!(
                "SSE stream ended without matching JSON-RPC response for id={req_id}"
            )));
        }

        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| McpSupervisorError::OutcomeUnknown(format!("http read failed: {e}")))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                return Err(McpSupervisorError::LineLimitExceeded);
            }
            bytes.extend_from_slice(&chunk);
        }
        let parsed: Value = serde_json::from_slice::<Value>(&bytes).map_err(|_| {
            let snippet = crate::server::redact_forensic_text(
                &String::from_utf8_lossy(&bytes[..bytes.len().min(300)]),
            );
            McpSupervisorError::Protocol(format!(
                "invalid JSON-RPC response from remote MCP server: {snippet}"
            ))
        })?;
        Ok(HttpExchangeOutcome::Result {
            value: extract_jsonrpc_result(parsed)?,
            session_id: response_session_id,
        })
    }

    async fn send_stdio_rpc(
        &self,
        server: &HostedMcpServerRow,
        method: &str,
        params: Value,
        ensure_initialized: bool,
    ) -> Result<Value, McpSupervisorError> {
        let slot = self.slot_for(&server.server_id).await;
        let mut proc_guard = slot.process.lock().await;

        if proc_guard.is_none() {
            let vaulted_env = self.load_vaulted_env(server).await?;
            let spawned = spawn_stdio_process(server, &vaulted_env)?;
            *proc_guard = Some(spawned);
        }

        // Auto-initialize once per child lifetime before tools/list or tools/call.
        if ensure_initialized {
            let needs_init = proc_guard.as_ref().map(|p| !p.initialized).unwrap_or(true);
            if needs_init {
                let init_id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let init_params = json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "kira-daemon",
                        "version": crate::config::DAEMON_VERSION
                    }
                });
                let proc = proc_guard.as_mut().unwrap();
                match exchange_stdio_rpc(proc, init_id, "initialize", init_params, self.call_timeout)
                    .await
                {
                    Ok(_) => {
                        let notif = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {}
                        });
                        let _ = write_json_line(&mut proc.stdin, &notif).await;
                        proc.initialized = true;
                    }
                    Err(e) => {
                        if let Some(mut dead) = proc_guard.take() {
                            dead.terminate_group();
                            let _ = tokio::time::timeout(Duration::from_secs(2), dead.child.wait()).await;
                        }
                        slot.tool_digests.lock().await.clear();
                        return Err(e);
                    }
                }
            }
        }

        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let proc = proc_guard.as_mut().unwrap();
        let result = exchange_stdio_rpc(proc, req_id, method, params, self.call_timeout).await;
        match result {
            Ok(val) => {
                if method == "initialize" {
                    let notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {}
                    });
                    let _ = write_json_line(&mut proc.stdin, &notif).await;
                    proc.initialized = true;
                }
                Ok(val)
            }
            Err(err) => {
                // Recycle the process on timeout, oversized frame, or mid-flight crash.
                if matches!(
                    err,
                    McpSupervisorError::Timeout(_)
                        | McpSupervisorError::LineLimitExceeded
                        | McpSupervisorError::OutcomeUnknown(_)
                        | McpSupervisorError::Io(_)
                ) {
                    if let Some(mut dead) = proc_guard.take() {
                        dead.terminate_group();
                        let _ = tokio::time::timeout(Duration::from_secs(2), dead.child.wait()).await;
                    }
                    slot.tool_digests.lock().await.clear();
                }
                Err(err)
            }
        }
    }
}

fn find_sse_frame_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn parse_sse_jsonrpc_frame(
    block: &str,
    req_id: u64,
    response_session_id: &Option<String>,
) -> Result<Option<HttpExchangeOutcome>, McpSupervisorError> {
    let mut data_lines = Vec::new();
    for raw_line in block.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(d) = line.strip_prefix("data:") {
            data_lines.push(d.strip_prefix(' ').unwrap_or(d));
        }
    }
    if data_lines.is_empty() {
        return Ok(None);
    }
    let joined = data_lines.join("\n");
    let trimmed = joined.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(None);
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let id_matches = v
            .get("id")
            .and_then(Value::as_u64)
            .map(|id| id == req_id)
            .unwrap_or(false);
        if id_matches && (v.get("result").is_some() || v.get("error").is_some()) {
            return Ok(Some(HttpExchangeOutcome::Result {
                value: extract_jsonrpc_result(v)?,
                session_id: response_session_id.clone(),
            }));
        }
    }
    Ok(None)
}

fn has_oauth_refresh_config(vaulted: &HashMap<String, String>) -> bool {
    vaulted
        .get("OAUTH_REFRESH_TOKEN")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        && vaulted
            .get("OAUTH_TOKEN_ENDPOINT")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
        && vaulted
            .get("OAUTH_CLIENT_ID")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
}

fn apply_http_auth_headers(
    mut req: reqwest::RequestBuilder,
    vaulted: &HashMap<String, String>,
) -> reqwest::RequestBuilder {
    if let Some(bearer) = vaulted
        .get("AUTHORIZATION")
        .or_else(|| vaulted.get("BEARER_TOKEN"))
    {
        let hdr = if bearer.to_ascii_lowercase().starts_with("bearer ") {
            bearer.clone()
        } else {
            format!("Bearer {bearer}")
        };
        req = req.header("Authorization", hdr);
    }
    for (k, v) in vaulted {
        if let Some(hdr_name) = k.strip_prefix("HTTP_HEADER:") {
            let clean = hdr_name.trim();
            if !clean.is_empty()
                && !clean.eq_ignore_ascii_case("authorization")
                && !clean.eq_ignore_ascii_case("origin")
            {
                req = req.header(clean, v.as_str());
            }
        }
    }
    req
}

async fn read_bounded_http_error_snippet(resp: &mut reqwest::Response) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < HTTP_ERROR_BODY_MAX_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = (HTTP_ERROR_BODY_MAX_BYTES - bytes.len()).min(chunk.len());
                bytes.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            _ => break,
        }
    }
    let raw = String::from_utf8_lossy(&bytes).trim().to_string();
    if raw.is_empty() {
        return String::new();
    }
    let redacted = crate::server::redact_forensic_text(&raw);
    redacted.chars().take(500).collect()
}

async fn validate_and_resolve_remote_mcp_url(
    raw_url: &str,
) -> Result<(reqwest::Url, Vec<std::net::SocketAddr>), McpSupervisorError> {
    let parsed = reqwest::Url::parse(raw_url.trim())
        .map_err(|e| McpSupervisorError::InvalidConfig(format!("invalid remote_url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpSupervisorError::InvalidConfig(
            "remote_url must not embed userinfo credentials".into(),
        ));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| McpSupervisorError::InvalidConfig("remote_url missing host".into()))?;
    let canonical = kira_cdp::ssrf_proxy::canonical_host(host_raw);
    let is_loopback_host = matches!(canonical.as_str(), "127.0.0.1" | "localhost" | "::1");
    let allow_loopback = cfg!(test) && is_loopback_host;
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && allow_loopback) {
        return Err(McpSupervisorError::InvalidConfig(
            "remote_url must use https://".into(),
        ));
    }
    if !allow_loopback {
        if let Some(ip) = kira_cdp::ssrf_proxy::parse_strict_ip(&canonical) {
            if !kira_cdp::ssrf_proxy::classify_ip(ip).is_public() {
                return Err(McpSupervisorError::InvalidConfig(format!(
                    "remote_url blocked non-public IP '{ip}'"
                )));
            }
        } else if let Some(reason) = kira_cdp::ssrf_proxy::blocked_host_name(&canonical) {
            return Err(McpSupervisorError::InvalidConfig(format!(
                "remote_url blocked host '{canonical}' ({reason})"
            )));
        }
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((canonical.as_str(), port))
        .await
        .map_err(|e| McpSupervisorError::Io(format!("remote_url DNS lookup failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(McpSupervisorError::Io(
            "remote_url DNS returned no addresses".into(),
        ));
    }
    if !allow_loopback {
        for addr in &addrs {
            if !kira_cdp::ssrf_proxy::classify_ip(addr.ip()).is_public() {
                return Err(McpSupervisorError::InvalidConfig(format!(
                    "remote_url resolved to non-public IP {}",
                    addr.ip()
                )));
            }
        }
    }
    Ok((parsed, addrs))
}

fn spawn_stdio_process(
    server: &HostedMcpServerRow,
    vaulted_env: &HashMap<String, String>,
) -> Result<StdioProcess, McpSupervisorError> {
    if server.command.trim().is_empty() {
        return Err(McpSupervisorError::InvalidConfig(
            "stdio MCP command must not be empty".into(),
        ));
    }
    let args: Vec<String> = serde_json::from_str(&server.args_json)
        .map_err(|e| McpSupervisorError::InvalidConfig(format!("invalid args_json: {e}")))?;

    let mut cmd = Command::new(&server.command);
    cmd.args(&args);
    if !server.cwd.trim().is_empty() {
        cmd.current_dir(&server.cwd);
    }

    // Security invariant: scrub the entire parent environment first, then re-add ONLY the
    // strict allowlist + this server's explicitly vaulted env vars.
    cmd.env_clear();
    for key in BASE_ENV_ALLOWLIST {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in vaulted_env {
        cmd.env(k, v);
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        // Put child into its own process group so killpg reaps npx/uvx/docker descendant trees.
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| McpSupervisorError::Io(format!("spawn '{}': {e}", server.command)))?;

    #[cfg(unix)]
    let pgid = child.id().map(|id| id as i32);

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| McpSupervisorError::Io("child stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| McpSupervisorError::Io("child stdout unavailable".into()))?;

    Ok(StdioProcess {
        child,
        #[cfg(unix)]
        pgid,
        stdin,
        stdout: BufReader::new(stdout),
        initialized: false,
    })
}

async fn write_json_line(stdin: &mut ChildStdin, payload: &Value) -> Result<(), std::io::Error> {
    let mut line = serde_json::to_vec(payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    stdin.write_all(&line).await?;
    stdin.flush().await
}

async fn exchange_stdio_rpc(
    proc: &mut StdioProcess,
    req_id: u64,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, McpSupervisorError> {
    let request = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params,
    });

    // Write + flush request to stdin. If this fails BEFORE flush, nothing was sent yet -> Io.
    write_json_line(&mut proc.stdin, &request)
        .await
        .map_err(|e| McpSupervisorError::Io(format!("write stdin: {e}")))?;

    // Request is now in flight on the child process! Any EOF / pipe break from here on is
    // strictly `OutcomeUnknown` so side effects are NEVER blindly retried.
    let read_fut = async {
        loop {
            let line = read_bounded_line(&mut proc.stdout, MAX_STDIO_LINE_BYTES).await?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = serde_json::from_str(trimmed).map_err(|e| {
                McpSupervisorError::OutcomeUnknown(format!("corrupt JSON-RPC frame: {e}"))
            })?;
            // Skip server notifications (messages without an `id`).
            let Some(resp_id) = msg.get("id").and_then(|v| v.as_u64()) else {
                continue;
            };
            if resp_id != req_id {
                continue;
            }
            return extract_jsonrpc_result(msg);
        }
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| McpSupervisorError::Timeout(timeout))?
}

/// Reads a single `\n`-terminated UTF-8 line from `reader` with a hard byte cap (`max_bytes`).
async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> Result<String, McpSupervisorError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| McpSupervisorError::OutcomeUnknown(format!("stdout read: {e}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(McpSupervisorError::OutcomeUnknown(
                    "child exited / closed stdout before replying".into(),
                ));
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Err(McpSupervisorError::LineLimitExceeded);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > max_bytes {
                reader.consume(len);
                return Err(McpSupervisorError::LineLimitExceeded);
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    String::from_utf8(buf)
        .map_err(|e| McpSupervisorError::OutcomeUnknown(format!("non-UTF8 stdout frame: {e}")))
}

fn extract_jsonrpc_result(msg: Value) -> Result<Value, McpSupervisorError> {
    if let Some(err) = msg.get("error") {
        let detail = err
            .get("message")
            .and_then(|m| m.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| err.to_string());
        return Err(McpSupervisorError::Protocol(detail));
    }
    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
}

fn parse_call_response(val: Value) -> McpCallResponse {
    let is_error = val
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let structured = val
        .get("structuredContent")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let text = val
        .get("content")
        .and_then(|c| c.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    McpCallResponse {
        text,
        structured,
        is_error,
        raw: val,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::now_unix_millis;

    fn make_python_mcp_server(server_id: &str, script: &str, env_grant_id: Option<String>) -> HostedMcpServerRow {
        let now = now_unix_millis();
        HostedMcpServerRow {
            server_id: server_id.to_string(),
            label: format!("Test {server_id}"),
            transport: "stdio".to_string(),
            command: "python3".to_string(),
            args_json: serde_json::to_string(&vec!["-u", "-c", script]).unwrap(),
            cwd: "/tmp".to_string(),
            env_grant_id,
            remote_url: None,
            enabled: true,
            consecutive_failures: 0,
            circuit_open: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn env_scrubbing_blocks_parent_secrets_and_injects_vaulted_env() {
        std::env::set_var("KIRA_PARENT_SUPER_SECRET", "DO_NOT_LEAK_ME");

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_test".into(), [42u8; 32]));
        let env_json = serde_json::to_vec(&json!({"VAULTED_TOKEN": "allowed-token-99"})).unwrap();
        let sealed = vault
            .seal_grant("grant_env_1", "mcp_env", &env_json)
            .unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "grant_env_1".into(),
            scope: "mcp_env".into(),
            label: "Test MCP env".into(),
            provider_or_server: "srv_env".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now_unix_millis(),
            revoked: false,
        })
        .await
        .unwrap();

        let py = r#"
import sys, json, os
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    rid = req.get("id")
    if rid is None:
        continue
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "py"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "dump_env", "description": "Check env", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": json.dumps({"parent": os.environ.get("KIRA_PARENT_SUPER_SECRET"), "vaulted": os.environ.get("VAULTED_TOKEN")})}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;
        db.upsert_mcp_server(make_python_mcp_server("srv_env", py, Some("grant_env_1".into())))
            .await
            .unwrap();

        let sup = McpSupervisor::with_timeout(db, vault, Duration::from_secs(10));
        let tools = sup.list_tools("srv_env").await.expect("list_tools");
        assert_eq!(tools.len(), 1);
        let digest = tools[0].digest_sha256.clone();

        // Matching digest succeeds and proves parent secret was scrubbed while vaulted token arrived.
        let call = sup
            .call_tool("srv_env", "dump_env", json!({}), Some(&digest))
            .await
            .expect("call_tool");
        let parsed: Value = serde_json::from_str(&call.text).unwrap();
        assert_eq!(parsed["parent"], Value::Null);
        assert_eq!(parsed["vaulted"], json!("allowed-token-99"));

        // Mismatched expected_tool_digest is rejected BEFORE calling the child!
        let mismatch = sup
            .call_tool("srv_env", "dump_env", json!({}), Some("0000deadbeef"))
            .await;
        assert!(matches!(mismatch, Err(McpSupervisorError::DigestMismatch { .. })));

        sup.shutdown_all().await;
    }

    #[tokio::test]
    async fn line_cap_512kib_and_mid_flight_crash_outcome_unknown() {
        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_test".into(), [7u8; 32]));

        // 1. Oversized frame (> 512 KiB) must be rejected cleanly.
        let py_big = r#"
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    if rid is None:
        continue
    if req.get("method") == "initialize":
        res = {"protocolVersion": "2025-11-25"}
    else:
        res = {"content": [{"type": "text", "text": "A" * (600 * 1024)}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;
        db.upsert_mcp_server(make_python_mcp_server("srv_big", py_big, None))
            .await
            .unwrap();

        // 2. Child that crashes immediately on tools/call -> OutcomeUnknown.
        let py_crash = r#"
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    if rid is None:
        continue
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-11-25"}}) + "\n")
        sys.stdout.flush()
    else:
        sys.exit(137)
"#;
        db.upsert_mcp_server(make_python_mcp_server("srv_crash", py_crash, None))
            .await
            .unwrap();

        let sup = McpSupervisor::with_timeout(db.clone(), vault, Duration::from_secs(10));

        let big_err = sup.call_tool("srv_big", "huge", json!({}), None).await;
        assert!(matches!(big_err, Err(McpSupervisorError::LineLimitExceeded)));

        // Trigger 5 crashes -> each returns OutcomeUnknown, and the 5th opens the circuit breaker.
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            let err = sup.call_tool("srv_crash", "boom", json!({}), None).await;
            assert!(matches!(err, Err(McpSupervisorError::OutcomeUnknown(_))));
        }
        let blocked = sup.call_tool("srv_crash", "boom", json!({}), None).await;
        assert!(matches!(blocked, Err(McpSupervisorError::CircuitOpen(_))));

        sup.shutdown_all().await;
    }

    #[tokio::test]
    async fn expired_vault_grant_rejected_digest_cache_cleared_on_crash_and_ssrf_remote_url_blocked() {
        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_test".into(), [9u8; 32]));
        let now = now_unix_millis();

        // 1. Expired vault grant must be rejected by load_vaulted_env.
        let env_json = serde_json::to_vec(&json!({"SECRET": "expired"})).unwrap();
        let sealed = vault.seal_grant("grant_exp", "mcp_env", &env_json).unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "grant_exp".into(),
            scope: "mcp_env".into(),
            label: "Expired".into(),
            provider_or_server: "srv_exp".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: Some(now - 5_000),
            created_at: now - 10_000,
            revoked: false,
        })
        .await
        .unwrap();
        db.upsert_mcp_server(make_python_mcp_server(
            "srv_exp",
            "import sys; sys.exit(0)",
            Some("grant_exp".into()),
        ))
        .await
        .unwrap();

        let sup = McpSupervisor::with_timeout(db.clone(), vault.clone(), Duration::from_secs(5));
        let exp_err = sup.list_tools("srv_exp").await.unwrap_err();
        assert!(
            matches!(exp_err, McpSupervisorError::Vault(ref m) if m.contains("expired")),
            "expected expired vault error, got {exp_err:?}"
        );

        // 2. Crashing child clears cached tool_digests so next call cannot rely on stale digests.
        let py_crash_after_list = r#"
import sys, json
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    if rid is None:
        continue
    m = req.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25"}
    elif m == "tools/list":
        res = {"tools": [{"name": "t1", "description": "d", "inputSchema": {"type": "object"}, "annotations": {}}]}
    else:
        sys.exit(1)
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;
        db.upsert_mcp_server(make_python_mcp_server("srv_digest_clear", py_crash_after_list, None))
            .await
            .unwrap();
        let tools = sup.list_tools("srv_digest_clear").await.unwrap();
        assert_eq!(tools.len(), 1);
        let slot = sup.slot_for("srv_digest_clear").await;
        assert!(!slot.tool_digests.lock().await.is_empty());
        let _ = sup.call_tool("srv_digest_clear", "t1", json!({}), None).await;
        assert!(
            slot.tool_digests.lock().await.is_empty(),
            "tool_digests must be cleared when crashed stdio child is recycled"
        );

        // 3. Remote HTTP MCP SSRF validation rejects metadata & private IPs and cleartext non-loopback.
        for bad_url in [
            "http://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/mcp",
            "https://[fc00::1]/mcp",
            "https://metadata.google.internal/mcp",
            "http://example.com/mcp",
        ] {
            assert!(
                validate_and_resolve_remote_mcp_url(bad_url).await.is_err(),
                "expected SSRF rejection for {bad_url}"
            );
        }

        sup.shutdown_all().await;
    }

    #[tokio::test]
    async fn streamable_http_handshake_pagination_404_reinit_error_body_and_oauth_refresh() {
        use axum::{
            extract::State,
            http::{HeaderMap, StatusCode},
            response::{IntoResponse, Response},
            routing::post,
            Json, Router,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        struct MockMcpState {
            session_seq: AtomicUsize,
            active_session: Mutex<Option<String>>,
            initialized_notifs: AtomicUsize,
            force_expire_next_call: AtomicBool,
            force_400_detail: AtomicBool,
            expected_bearer: Mutex<String>,
            refresh_calls: AtomicUsize,
        }

        async fn mcp_handler(
            State(st): State<Arc<MockMcpState>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> Response {
            let expected_tok = st.expected_bearer.lock().await.clone();
            let got_auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if got_auth != format!("Bearer {expected_tok}") {
                return (
                    StatusCode::UNAUTHORIZED,
                    [("www-authenticate", "Bearer error=\"invalid_token\"")],
                    Json(json!({ "error": "token_expired" })),
                )
                    .into_response();
            }

            if st.force_400_detail.swap(false, Ordering::SeqCst) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "bad_mcp_request", "detail": "missing_or_invalid_header_xyz" })),
                )
                    .into_response();
            }

            let method = body.get("method").and_then(Value::as_str).unwrap_or("");
            let id = body.get("id").cloned();
            let proto = headers
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let sid = headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");

            if method == "initialize" {
                let n = st.session_seq.fetch_add(1, Ordering::SeqCst) + 1;
                let new_sid = format!("sess-{n}");
                *st.active_session.lock().await = Some(new_sid.clone());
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
                resp.headers_mut()
                    .insert("mcp-session-id", new_sid.parse().unwrap());
                return resp;
            }

            // Require negotiated protocol version & active session ID on all post-initialize calls!
            if proto != "2025-06-18" {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("unexpected MCP-Protocol-Version '{proto}'") })),
                )
                    .into_response();
            }
            let active = st.active_session.lock().await.clone();
            if active.as_deref() != Some(sid) {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "session_not_found" })),
                )
                    .into_response();
            }

            if method == "notifications/initialized" {
                st.initialized_notifs.fetch_add(1, Ordering::SeqCst);
                return StatusCode::ACCEPTED.into_response();
            }

            if method == "tools/list" {
                let cursor = body
                    .pointer("/params/cursor")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let result = match cursor {
                    "" => json!({
                        "tools": [{ "name": "t3_thread_read", "description": "Read thread", "inputSchema": {"type":"object"} }],
                        "nextCursor": "p2"
                    }),
                    "p2" => json!({
                        "tools": [{ "name": "t3_thread_send", "description": "Send message", "inputSchema": {"type":"object"} }],
                        "nextCursor": "p3"
                    }),
                    "p3" => json!({
                        "tools": [{ "name": "t3_project_list", "description": "List projects", "inputSchema": {"type":"object"} }]
                    }),
                    _ => json!({ "tools": [] }),
                };
                return (
                    StatusCode::OK,
                    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
                )
                    .into_response();
            }

            if method == "tools/call" {
                if st.force_expire_next_call.swap(false, Ordering::SeqCst) {
                    *st.active_session.lock().await = None;
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "error": "session_expired" })),
                    )
                        .into_response();
                }
                let tool = body.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("called:{tool}:session:{sid}") }],
                            "isError": false
                        }
                    })),
                )
                    .into_response();
            }

            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("unknown method {method}") })),
            )
                .into_response()
        }

        async fn oauth_token_handler(
            State(st): State<Arc<MockMcpState>>,
            body: String,
        ) -> Response {
            st.refresh_calls.fetch_add(1, Ordering::SeqCst);
            if !body.contains("grant_type=refresh_token")
                || !body.contains("refresh_token=ref_tok_1")
                || !body.contains("client_id=cid_t3")
            {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
            }
            *st.expected_bearer.lock().await = "fresh_access_tok_2".to_string();
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "fresh_access_tok_2",
                    "refresh_token": "ref_tok_2",
                    "expires_in": 3600
                })),
            )
                .into_response()
        }

        let state = Arc::new(MockMcpState {
            session_seq: AtomicUsize::new(0),
            active_session: Mutex::new(None),
            initialized_notifs: AtomicUsize::new(0),
            force_expire_next_call: AtomicBool::new(false),
            force_400_detail: AtomicBool::new(false),
            expected_bearer: Mutex::new("initial_tok_1".to_string()),
            refresh_calls: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route("/mcp", post(mcp_handler))
            .route("/oauth/token", post(oauth_token_handler))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = DaemonDb::open_in_memory().unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked("node_test".into(), [11u8; 32]));
        let now = now_unix_millis();
        let env_json = serde_json::to_vec(&json!({
            "AUTHORIZATION": "initial_tok_1",
            "OAUTH_REFRESH_TOKEN": "ref_tok_1",
            "OAUTH_CLIENT_ID": "cid_t3",
            "OAUTH_TOKEN_ENDPOINT": format!("http://127.0.0.1:{}/oauth/token", addr.port()),
            "OAUTH_RESOURCE": format!("http://127.0.0.1:{}/mcp", addr.port()),
        }))
        .unwrap();
        let sealed = vault.seal_grant("mcp_env_t3", "mcp_server", &env_json).unwrap();
        db.upsert_vault_grant(VaultGrantRow {
            grant_id: "mcp_env_t3".into(),
            scope: "mcp_server".into(),
            label: "MCP env: t3code".into(),
            provider_or_server: "t3code".into(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now,
            revoked: false,
        })
        .await
        .unwrap();
        db.upsert_mcp_server(HostedMcpServerRow {
            server_id: "t3code".into(),
            label: "t3code".into(),
            transport: "http".into(),
            command: String::new(),
            args_json: "[]".into(),
            cwd: ".".into(),
            env_grant_id: Some("mcp_env_t3".into()),
            remote_url: Some(format!("http://127.0.0.1:{}/mcp", addr.port())),
            enabled: true,
            consecutive_failures: 0,
            circuit_open: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

        let sup = McpSupervisor::with_timeout(db.clone(), vault.clone(), Duration::from_secs(10));

        // 1. Handshake (2025-11-25 -> 2025-06-18 + Mcp-Session-Id + notifications/initialized) + 3-page nextCursor pagination.
        let tools = sup.list_tools("t3code").await.expect("list_tools");
        assert_eq!(tools.len(), 3);
        assert_eq!(tools[0].name, "t3_thread_read");
        assert_eq!(tools[1].name, "t3_thread_send");
        assert_eq!(tools[2].name, "t3_project_list");
        assert_eq!(state.initialized_notifs.load(Ordering::SeqCst), 1);

        // 2. Expired session (404) automatically re-initializes and succeeds on retry.
        state.force_expire_next_call.store(true, Ordering::SeqCst);
        let call_res = sup
            .call_tool("t3code", "t3_thread_read", json!({}), None)
            .await
            .expect("call_tool after 404 reinit");
        assert_eq!(call_res.text, "called:t3_thread_read:session:sess-2");
        assert_eq!(state.initialized_notifs.load(Ordering::SeqCst), 2);

        // 3. HTTP error body is preserved in error diagnostics (never dropped).
        state.force_400_detail.store(true, Ordering::SeqCst);
        let err = sup.call_tool("t3code", "t3_thread_read", json!({}), None).await.unwrap_err();
        assert!(
            err.to_string().contains("missing_or_invalid_header_xyz"),
            "expected HTTP error body in error string, got: {err}"
        );

        // 4. OAuth 401 triggers refresh_token grant, updates encrypted vault, and succeeds on retry!
        *state.expected_bearer.lock().await = "different_so_initial_401s".to_string();
        let refreshed_tools = sup.list_tools("t3code").await.expect("list_tools after OAuth refresh");
        assert_eq!(refreshed_tools.len(), 3);
        assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
        let grant = db.get_vault_grant("mcp_env_t3".into()).await.unwrap().unwrap();
        let plain = vault.open_grant(&grant.grant_id, &grant.scope, &grant.sealed()).unwrap();
        let saved_env: HashMap<String, String> = serde_json::from_slice(&plain).unwrap();
        assert_eq!(saved_env.get("AUTHORIZATION").map(String::as_str), Some("fresh_access_tok_2"));
        assert_eq!(saved_env.get("OAUTH_REFRESH_TOKEN").map(String::as_str), Some("ref_tok_2"));

        server_task.abort();
        sup.shutdown_all().await;
    }

    #[test]
    fn sse_parser_handles_split_multibyte_utf8_chunks() {
        // Arabic + emoji multi-byte UTF-8 JSON-RPC response split mid-codepoint across two chunks.
        let payload = "data: {\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"مرحبا 😀\"}]}}\n\n";
        let raw = payload.as_bytes();
        // Split right inside the 4-byte emoji UTF-8 sequence (0xF0 0x9F 0x98 0x80).
        let split_at = raw.iter().position(|&b| b == 0xF0).unwrap() + 2;
        let mut buf = Vec::new();
        buf.extend_from_slice(&raw[..split_at]);
        assert!(find_sse_frame_delimiter(&buf).is_none());
        buf.extend_from_slice(&raw[split_at..]);
        let (end, delim_len) = find_sse_frame_delimiter(&buf).expect("frame delimiter");
        let frame_bytes = buf[..end].to_vec();
        buf.drain(..end + delim_len);
        let block = String::from_utf8_lossy(&frame_bytes);
        let outcome = parse_sse_jsonrpc_frame(&block, 42, &Some("sess-utf8".into()))
            .expect("parse ok")
            .expect("matched req_id 42");
        match outcome {
            HttpExchangeOutcome::Result { value, session_id } => {
                assert_eq!(session_id.as_deref(), Some("sess-utf8"));
                assert_eq!(value["content"][0]["text"], json!("مرحبا 😀"));
            }
            _ => panic!("expected HttpExchangeOutcome::Result"),
        }
    }
}
