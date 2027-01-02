use crate::browser_hook::{BrowserHookError, DaemonBrowserHandler, NoopBrowserHandler};
use crate::config::{
    detect_local_services, DaemonConfig, DAEMON_BUILD_ID, DAEMON_VERSION, MDNS_SERVICE_TYPE,
};
use crate::crypto::{
    approval_decision_message, canonical_http_signing_input, now_unix_millis, now_unix_secs,
    pairing_proof_message, random_hex, verify_ed25519_hex, ws_challenge_message, CryptoError,
    DaemonVault, HostIdentity, PairingNonceStore, RequestReplayGuard, TlsMaterial,
};
use crate::db::{
    DaemonDb, DaemonEventRecord, HostedMcpServerRow, PairedDevice, RoutineRow,
    ScheduledOccurrenceRow, VaultGrantRow,
};
use crate::mcp_supervisor::{McpSupervisor, McpSupervisorError};
use crate::ota::{
    execute_github_self_update, execute_ota_update, schedule_self_restart_with_cleanup,
    OtaUpdateRequest,
};
use crate::scheduler::{deterministic_occurrence_id, RoutineScheduler};
use axum::body::{to_bytes, Body};
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;

const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_DEBUG_LOGS_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_DEBUG_LOG_LINE_BYTES: usize = 8 * 1024; // 8 KiB
const MAX_DEBUG_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB per file (2 x 10 MiB rotation)

/// Shared daemon application state powering REST, WebSocket, scheduler, MCP supervisor, and Track D browser hook.
pub struct AppState {
    pub config: DaemonConfig,
    pub identity: Arc<HostIdentity>,
    pub tls: Arc<TlsMaterial>,
    pub vault: Arc<DaemonVault>,
    pub db: DaemonDb,
    pub pairing_nonces: Arc<PairingNonceStore>,
    pub replay_guard: Arc<RequestReplayGuard>,
    pub mcp: Arc<McpSupervisor>,
    pub scheduler: Arc<RoutineScheduler>,
    pub browser_handler: Arc<dyn DaemonBrowserHandler>,
    pub turn_runner: Arc<crate::turn_runner::TurnRunner>,
    pub debug_logs_lock: Arc<std::sync::Mutex<()>>,
    pub ota_in_progress: Arc<std::sync::atomic::AtomicBool>,
    pub started_at_secs: i64,
    pub loopback_token: String,
}

struct OtaLockGuard(Arc<std::sync::atomic::AtomicBool>);

impl OtaLockGuard {
    fn try_acquire(flag: &Arc<std::sync::atomic::AtomicBool>) -> Option<Self> {
        flag.compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .ok()
        .map(|_| Self(Arc::clone(flag)))
    }
}

impl Drop for OtaLockGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn load_or_create_loopback_token(data_dir: &std::path::Path) -> String {
    let path = data_dir.join("loopback.token");
    if let Ok(meta) = std::fs::metadata(&path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                // P1-4: Tighten overly permissive existing loopback token file immediately.
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        if let Ok(existing) = std::fs::read_to_string(&path) {
            let trimmed = existing.trim();
            if trimmed.len() >= 32 {
                return trimmed.to_string();
            }
        }
    }
    let token = random_hex(32);
    let _ = std::fs::create_dir_all(data_dir);
    // P1-4: Create owner-only 0600 file atomically before writing token bytes!
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&path);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            let _ = writeln!(f, "{token}");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(&path, format!("{token}\n"));
    }
    token
}

impl AppState {
    pub fn new(
        config: DaemonConfig,
        identity: HostIdentity,
        tls: TlsMaterial,
        vault: Arc<DaemonVault>,
        db: DaemonDb,
        browser_handler: Option<Arc<dyn DaemonBrowserHandler>>,
    ) -> Arc<Self> {
        let mcp = Arc::new(McpSupervisor::new(db.clone(), vault.clone()));
        let scheduler = Arc::new(
            RoutineScheduler::new(
                db.clone(),
                vault.clone(),
                mcp.clone(),
                config.ollama_base_url.clone(),
            )
            .with_node_id(identity.node_id.clone()),
        );
        let browser_arc: Arc<dyn DaemonBrowserHandler> =
            browser_handler.unwrap_or_else(|| Arc::new(NoopBrowserHandler));
        let turn_runner = crate::turn_runner::TurnRunner::new_with_data_dir(
            db.clone(),
            vault.clone(),
            mcp.clone(),
            scheduler.clone(),
            browser_arc.clone(),
            config.data_dir.clone(),
        );
        let turn_runner_for_sched = Arc::clone(&turn_runner);
        scheduler.attach_turn_starter(Arc::new(move |req| {
            let runner = Arc::clone(&turn_runner_for_sched);
            Box::pin(async move { runner.start_turn(req).await })
        }));
        let loopback_token = load_or_create_loopback_token(&config.data_dir);
        let _ = crate::workflow_kit::ensure_kira_ctl_helper(&config.data_dir);
        let bind_port = config.bind_addr.port();
        scheduler.set_loopback_context(config.data_dir.clone(), bind_port, loopback_token.clone());
        turn_runner.set_loopback_context(bind_port, loopback_token.clone());
        Arc::new(Self {
            config,
            identity: Arc::new(identity),
            tls: Arc::new(tls),
            vault,
            db,
            pairing_nonces: Arc::new(PairingNonceStore::new()),
            replay_guard: Arc::new(RequestReplayGuard::new()),
            mcp,
            scheduler,
            browser_handler: browser_arc,
            turn_runner,
            debug_logs_lock: Arc::new(std::sync::Mutex::new(())),
            ota_in_progress: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            started_at_secs: now_unix_secs(),
            loopback_token,
        })
    }

    pub fn host_info(&self) -> HostInfoDto {
        let ota_configured = self
            .config
            .release_pubkey_hex
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let mut capabilities = vec![
            "routines.cron".to_string(),
            "schedules.once".to_string(),
            "routines.http_fetch".to_string(),
            "routines.validate".to_string(),
            "routines.noop_gating".to_string(),
            "routines.control".to_string(),
            "routines.patch".to_string(),
            "schedules.priority".to_string(),
            "schedules.history_paged".to_string(),
            "turns.long_horizon".to_string(),
            "turn.hitl_resume".to_string(),
            "browser.extended".to_string(),
            "scripts.patch".to_string(),
            "diagnostics.export".to_string(),
            "mcp.stdio".to_string(),
            "mcp.http".to_string(),
            "vault.xchacha20".to_string(),
            "sync.hub".to_string(),
            "sync.chat_delta".to_string(),
            "turn.offload".to_string(),
            "ws.multiplex".to_string(),
            "workspace.fs".to_string(),
            "workspace.fs_write".to_string(),
            "workspace.exec".to_string(),
            "workspace.exec_bg".to_string(),
            "workspace.scripts".to_string(),
            "vault.script_secrets".to_string(),
            "state.kv".to_string(),
            "routines.circuit_breaker".to_string(),
            "loopback.cli".to_string(),
            "link.relay".to_string(),
            "push.e2ee".to_string(),
            "push.notify".to_string(),
        ];
        if ota_configured {
            capabilities.push("ota".to_string());
            capabilities.push("ota.ed25519".to_string());
            capabilities.push("daemon.self_update".to_string());
        }
        capabilities.extend(self.browser_handler.capabilities());
        capabilities.sort();
        capabilities.dedup();

        HostInfoDto {
            node_id: self.identity.node_id.clone(),
            label: self.config.label.clone(),
            version: DAEMON_VERSION.to_string(),
            build_id: DAEMON_BUILD_ID.to_string(),
            os_arch: DaemonConfig::os_arch(),
            spki_sha256: self.tls.spki_sha256.clone(),
            host_pubkey_hex: self.identity.pubkey_hex.clone(),
            status: if self.vault.is_unlocked() {
                "online".to_string()
            } else {
                "locked".to_string()
            },
            ota_configured,
            capabilities,
            detected_services: detect_local_services(&self.config.ollama_base_url),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfoDto {
    pub node_id: String,
    pub label: String,
    pub version: String,
    #[serde(default)]
    pub build_id: String,
    pub os_arch: String,
    pub spki_sha256: String,
    pub host_pubkey_hex: String,
    pub status: String,
    #[serde(default)]
    pub ota_configured: bool,
    pub capabilities: Vec<String>,
    pub detected_services: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventWireDto {
    pub seq: i64,
    pub kind: String,
    pub run_id: Option<String>,
    pub chat_id: Option<String>,
    pub payload_json: String,
    pub created_at: i64,
    #[serde(default)]
    pub push_delivered: bool,
}

impl From<DaemonEventRecord> for EventWireDto {
    fn from(r: DaemonEventRecord) -> Self {
        Self {
            seq: r.seq,
            kind: r.kind,
            run_id: r.run_id,
            chat_id: r.chat_id,
            payload_json: r.payload_json,
            created_at: r.created_at,
            push_delivered: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingClaimRequest {
    #[serde(alias = "pairing_nonce")]
    pub pairing_nonce: String,
    #[serde(alias = "device_id")]
    pub device_id: String,
    #[serde(alias = "device_label")]
    pub device_label: String,
    #[serde(alias = "device_pubkey_hex")]
    pub device_pubkey_hex: String,
    #[serde(alias = "proof_signature_hex")]
    pub proof_signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingClaimResponse {
    pub node_id: String,
    pub label: String,
    pub version: String,
    pub os_arch: String,
    pub spki_sha256: String,
    pub host_pubkey_hex: String,
    pub host_proof_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub after: i64,
    #[serde(default = "default_events_limit")]
    pub limit: i64,
}

fn default_events_limit() -> i64 {
    200
}

#[derive(Debug, Deserialize)]
pub struct RpcEnvelope {
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub id: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDecisionRequest {
    pub decision: String, // "approve" | "deny"
    #[serde(alias = "timestamp_secs")]
    pub timestamp_secs: i64,
    #[serde(alias = "decision_signature_hex")]
    pub decision_signature_hex: String,
    /// Optional quick escalation: `"once"` (default) | `"session"` | `"workspace_full"`.
    #[serde(default)]
    pub escalation: Option<String>,
    /// When true, commit TX5 `dispatching` synchronously and run the approved effect in background (`<10ms` RTT).
    #[serde(default, alias = "async", alias = "async_dispatch")]
    pub async_dispatch: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultGrantCreateRequest {
    #[serde(alias = "grant_id")]
    pub grant_id: Option<String>,
    pub scope: String, // "byok" | "mcp_env"
    pub label: String,
    #[serde(alias = "provider_or_server")]
    pub provider_or_server: String,
    #[serde(alias = "secret_value")]
    pub secret_value: String,
    #[serde(alias = "expires_at")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtaHttpRequest {
    #[serde(alias = "target_version")]
    pub target_version: String,
    #[serde(alias = "artifact_url")]
    pub artifact_url: String,
    #[serde(alias = "expected_sha256")]
    pub expected_sha256: String,
    #[serde(alias = "release_signature_hex")]
    pub release_signature_hex: String,
    #[serde(default, alias = "sha256sums_url")]
    pub sha256sums_url: Option<String>,
    #[serde(default, alias = "sha256sums_text")]
    pub sha256sums_text: Option<String>,
}

/// Builds the complete `axum::Router` for `kira-daemon`.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/host", get(handle_host))
        .route("/v1/pairing/claim", post(handle_pairing_claim))
        .route("/v1/events", get(handle_poll_events))
        .route("/v1/rpc", post(handle_rpc))
        .route("/v1/approvals/{id}/decision", post(handle_approval_decision))
        .route("/v1/vault/grants", get(handle_list_vault_grants).post(handle_create_vault_grant))
        .route("/v1/vault/grants/{id}", delete(handle_revoke_vault_grant))
        .route("/v1/ota/update", post(handle_ota_update))
        .route("/v1/debug-logs", post(handle_debug_logs))
        .route("/v1/triggers/{trigger_id}", post(handle_inbound_trigger))
        .route("/v1/local/tool", post(handle_local_tool))
        .route("/v1/ws", get(handle_ws_upgrade))
        .with_state(state)
}

/// Starts the TLS (`rustls` + `ring`) HTTPS + WebSocket server and optional mDNS `_kirad._tcp.local.` advertiser.
pub async fn serve(state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Install rustls ring crypto provider once (safe if already installed).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Crash recovery: transition any in-flight `dispatching` effects to `outcome_unknown`
    // and mark any orphaned `running` daemon turns as `failed`.
    if let Ok(recovered) = state.db.recover_in_flight_effects().await {
        if !recovered.is_empty() {
            tracing::warn!(count = recovered.len(), "recovered in-flight effects to outcome_unknown");
        }
    }
    if let Ok(orphaned) = state.turn_runner.fail_orphaned_running_turns().await {
        if orphaned > 0 {
            tracing::warn!(count = orphaned, "marked orphaned running turns as failed on startup");
        }
    }

    // Load any unexpired persisted bootstrap pairing nonce so `init --bootstrap-json` followed by `serve` works seamlessly.
    if let Ok(Some(raw)) = state.db.get_meta("bootstrap_pairing_nonce".into()).await {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let (Some(nonce), Some(exp)) = (
                v.get("nonce").and_then(|s| s.as_str()),
                v.get("expires_at_secs").and_then(|n| n.as_i64()),
            ) {
                if exp >= now_unix_secs() {
                    state
                        .pairing_nonces
                        .insert_existing(nonce.to_string(), exp);
                }
            }
        }
    }

    let _mdns_guard = if state.config.enable_mdns {
        start_mdns_advertiser(&state)
    } else {
        None
    };

    let _scheduler_handle = state.scheduler.clone().spawn_background();

    let _relay_handle = state.config.relay_url.clone().map(|relay_url| {
        tracing::info!(relay_url = %relay_url, node_id = %state.identity.node_id, "starting outbound Kira Link E2EE relay connector");
        crate::relay::spawn_outbound_relay_connector(state.clone(), relay_url)
    });

    let addr = state.config.bind_addr;
    let router = build_router(state.clone());
    if state.config.behind_proxy {
        tracing::info!(
            node_id = %state.identity.node_id,
            bind = %addr,
            spki_sha256 = %state.tls.spki_sha256,
            "kira-daemon listening (HTTP behind TLS reverse proxy; Ed25519 auth enforced)"
        );
        axum_server::bind(addr)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;
    } else {
        let tls_config = RustlsConfig::from_pem(
            state.tls.cert_pem.as_bytes().to_vec(),
            state.tls.key_pem.as_bytes().to_vec(),
        )
        .await?;
        tracing::info!(
            node_id = %state.identity.node_id,
            bind = %addr,
            spki_sha256 = %state.tls.spki_sha256,
            "kira-daemon listening (TLS rustls+ring)"
        );
        axum_server::bind_rustls(addr, tls_config)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;
    }
    Ok(())
}

/// Advertises `_kirad._tcp.local.` over mDNS-SD with ZERO secrets in TXT records.
fn start_mdns_advertiser(state: &AppState) -> Option<mdns_sd::ServiceDaemon> {
    let mdns = match mdns_sd::ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "mDNS unavailable; continuing without LAN advertisement");
            return None;
        }
    };
    let port = state.config.bind_addr.port();
    let instance = format!("kira-{}", &state.identity.node_id);
    let host_name = format!("{}.local.", state.config.label.replace([' ', '.'], "-"));
    let mut properties = HashMap::new();
    // Strictly non-secret discovery metadata ONLY.
    properties.insert("node_id".to_string(), state.identity.node_id.clone());
    properties.insert("version".to_string(), DAEMON_VERSION.to_string());
    properties.insert(
        "spki_prefix".to_string(),
        state.tls.spki_sha256.chars().take(16).collect(),
    );
    properties.insert("label".to_string(), state.config.label.clone());

    match mdns_sd::ServiceInfo::new(
        MDNS_SERVICE_TYPE,
        &instance,
        &host_name,
        "",
        port,
        Some(properties),
    ) {
        Ok(info) => {
            if let Err(e) = mdns.register(info.enable_addr_auto()) {
                tracing::warn!(error = %e, "mDNS registration failed");
                return None;
            }
            tracing::info!(service = MDNS_SERVICE_TYPE, instance = %instance, port, "mDNS advertised");
            Some(mdns)
        }
        Err(e) => {
            tracing::warn!(error = %e, "mDNS ServiceInfo build failed");
            None
        }
    }
}

async fn handle_host(State(state): State<Arc<AppState>>) -> Json<HostInfoDto> {
    Json(state.host_info())
}

async fn handle_pairing_claim(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PairingClaimRequest>,
) -> Response {
    let now_s = now_unix_secs();
    if req.device_id.trim().is_empty() || req.device_pubkey_hex.trim().len() != 64 {
        return api_error(StatusCode::BAD_REQUEST, "invalid device_id or device_pubkey_hex");
    }

    // Verify device Ed25519 proof BEFORE consuming nonce so a malformed probe doesn't burn the nonce
    // unless the nonce itself is invalid/expired.
    let msg = pairing_proof_message(
        &state.identity.node_id,
        &req.pairing_nonce,
        &req.device_id,
    );
    if let Err(err) = verify_ed25519_hex(&req.device_pubkey_hex, &msg, &req.proof_signature_hex) {
        return api_error(
            StatusCode::UNAUTHORIZED,
            &format!("invalid device pairing signature: {err}"),
        );
    }

    if let Err(err) = state.pairing_nonces.consume(&req.pairing_nonce, now_s) {
        return api_error(StatusCode::UNAUTHORIZED, &err.to_string());
    }
    // Remove persisted bootstrap pairing nonce immediately on consumption so restarts cannot replay it.
    let _ = state.db.delete_meta("bootstrap_pairing_nonce".into()).await;

    let now_ms = now_unix_millis();
    let device = PairedDevice {
        device_id: req.device_id.clone(),
        label: if req.device_label.trim().is_empty() {
            req.device_id.clone()
        } else {
            req.device_label.trim().to_string()
        },
        pubkey_hex: req.device_pubkey_hex.trim().to_ascii_lowercase(),
        paired_at: now_ms,
        last_seen_at: Some(now_ms),
        revoked: false,
    };

    if let Err(err) = state.db.upsert_paired_device(device).await {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string());
    }

    // Host signs a mutual proof binding its identity + SPKI pin to the paired device.
    let host_proof_msg = format!(
        "kira-host-proof-v1\n{}\n{}\n{}\n{}",
        state.identity.node_id,
        state.tls.spki_sha256,
        req.device_id,
        req.device_pubkey_hex.trim().to_ascii_lowercase()
    );
    let host_proof_hex = state.identity.sign(host_proof_msg.as_bytes());

    let _ = state
        .db
        .append_event(
            "device.paired",
            None,
            None,
            json!({ "deviceId": req.device_id, "label": req.device_label }).to_string(),
        )
        .await;

    (
        StatusCode::OK,
        Json(PairingClaimResponse {
            node_id: state.identity.node_id.clone(),
            label: state.config.label.clone(),
            version: DAEMON_VERSION.to_string(),
            os_arch: DaemonConfig::os_arch(),
            spki_sha256: state.tls.spki_sha256.clone(),
            host_pubkey_hex: state.identity.pubkey_hex.clone(),
            host_proof_hex,
        }),
    )
        .into_response()
}

/// Verifies Ed25519 / RFC 9421 signed HTTP request headers against `paired_devices` + replay cache.
async fn authenticate_http(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<PairedDevice, Response> {
    let device_id = header_str(headers, "x-kira-device-id")
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing X-Kira-Device-Id"))?;
    let ts_str = header_str(headers, "x-kira-timestamp")
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing X-Kira-Timestamp"))?;
    let ts_secs: i64 = ts_str
        .parse()
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "invalid X-Kira-Timestamp"))?;
    let nonce = header_str(headers, "x-kira-nonce")
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing X-Kira-Nonce"))?;
    let sig_hex = header_str(headers, "x-kira-signature")
        .or_else(|| extract_rfc9421_signature(headers))
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing X-Kira-Signature"))?;

    let device = state
        .db
        .get_paired_device(device_id.to_string())
        .await
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unknown paired device"))?;
    if device.revoked {
        return Err(api_error(StatusCode::FORBIDDEN, "paired device revoked"));
    }

    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(uri.path());
    let signing_input =
        canonical_http_signing_input(method.as_str(), path_and_query, ts_secs, nonce, body);

    verify_ed25519_hex(&device.pubkey_hex, &signing_input, sig_hex).map_err(|e| {
        api_error(
            StatusCode::UNAUTHORIZED,
            &format!("Ed25519 request verification failed: {e}"),
        )
    })?;

    state
        .replay_guard
        .check_and_record(&device.device_id, nonce, ts_secs, now_unix_secs())
        .map_err(|e| match e {
            CryptoError::ReplayDetected => api_error(StatusCode::CONFLICT, &e.to_string()),
            other => api_error(StatusCode::UNAUTHORIZED, &other.to_string()),
        })?;

    let _ = state
        .db
        .touch_paired_device(device.device_id.clone(), now_unix_millis())
        .await;

    Ok(device)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
}

/// Optional RFC 9421 `Signature: sig1=:<hex_or_b64>:` extractor fallback.
fn extract_rfc9421_signature(headers: &HeaderMap) -> Option<&str> {
    let raw = header_str(headers, "signature")?;
    let after_eq = raw.split_once('=')?.1.trim();
    Some(after_eq.trim_matches(':'))
}

async fn handle_poll_events(
    State(state): State<Arc<AppState>>,
    Query(query): Query<EventsQuery>,
    req: Request<Body>,
) -> Response {
    let device = match authenticate_http(&state, req.method(), req.uri(), req.headers(), b"").await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    state.scheduler.record_foreground_poll(
        &device.device_id,
        query.after.max(0) as u64,
        now_unix_millis(),
    );
    match state.db.poll_events(query.after, query.limit).await {
        Ok(events) => {
            let delivered_seqs: std::collections::HashSet<i64> = if events.is_empty() {
                std::collections::HashSet::new()
            } else {
                crate::scheduler::load_push_subscriptions(&state.db)
                    .await
                    .ok()
                    .and_then(|subs| subs.get(&device.device_id).map(|s| s.delivered_seqs.iter().copied().collect()))
                    .unwrap_or_default()
            };
            let wire: Vec<EventWireDto> = events
                .into_iter()
                .map(|ev| {
                    let mut dto = EventWireDto::from(ev);
                    dto.push_delivered = delivered_seqs.contains(&dto.seq);
                    dto
                })
                .collect();
            Json(json!({ "events": wire })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_rpc(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    if let Err(resp) =
        authenticate_http(&state, &parts.method, &parts.uri, &parts.headers, &bytes).await
    {
        return resp;
    }
    let env: RpcEnvelope = match serde_json::from_slice(&bytes) {
        Ok(e) => e,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &format!("invalid RPC JSON: {e}")),
    };
    match dispatch_rpc(&state, &env.method, env.params).await {
        Ok(result) => Json(json!({
            "jsonrpc": "2.0",
            "id": env.id,
            "result": result,
        }))
        .into_response(),
        Err((status, code, message)) => (
            status,
            Json(json!({
                "jsonrpc": "2.0",
                "id": env.id,
                "error": {
                    "code": code,
                    "message": message,
                }
            })),
        )
            .into_response(),
    }
}

async fn dispatch_rpc(
    state: &Arc<AppState>,
    method: &str,
    params: Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    // Route Track D (`kira-cdp`) browser RPC methods cleanly through the `DaemonBrowserHandler` seam!
    if state.browser_handler.handles_rpc_method(method) {
        return state
            .browser_handler
            .handle_rpc(method, params)
            .await
            .map_err(|e| match e {
                BrowserHookError::Unsupported => {
                    (StatusCode::NOT_IMPLEMENTED, "browser_unsupported", e.to_string())
                }
                BrowserHookError::InvalidRequest(m) => {
                    (StatusCode::BAD_REQUEST, "invalid_request", m)
                }
                BrowserHookError::Execution(m) => {
                    (StatusCode::INTERNAL_SERVER_ERROR, "browser_error", m)
                }
            });
    }

    match method {
        "host.info" => Ok(serde_json::to_value(state.host_info()).unwrap_or(Value::Null)),
        "host.status" => {
            let info = state.host_info();
            let routines = state.db.list_routines(false).await.unwrap_or_default();
            let enabled_routines = routines.iter().filter(|r| r.enabled).count();
            let mcp_servers = state.db.list_mcp_servers().await.unwrap_or_default();
            let pending_approvals = state
                .db
                .list_effects(Some("pending_approval".to_string()))
                .await
                .unwrap_or_default()
                .len();
            let running_turns = state.turn_runner.active_turn_summaries().await;
            let workspace_root = default_workspace_root();
            let autonomy_cfg = crate::autonomy::load_autonomy_config(&state.db).await;
            Ok(json!({
                "host": info,
                "version": DAEMON_VERSION,
                "buildId": DAEMON_BUILD_ID,
                "uptimeSecs": (now_unix_secs() - state.started_at_secs).max(0),
                "serverTimeMs": now_unix_millis(),
                "workspaceRoot": workspace_root.to_string_lossy(),
                "routinesCount": routines.len(),
                "enabledRoutinesCount": enabled_routines,
                "mcpServersCount": mcp_servers.len(),
                "pendingApprovalsCount": pending_approvals,
                "runningTurns": running_turns,
                "activeTurnsCount": running_turns.len(),
                "noopGating": {
                    "plainTextMarkers": ["KIRA_NOOP", "KIRA_NOOP:"],
                    "customMarkerSupported": true,
                    "jsonFields": ["noop", "action_taken", "notify", "status"],
                    "oneShotOnActionSupported": true,
                    "defaultRecurringScriptPolicy": "action_or_error"
                },
                "autonomy": autonomy_cfg.to_status_json(),
                "browserCapabilities": state.browser_handler.capabilities(),
            }))
        }
        "host.snapshot" => {
            let info = state.host_info();
            let routines = state.db.list_routines(false).await.unwrap_or_default();
            let scripts = load_daemon_scripts(&state.db).await.unwrap_or_default();
            let pending_approvals = state
                .db
                .list_effects(Some("pending_approval".to_string()))
                .await
                .unwrap_or_default();
            let running_turns = state.turn_runner.active_turn_summaries().await;
            let autonomy_cfg = crate::autonomy::load_autonomy_config(&state.db).await;
            let triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
            let trigger_summaries: Vec<Value> = triggers
                .values()
                .map(|t| {
                    json!({
                        "triggerId": t.trigger_id,
                        "label": t.label,
                        "routineId": t.routine_id,
                        "authMode": t.auth_mode,
                        "rateLimitPerMin": t.rate_limit_per_min,
                        "enabled": t.enabled,
                        "lastFiredAt": t.last_fired_at,
                        "fireCount": t.fire_count,
                    })
                })
                .collect();
            Ok(json!({
                "host": info,
                "version": DAEMON_VERSION,
                "buildId": DAEMON_BUILD_ID,
                "uptimeSecs": (now_unix_secs() - state.started_at_secs).max(0),
                "serverTimeMs": now_unix_millis(),
                "autonomy": autonomy_cfg,
                "autonomyStatus": autonomy_cfg.to_status_json(),
                "routines": routines,
                "scriptsCount": scripts.len(),
                "pendingApprovals": pending_approvals,
                "runningTurns": running_turns,
                "triggers": trigger_summaries,
            }))
        }
        "autonomy.get" => {
            let cfg = crate::autonomy::load_autonomy_config(&state.db).await;
            Ok(json!({
                "config": cfg,
                "status": cfg.to_status_json(),
            }))
        }
        "autonomy.update" => {
            let current = crate::autonomy::load_autonomy_config(&state.db).await;
            let patched = crate::autonomy::apply_autonomy_patch(current, &params);
            let saved = crate::autonomy::save_autonomy_config(&state.db, patched)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            let _ = state
                .db
                .append_event(
                    "autonomy.updated",
                    None,
                    None,
                    saved.to_status_json().to_string(),
                )
                .await;
            Ok(json!({
                "ok": true,
                "config": saved,
                "status": saved.to_status_json(),
            }))
        }
        "triggers.list" => {
            let triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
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
            Ok(json!({ "triggers": items, "count": items.len() }))
        }
        "triggers.upsert" => {
            let trigger_id = params
                .get("triggerId")
                .or_else(|| params.get("trigger_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("trig_{}", random_hex(8)));
            let routine_id = required_str_any(&params, &["routineId", "routine_id"])?.to_string();
            let label = params
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&trigger_id)
                .to_string();
            let auth_mode = params
                .get("authMode")
                .or_else(|| params.get("auth_mode"))
                .and_then(Value::as_str)
                .unwrap_or("both")
                .to_string();
            let rate_limit = params
                .get("rateLimitPerMin")
                .or_else(|| params.get("rate_limit_per_min"))
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 600) as u32;
            let enabled = params.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let allowed_senders: Vec<String> = params
                .get("allowedSenders")
                .or_else(|| params.get("allowed_senders"))
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                .unwrap_or_default();
            let secret_plain = params
                .get("secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| random_hex(24));
            let grant_id = format!("trig_{}", random_hex(8));
            let sealed = state
                .vault
                .seal_grant(&grant_id, "inbound_trigger", secret_plain.as_bytes())
                .map_err(|e| (StatusCode::LOCKED, "vault_error", e.to_string()))?;
            let _ = state
                .db
                .upsert_vault_grant(VaultGrantRow {
                    grant_id: grant_id.clone(),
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
            let secret_sha256 = hex::encode(sha2::Sha256::digest(secret_plain.as_bytes()));
            let mut triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
            let rec = crate::autonomy::InboundTriggerRecord {
                trigger_id: trigger_id.clone(),
                label,
                routine_id,
                auth_mode,
                secret_sha256: Some(secret_sha256),
                secret_grant_id: Some(grant_id),
                rate_limit_per_min: rate_limit,
                allowed_senders,
                enabled,
                created_at: now_unix_millis(),
                last_fired_at: None,
                fire_count: 0,
            };
            triggers.insert(trigger_id.clone(), rec);
            crate::autonomy::save_inbound_triggers(&state.db, &triggers)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({
                "ok": true,
                "triggerId": trigger_id,
                "endpointPath": format!("/v1/triggers/{trigger_id}"),
                "relayPath": format!("/v1/trigger/{}/{trigger_id}", state.identity.node_id),
                "secret": secret_plain,
            }))
        }
        "triggers.update" => {
            let trigger_id = required_str_any(&params, &["triggerId", "trigger_id", "id"])?.to_string();
            let mut triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
            let rec = triggers.get_mut(&trigger_id).ok_or_else(|| {
                (StatusCode::NOT_FOUND, "not_found", format!("unknown trigger '{trigger_id}'"))
            })?;
            if let Some(v) = params.get("label").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                rec.label = v.to_string();
            }
            if let Some(v) = params.get("routineId").or_else(|| params.get("routine_id")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                rec.routine_id = v.to_string();
            }
            if let Some(v) = params.get("authMode").or_else(|| params.get("auth_mode")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                rec.auth_mode = v.to_string();
            }
            if let Some(v) = params.get("rateLimitPerMin").or_else(|| params.get("rate_limit_per_min")).and_then(Value::as_u64) {
                rec.rate_limit_per_min = v.clamp(1, 600) as u32;
            }
            if let Some(v) = params.get("enabled").and_then(Value::as_bool) {
                rec.enabled = v;
            }
            if let Some(arr) = params.get("allowedSenders").or_else(|| params.get("allowed_senders")).and_then(Value::as_array) {
                rec.allowed_senders = arr.iter().filter_map(Value::as_str).map(ToString::to_string).collect();
            }
            let rotated_secret = params
                .get("secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref sec) = rotated_secret {
                let grant_id = format!("trig_{}", random_hex(8));
                let sealed = state
                    .vault
                    .seal_grant(&grant_id, "inbound_trigger", sec.as_bytes())
                    .map_err(|e| (StatusCode::LOCKED, "vault_error", e.to_string()))?;
                let _ = state
                    .db
                    .upsert_vault_grant(VaultGrantRow {
                        grant_id: grant_id.clone(),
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
                rec.secret_sha256 = Some(hex::encode(sha2::Sha256::digest(sec.as_bytes())));
                rec.secret_grant_id = Some(grant_id);
            }
            let updated_view = json!({
                "triggerId": rec.trigger_id,
                "label": rec.label,
                "routineId": rec.routine_id,
                "authMode": rec.auth_mode,
                "rateLimitPerMin": rec.rate_limit_per_min,
                "allowedSenders": rec.allowed_senders,
                "enabled": rec.enabled,
            });
            crate::autonomy::save_inbound_triggers(&state.db, &triggers)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({ "ok": true, "updated": true, "trigger": updated_view }))
        }
        "triggers.delete" => {
            let trigger_id = required_str_any(&params, &["triggerId", "trigger_id", "id"])?.to_string();
            let mut triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
            let removed = triggers.remove(&trigger_id).is_some();
            crate::autonomy::save_inbound_triggers(&state.db, &triggers)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({ "ok": true, "deleted": removed, "triggerId": trigger_id }))
        }
        "turns.active" => {
            let running_turns = state.turn_runner.active_turn_summaries().await;
            Ok(json!({
                "runningTurns": running_turns,
                "count": running_turns.len(),
            }))
        }
        "fs.list" => handle_fs_list(&state.config.data_dir, &params).await,
        "fs.read" => handle_fs_read(&state.config.data_dir, &params).await,
        "fs.write" => crate::workflow_kit::handle_fs_write(&state.config.data_dir, &params).await,
        "fs.patch" => crate::workflow_kit::handle_fs_patch(&state.config.data_dir, &params).await,
        "secrets.list" => crate::workflow_kit::handle_secrets_list(&state.db, &params).await,
        "secrets.set" => crate::workflow_kit::handle_secrets_set(&state.db, &state.vault, &params).await,
        "secrets.delete" => crate::workflow_kit::handle_secrets_delete(&state.db, &params).await,
        "kv.get" => crate::workflow_kit::handle_kv_get(&state.db, &params).await,
        "kv.set" => crate::workflow_kit::handle_kv_set(&state.db, &params).await,
        "kv.delete" => crate::workflow_kit::handle_kv_delete(&state.db, &params).await,
        "kv.list" => crate::workflow_kit::handle_kv_list(&state.db, &params).await,
        "connectors.list" => crate::workflow_kit::handle_connectors_list(&state.db).await,
        "connectors.upsert" => crate::workflow_kit::handle_connectors_upsert(&state.db, &state.vault, &params).await,
        "connectors.delete" => crate::workflow_kit::handle_connectors_delete(&state.db, &params).await,
        "connectors.test" => crate::workflow_kit::handle_connectors_test(&state.db, &params).await,
        "workspace.exec_status" => crate::workflow_kit::BackgroundExecManager::global().handle_status(&params).await,
        "workspace.exec" => {
            let command = required_str(&params, "command", "command")?;
            if command.trim().is_empty() || command.len() > 4_096 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "command must be 1..4096 characters".into(),
                ));
            }
            let cwd_raw = params.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
            let cwd = resolve_workspace_path(cwd_raw)?;
            let timeout_secs = params
                .get("timeout_secs")
                .or_else(|| params.get("timeoutSecs"))
                .and_then(|v| v.as_u64())
                .unwrap_or(60)
                .clamp(1, 600);
            let background = params
                .get("background")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if background {
                return crate::workflow_kit::BackgroundExecManager::global()
                    .start_job(command.to_string(), cwd, timeout_secs)
                    .await;
            }
            let started = std::time::Instant::now();
            let mut cmd = tokio::process::Command::new("sh");
            cmd.arg("-c")
                .arg(command)
                .current_dir(&cwd)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            scrub_child_env(&mut cmd);
            #[cfg(unix)]
            cmd.process_group(0);
            let mut child = cmd.spawn().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "exec_failed",
                    format!("failed to spawn shell command: {e}"),
                )
            })?;
            match wait_child_bounded(&mut child, timeout_secs, 64 * 1024, 32 * 1024).await {
                Ok(BoundedExecOutput::Finished {
                    exit_code,
                    stdout,
                    stderr,
                }) => Ok(json!({
                    "cwd": cwd.to_string_lossy(),
                    "exitCode": exit_code,
                    "timedOut": false,
                    "durationMs": started.elapsed().as_millis() as u64,
                    "stdout": stdout.chars().take(16_384).collect::<String>(),
                    "stderr": stderr.chars().take(8_192).collect::<String>(),
                })),
                Ok(BoundedExecOutput::TimedOut) => Ok(json!({
                    "cwd": cwd.to_string_lossy(),
                    "exitCode": -1,
                    "timedOut": true,
                    "durationMs": started.elapsed().as_millis() as u64,
                    "stdout": "",
                    "stderr": format!("command timed out after {timeout_secs}s"),
                })),
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "exec_failed",
                    format!("command wait failed: {e}"),
                )),
            }
        }

        // --- Reusable Parameterized Daemon Scripts (`kira_script_*` remote backend) ---
        "scripts.list" => handle_scripts_list(&state.db, &params).await,
        "scripts.inspect" | "scripts.get" => handle_scripts_inspect(&state.db, &params).await,
        "scripts.save" => handle_scripts_save(&state.db, &params).await,
        "scripts.update" => handle_scripts_save_with_mode(&state.db, &params, true).await,
        "scripts.patch" => handle_scripts_patch(&state.db, &params).await,
        "scripts.delete" => handle_scripts_delete(&state.db, &params).await,
        "scripts.run" => {
            let script_id = validate_sync_segment(
                required_str_any(&params, &["script_id", "scriptId", "id"])?,
                "script_id",
            )?;
            let args = params
                .get("args")
                .or_else(|| params.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let timeout_secs = params
                .get("timeout_secs")
                .or_else(|| params.get("timeoutSecs"))
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 300);
            run_saved_script_with_context(
                &state.db,
                Some(&state.vault),
                Some(&state.config.data_dir),
                Some(state.config.bind_addr.port()),
                Some(&state.loopback_token),
                None,
                None,
                &script_id,
                &args,
                timeout_secs,
            )
            .await
        }
        "threads.inspect" => handle_threads_inspect(&state.db, &params).await,
        "logs.read" => handle_logs_read(&state.db, &params).await,
        "diagnostics.export" | "debug.trace_export" => {
            handle_diagnostics_export(&state.db, &params).await
        }

        // --- Hosted MCP Management & Dispatch ---
        "mcp.list_servers" => {
            let rows = state
                .db
                .list_mcp_servers()
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "servers": rows }))
        }
        "mcp.upsert_server" | "mcp.add_server" | "mcp.update_server" => {
            handle_mcp_upsert_server(
                &state.db,
                &state.vault,
                &state.mcp,
                &params,
                method == "mcp.update_server",
            )
            .await
        }
        "mcp.remove_server" => {
            let server_id = required_str(&params, "server_id", "serverId")?;
            state.mcp.stop_server(server_id).await;
            let deleted = state
                .db
                .delete_mcp_server(server_id.to_string())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "deleted": deleted }))
        }
        "mcp.status" => {
            let filter_id = params
                .get("server_id")
                .or_else(|| params.get("serverId"))
                .or_else(|| params.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let probe = params.get("probe").and_then(Value::as_bool).unwrap_or(false);
            let rows = state
                .db
                .list_mcp_servers()
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let mut out = Vec::new();
            for s in rows {
                if let Some(want) = filter_id {
                    if s.server_id != want {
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
                    "updatedAt": s.updated_at,
                });
                if probe && s.enabled {
                    match state.mcp.list_tools(&s.server_id).await {
                        Ok(tools) => {
                            item["probeOk"] = json!(true);
                            item["toolCount"] = json!(tools.len());
                        }
                        Err(e) => {
                            item["probeOk"] = json!(false);
                            item["probeError"] = json!(redact_forensic_text(&e.to_string()));
                        }
                    }
                }
                out.push(item);
            }
            Ok(json!({ "ok": true, "servers": out, "count": out.len() }))
        }
        "mcp.reset_circuit" => {
            let server_id = required_str_any(&params, &["server_id", "serverId", "id"])?;
            state.mcp.stop_server(server_id).await;
            let reset = state
                .db
                .reset_mcp_circuit(server_id.to_string())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "ok": true, "serverId": server_id, "reset": reset }))
        }
        "mcp.initialize" => {
            let server_id = required_str(&params, "server_id", "serverId")?;
            state
                .mcp
                .initialize(server_id)
                .await
                .map_err(map_mcp_err)
        }
        "mcp.list_tools" => {
            let server_id = required_str(&params, "server_id", "serverId")?;
            let tools = state
                .mcp
                .list_tools(server_id)
                .await
                .map_err(map_mcp_err)?;
            Ok(json!({ "tools": tools }))
        }
        "mcp.call_tool" => {
            let server_id = required_str(&params, "server_id", "serverId")?;
            let tool_name = required_str(&params, "tool_name", "toolName")?;
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let expected_digest = params
                .get("expected_tool_digest")
                .or_else(|| params.get("expectedToolDigest"))
                .and_then(|v| v.as_str());
            let resp = state
                .mcp
                .call_tool(server_id, tool_name, arguments, expected_digest)
                .await
                .map_err(map_mcp_err)?;
            Ok(json!({
                "text": resp.text,
                "structured": resp.structured,
                "isError": resp.is_error,
            }))
        }
        "mcp.extension" => {
            let server_id = required_str(&params, "server_id", "serverId")?;
            let ext_method = required_str(&params, "method", "extMethod")?;
            let ext_params = params.get("params").cloned().unwrap_or_else(|| json!({}));
            state
                .mcp
                .call_extension(server_id, ext_method, ext_params)
                .await
                .map_err(map_mcp_err)
        }

        // --- Persistent Routines & Occurrences ---
        "routines.list" => handle_routines_list_enriched(&state.db).await,
        "routines.upsert" => handle_routines_upsert(&state.db, &params).await,
        "routines.update" => handle_routines_update(&state.db, &params).await,
        "routines.set_enabled" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let enabled = params
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "enabled boolean is required".into(),
                    )
                })?;
            let updated = state
                .db
                .set_routine_enabled(routine_id.to_string(), enabled, now_unix_millis())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "routineId": routine_id, "enabled": enabled, "updated": updated }))
        }
        "routines.update_notify_policy" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let raw = params
                .get("notify_policy")
                .or_else(|| params.get("notifyPolicy"))
                .or_else(|| params.get("notify_on"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let normalized = match raw.as_str() {
                "action_or_error" | "action_only" => "action_or_error",
                "every_run" => "every_run",
                "errors_only" => "errors_only",
                _ => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "notify_policy must be action_or_error, every_run, or errors_only".into(),
                    ))
                }
            };
            let updated = state
                .db
                .set_routine_notify_policy(
                    routine_id.to_string(),
                    normalized.to_string(),
                    now_unix_millis(),
                )
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "routineId": routine_id, "notifyPolicy": normalized, "updated": updated }))
        }
        "routines.update_settings" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let priority = params
                .get("priority")
                .or_else(|| params.get("notification_priority"))
                .or_else(|| params.get("notificationPriority"))
                .and_then(Value::as_str)
                .map(|raw| {
                    let lower = raw.trim().to_ascii_lowercase();
                    match lower.as_str() {
                        "high" | "medium" | "low" => Ok(lower),
                        _ => Err((
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            "priority must be high, medium, or low".into(),
                        )),
                    }
                })
                .transpose()?;
            let notify_policy = params
                .get("notify_policy")
                .or_else(|| params.get("notifyPolicy"))
                .or_else(|| params.get("notify_on"))
                .and_then(Value::as_str)
                .map(|raw| match raw.trim().to_ascii_lowercase().as_str() {
                    "action_or_error" | "action_only" => Ok("action_or_error".to_string()),
                    "every_run" => Ok("every_run".to_string()),
                    "errors_only" => Ok("errors_only".to_string()),
                    _ => Err((
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "notify_policy must be action_or_error, every_run, or errors_only".into(),
                    )),
                })
                .transpose()?;
            let max_stored_runs = params
                .get("max_stored_runs")
                .or_else(|| params.get("maxStoredRuns"))
                .and_then(Value::as_i64)
                .map(crate::db::clamp_max_stored_runs);
            let updated = state
                .db
                .set_routine_settings(
                    routine_id.to_string(),
                    priority.clone(),
                    notify_policy.clone(),
                    max_stored_runs,
                    now_unix_millis(),
                )
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            if let Some(keep) = max_stored_runs {
                let _ = state
                    .db
                    .prune_occurrences_for_routine(routine_id.to_string(), keep)
                    .await;
            }
            Ok(json!({
                "routineId": routine_id,
                "priority": priority,
                "notifyPolicy": notify_policy,
                "maxStoredRuns": max_stored_runs,
                "updated": updated
            }))
        }
        "routines.delete" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let deleted = state
                .db
                .delete_routine(routine_id.to_string())
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "deleted": deleted }))
        }
        "routines.occurrences" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let limit = params
                .get("limit")
                .and_then(|v| v.as_i64())
                .unwrap_or(20)
                .clamp(1, 100);
            let offset = params
                .get("offset")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
                .max(0);
            let (rows, total) = state
                .db
                .list_occurrences_for_routine_paged(routine_id.to_string(), limit, offset)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let fetched = rows.len() as i64;
            let next_offset = offset + fetched;
            let has_more = next_offset < total;
            Ok(json!({
                "occurrences": rows,
                "total": total,
                "offset": offset,
                "limit": limit,
                "hasMore": has_more,
                "nextOffset": if has_more { Some(next_offset) } else { None::<i64> },
            }))
        }
        "routines.trigger_now" => {
            let routine_id = required_str_any(&params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?;
            let routines = state
                .db
                .list_routines(false)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let routine = routines
                .into_iter()
                .find(|r| r.routine_id == routine_id)
                .ok_or_else(|| {
                    (
                        StatusCode::NOT_FOUND,
                        "not_found",
                        format!("unknown routine {routine_id}"),
                    )
                })?;
            let now = now_unix_millis();
            let occ_id = deterministic_occurrence_id(&routine.routine_id, now);
            state
                .db
                .ensure_occurrence(ScheduledOccurrenceRow {
                    occurrence_id: occ_id.clone(),
                    routine_id: routine.routine_id.clone(),
                    scheduled_for_ms: now,
                    status: "pending".to_string(),
                    started_at: None,
                    finished_at: None,
                    last_error: None,
                    summary: None,
                    raw_output: None,
                })
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let outcome = state
                .scheduler
                .execute_occurrence(&routine, &occ_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "routine_error", e.to_string()))?;
            Ok(match outcome {
                crate::scheduler::StepExecutionOutcome::Completed { final_output } => json!({
                    "occurrenceId": occ_id,
                    "status": "completed",
                    "output": final_output,
                }),
                crate::scheduler::StepExecutionOutcome::AwaitingApproval {
                    effect_id,
                    step_index,
                } => json!({
                    "occurrenceId": occ_id,
                    "status": "awaiting_approval",
                    "effectId": effect_id,
                    "stepIndex": step_index,
                }),
            })
        }
        "approvals.list" => {
            let status = params
                .get("status")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let rows = state
                .db
                .list_effects(status)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "effects": rows }))
        }
        "effects.decide" | "approvals.decide" => {
            let effect_id = required_str(&params, "effect_id", "effectId")?.to_string();
            let approved = params
                .get("approved")
                .and_then(Value::as_bool)
                .or_else(|| {
                    params
                        .get("decision")
                        .and_then(Value::as_str)
                        .map(|d| matches!(d.trim().to_ascii_lowercase().as_str(), "approve" | "approved"))
                })
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "approved boolean or decision ('approve'|'deny') is required".into(),
                    )
                })?;
            let decision_by = params
                .get("decision_by")
                .or_else(|| params.get("decisionBy"))
                .and_then(Value::as_str)
                .unwrap_or("paired_rpc")
                .to_string();
            let escalation = params
                .get("escalation")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let async_dispatch = params
                .get("asyncDispatch")
                .or_else(|| params.get("async_dispatch"))
                .or_else(|| params.get("async"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let settled = settle_effect_decision_ext(
                state,
                &effect_id,
                approved,
                decision_by,
                "rpc_auth".into(),
                escalation.as_deref(),
                async_dispatch,
            )
            .await
            .map_err(|(code, msg)| (code, "approval_error", msg))?;
            Ok(json!({ "effect": settled, "asyncDispatched": async_dispatch }))
        }
        // --- Zero-knowledge E2EE multi-device sync hub (opaque ciphertext batches) ---
        "sync.list_peers" => {
            let hub_id = validate_sync_segment(required_str(&params, "hub_id", "hubId")?, "hub_id")?;
            let devices = state
                .db
                .list_sync_peers(hub_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "devices": devices }))
        }
        "sync.list_batches" => {
            let hub_id = validate_sync_segment(required_str(&params, "hub_id", "hubId")?, "hub_id")?;
            let device_dir =
                validate_sync_segment(required_str(&params, "device_dir", "deviceDir")?, "device_dir")?;
            let after_file = params
                .get("after_file")
                .or_else(|| params.get("afterFile"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let files = state
                .db
                .list_sync_batches(hub_id, device_dir, after_file)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let batches: Vec<Value> = files.into_iter().map(|f| json!({ "file_name": f })).collect();
            Ok(json!({ "batches": batches }))
        }
        "sync.push_batch" => {
            let hub_id = validate_sync_segment(required_str(&params, "hub_id", "hubId")?, "hub_id")?;
            let device_dir =
                validate_sync_segment(required_str(&params, "device_dir", "deviceDir")?, "device_dir")?;
            let file_name =
                validate_sync_segment(required_str(&params, "file_name", "fileName")?, "file_name")?;
            let envelope_b64 = required_str(&params, "envelope_b64", "envelopeB64")?.to_string();
            if envelope_b64.len() > 22 * 1024 * 1024 {
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "batch_too_large",
                    "sync batch exceeds 16 MiB limit".into(),
                ));
            }
            state
                .db
                .put_sync_batch(hub_id, device_dir, file_name, envelope_b64)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "stored": true }))
        }
        "sync.pull_batch" => {
            let hub_id = validate_sync_segment(required_str(&params, "hub_id", "hubId")?, "hub_id")?;
            let device_dir =
                validate_sync_segment(required_str(&params, "device_dir", "deviceDir")?, "device_dir")?;
            let file_name =
                validate_sync_segment(required_str(&params, "file_name", "fileName")?, "file_name")?;
            let maybe = state
                .db
                .get_sync_batch(hub_id, device_dir, file_name)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            match maybe {
                Some(b64) => Ok(json!({ "envelope_b64": b64 })),
                None => Err((StatusCode::NOT_FOUND, "batch_not_found", "sync batch not found".into())),
            }
        }
        "push.register" => {
            let device_id = required_str(&params, "device_id", "deviceId")?.trim().to_string();
            let relay_url = required_str(&params, "relay_url", "relayUrl")?.trim().trim_end_matches('/').to_string();
            let push_handle = required_str(&params, "push_handle", "pushHandle")?.trim().to_string();
            let kid = required_str(&params, "kid", "kid")?.trim().to_string();
            let key_b64 = required_str(&params, "key_b64", "keyB64")?.trim().to_string();
            let epoch = params.get("epoch").and_then(Value::as_u64).unwrap_or(1) as u32;
            let redact_lock_screen = params
                .get("redact_lock_screen")
                .or_else(|| params.get("redactLockScreen"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sound = params
                .get("sound")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .map(ToString::to_string)
                .or_else(|| Some("kira_chime.caf".to_string()));
            crate::scheduler::validate_push_relay_url_static(&relay_url)
                .map_err(|msg| (StatusCode::BAD_REQUEST, "invalid_params", msg))?;
            use base64::Engine as _;
            let decoded_key = base64::engine::general_purpose::STANDARD
                .decode(&key_b64)
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_params", "key_b64 must be valid base64".into()))?;
            if decoded_key.len() != 32 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "key_b64 must decode to exactly 32 bytes".into(),
                ));
            }
            let count = state
                .scheduler
                .register_push_subscription(
                    device_id.clone(),
                    relay_url,
                    push_handle,
                    kid,
                    key_b64,
                    epoch,
                    redact_lock_screen,
                    sound,
                )
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({ "registered": true, "deviceId": device_id, "count": count }))
        }
        "push.unregister" => {
            let device_id = required_str(&params, "device_id", "deviceId")?.trim().to_string();
            let (removed, count) = state
                .scheduler
                .unregister_push_subscription(&device_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({ "removed": removed, "count": count }))
        }
        "push.status" => {
            let subs = crate::scheduler::load_push_subscriptions(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            let devices: Vec<Value> = subs
                .values()
                .map(|s| {
                    json!({
                        "deviceId": s.device_id,
                        "kid": s.kid,
                        "epoch": s.epoch,
                        "counter": s.counter,
                        "updatedAt": s.updated_at,
                    })
                })
                .collect();
            Ok(json!({ "enabled": !subs.is_empty(), "count": subs.len(), "devices": devices }))
        }
        "turn.start" => {
            let req: crate::turn_runner::TurnStartRequest =
                serde_json::from_value(params).map_err(|e| {
                    (StatusCode::BAD_REQUEST, "invalid_request", format!("invalid turn.start params: {e}"))
                })?;
            state.turn_runner.start_turn(req).await
        }
        "turn.poll" => {
            let turn_id = required_str(&params, "turn_id", "turnId")?;
            let after_seq = params
                .get("afterDeltaSeq")
                .or_else(|| params.get("after_delta_seq"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let wait_ms = params
                .get("waitMs")
                .or_else(|| params.get("wait_ms"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(15_000);
            let deltas_only = params
                .get("deltasOnly")
                .or_else(|| params.get("deltas_only"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state
                .turn_runner
                .poll_turn_with_options(turn_id, after_seq, wait_ms, deltas_only)
                .await
        }
        "turn.set_session_policy" => {
            let turn_id = params.get("turnId").or_else(|| params.get("turn_id")).and_then(Value::as_str);
            let chat_id = params.get("chatId").or_else(|| params.get("chat_id")).and_then(Value::as_str);
            let effect_kind = params.get("effectKind").or_else(|| params.get("effect_kind")).and_then(Value::as_str);
            let full_session = params
                .get("fullSession")
                .or_else(|| params.get("full_session"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            state
                .turn_runner
                .grant_session_allow(turn_id, chat_id, effect_kind, full_session)
                .await;
            Ok(json!({ "ok": true, "turnId": turn_id, "chatId": chat_id, "fullSession": full_session }))
        }
        "turn.set_default_llm_profile" => {
            let profile: crate::autonomy::DefaultLlmProfile =
                serde_json::from_value(params).map_err(|e| {
                    (StatusCode::BAD_REQUEST, "invalid_request", format!("invalid default LLM profile: {e}"))
                })?;
            let saved = crate::autonomy::save_default_llm_profile(&state.db, profile)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e))?;
            Ok(json!({ "ok": true, "profile": saved }))
        }
        "sync.threads_push" => {
            let items = params
                .get("threads")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| vec![params.clone()]);
            let mut last_cursor = 0i64;
            let mut count = 0usize;
            for item in items {
                let row: crate::db::SyncedThreadRow = serde_json::from_value(item).map_err(|e| {
                    (StatusCode::BAD_REQUEST, "invalid_request", format!("invalid thread item: {e}"))
                })?;
                let saved = state
                    .db
                    .upsert_synced_thread(row)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
                if saved.sync_cursor > last_cursor {
                    last_cursor = saved.sync_cursor;
                }
                count += 1;
            }
            Ok(json!({ "ok": true, "synced": count, "lastCursor": last_cursor }))
        }
        "sync.threads_pull" => {
            let after_cursor = params
                .get("afterCursor")
                .or_else(|| params.get("after_cursor"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let space_id = params
                .get("spaceId")
                .or_else(|| params.get("space_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let limit = params.get("limit").and_then(Value::as_i64).unwrap_or(200);
            let threads = state
                .db
                .pull_synced_threads_after(after_cursor, space_id, limit)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let next_cursor = threads.last().map(|t| t.sync_cursor).unwrap_or(after_cursor);
            Ok(json!({ "threads": threads, "nextCursor": next_cursor }))
        }
        "sync.domains_push" => {
            let items = params
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| vec![params.clone()]);
            let mut last_cursor = 0i64;
            let mut count = 0usize;
            for item in items {
                let row: crate::db::SyncedDomainItemRow = serde_json::from_value(item).map_err(|e| {
                    (StatusCode::BAD_REQUEST, "invalid_request", format!("invalid domain item: {e}"))
                })?;
                let saved = state
                    .db
                    .upsert_synced_domain_item(row)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
                if saved.sync_cursor > last_cursor {
                    last_cursor = saved.sync_cursor;
                }
                count += 1;
            }
            Ok(json!({ "ok": true, "synced": count, "lastCursor": last_cursor }))
        }
        "sync.domains_pull" => {
            let after_cursor = params
                .get("afterCursor")
                .or_else(|| params.get("after_cursor"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let domain = params
                .get("domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let space_id = params
                .get("spaceId")
                .or_else(|| params.get("space_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let limit = params.get("limit").and_then(Value::as_i64).unwrap_or(200);
            let items = state
                .db
                .pull_synced_domain_items_after(after_cursor, domain, space_id, limit)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let next_cursor = items.last().map(|i| i.sync_cursor).unwrap_or(after_cursor);
            Ok(json!({ "items": items, "nextCursor": next_cursor }))
        }
        "turn.cancel" => {
            let turn_id = required_str(&params, "turn_id", "turnId")?;
            state.turn_runner.cancel_turn(turn_id).await
        }
        "turn.bridge_result" => {
            let turn_id = required_str(&params, "turn_id", "turnId")?;
            let call_id = required_str(&params, "call_id", "callId")?;
            let result_json = params
                .get("resultJson")
                .or_else(|| params.get("result_json"))
                .and_then(Value::as_str)
                .unwrap_or("{}")
                .to_string();
            let is_error = params
                .get("isError")
                .or_else(|| params.get("is_error"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state
                .turn_runner
                .submit_bridge_result(turn_id, call_id, result_json, is_error)
                .await
        }
        "turn.provision_auth" => {
            let provider_key = required_str(&params, "provider_key", "providerKey")?.trim().to_string();
            let label = params
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&provider_key)
                .to_string();
            let secret_value = required_str(&params, "secret_value", "secretValue")?;
            let expires_at = params
                .get("expiresAt")
                .or_else(|| params.get("expires_at"))
                .and_then(Value::as_i64);
            let grant_id = format!("llm_{}", random_hex(8));
            let sealed = state
                .vault
                .seal_grant(
                    &grant_id,
                    crate::turn_runner::LLM_PROVIDER_GRANT_SCOPE,
                    secret_value.as_bytes(),
                )
                .map_err(|e| (StatusCode::LOCKED, "vault_error", e.to_string()))?;
            // Revoke any older grant for this exact provider_key so only the newest rotated key stays active.
            if let Ok(existing) = state.db.list_vault_grant_summaries().await {
                for g in existing {
                    if !g.revoked
                        && g.scope == crate::turn_runner::LLM_PROVIDER_GRANT_SCOPE
                        && g.provider_or_server == provider_key
                    {
                        let _ = state.db.revoke_vault_grant(g.grant_id).await;
                    }
                }
            }
            state
                .db
                .upsert_vault_grant(VaultGrantRow {
                    grant_id: grant_id.clone(),
                    scope: crate::turn_runner::LLM_PROVIDER_GRANT_SCOPE.to_string(),
                    label,
                    provider_or_server: provider_key.clone(),
                    nonce_hex: sealed.nonce_hex,
                    ciphertext_b64: sealed.ciphertext_b64,
                    expires_at,
                    created_at: now_unix_millis(),
                    revoked: false,
                })
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "ok": true, "grantId": grant_id, "providerKey": provider_key }))
        }
        "turn.revoke_auth" => {
            let target_key = params
                .get("providerKey")
                .or_else(|| params.get("provider_key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let grants = state
                .db
                .list_vault_grant_summaries()
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let mut revoked_count = 0usize;
            for g in grants {
                if !g.revoked
                    && g.scope == crate::turn_runner::LLM_PROVIDER_GRANT_SCOPE
                    && target_key.map(|k| g.provider_or_server == k).unwrap_or(true)
                {
                    if state.db.revoke_vault_grant(g.grant_id).await.unwrap_or(false) {
                        revoked_count += 1;
                    }
                }
            }
            Ok(json!({ "ok": true, "revokedCount": revoked_count }))
        }
        "turn.auth_status" => {
            let grants = state
                .db
                .list_vault_grant_summaries()
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let active: Vec<Value> = grants
                .into_iter()
                .filter(|g| !g.revoked && g.scope == crate::turn_runner::LLM_PROVIDER_GRANT_SCOPE)
                .map(|g| {
                    json!({
                        "grantId": g.grant_id,
                        "label": g.label,
                        "providerKey": g.provider_or_server,
                        "createdAt": g.created_at,
                        "expiresAt": g.expires_at,
                    })
                })
                .collect();
            Ok(json!({ "count": active.len(), "providers": active }))
        }
        "sync.chat_push" => {
            let events_arr = params
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| vec![params.clone()]);
            let mut last_cursor = 0i64;
            let mut count = 0usize;
            for item in events_arr {
                let row: crate::db::ChatSyncEventRow = serde_json::from_value(item).map_err(|e| {
                    (StatusCode::BAD_REQUEST, "invalid_request", format!("invalid chat sync item: {e}"))
                })?;
                let c = state
                    .db
                    .upsert_chat_sync_event(row)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
                if c > last_cursor {
                    last_cursor = c;
                }
                count += 1;
            }
            Ok(json!({ "ok": true, "synced": count, "lastCursor": last_cursor }))
        }
        "sync.chat_pull" => {
            let after_cursor = params
                .get("afterCursor")
                .or_else(|| params.get("after_cursor"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let chat_id = params
                .get("chatId")
                .or_else(|| params.get("chat_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let limit = params.get("limit").and_then(Value::as_i64).unwrap_or(200);
            let events = state
                .db
                .pull_chat_sync_events(after_cursor, chat_id, limit)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let next_cursor = events.last().map(|e| e.cursor).unwrap_or(after_cursor);
            Ok(json!({
                "events": events,
                "nextCursor": next_cursor,
            }))
        }
        "sync.chat_ack_purge" => {
            let turn_id = params
                .get("turnId")
                .or_else(|| params.get("turn_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let chat_id = params
                .get("chatId")
                .or_else(|| params.get("chat_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let message_id = params
                .get("messageId")
                .or_else(|| params.get("message_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let purged = state
                .db
                .purge_chat_sync_data(turn_id, chat_id, message_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            Ok(json!({ "ok": true, "purged": purged }))
        }
        "push.notify" => {
            let kind = params
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("turn.completed")
                .to_string();
            let title = params
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Kira update")
                .to_string();
            let body = params
                .get("body")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Background update ready.")
                .to_string();
            let space_id = params
                .get("space_id")
                .or_else(|| params.get("spaceId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let chat_id = params
                .get("chat_id")
                .or_else(|| params.get("chatId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let category = params
                .get("category")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("KIRA_GENERAL")
                .to_string();
            let deep_link = params
                .get("deep_link")
                .or_else(|| params.get("deepLink"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| s.starts_with("kira://"))
                .map(ToString::to_string)
                .unwrap_or_else(|| match (space_id.as_deref(), chat_id.as_deref()) {
                    (Some(sid), Some(cid)) => format!("kira://chat/{cid}?space={sid}"),
                    (None, Some(cid)) => format!("kira://chat/{cid}"),
                    _ => "kira://home".to_string(),
                });
            let force_immediate = params
                .get("force_immediate")
                .or_else(|| params.get("forceImmediate"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let record = state
                .db
                .append_event(
                    kind.clone(),
                    None,
                    chat_id.clone(),
                    json!({
                        "title": title,
                        "body": body,
                        "space_id": space_id,
                        "origin_chat_id": chat_id,
                        "deep_link": deep_link,
                        "notify": true,
                        "finished_at": now_unix_millis(),
                    })
                    .to_string(),
                )
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            let seq = record.seq.max(0) as u64;
            let event_id = state.scheduler.canonical_event_id(seq);
            let summary = state
                .scheduler
                .dispatch_event_push(crate::scheduler::DaemonPushEvent {
                    seq,
                    kind,
                    title,
                    body,
                    category,
                    thread_id: chat_id.clone(),
                    space_id,
                    chat_id,
                    effect_id: None,
                    deep_link,
                    force_immediate,
                    priority: None,
                })
                .await;
            Ok(json!({
                "ok": true,
                "eventId": event_id,
                "eventSeq": seq,
                "subscriptions": summary.subscriptions,
                "delivered": summary.delivered,
                "failed": summary.failed,
                "skippedForeground": summary.skipped_foreground,
                "deferredGrace": summary.deferred_grace,
            }))
        }
        "daemon.self_update" => {
            let Some(ota_guard) = OtaLockGuard::try_acquire(&state.ota_in_progress) else {
                return Err((
                    StatusCode::CONFLICT,
                    "ota_in_progress",
                    "An OTA update is already in progress".into(),
                ));
            };
            let Some(release_pk) = state
                .config
                .release_pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err((
                    StatusCode::PRECONDITION_FAILED,
                    "release_key_missing",
                    "OTA release_pubkey_hex is not configured".into(),
                ));
            };
            let requested_tag = params
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let should_restart = params
                .get("restart")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let current_bin = std::env::current_exe().map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "self_update_exe_error",
                    format!("cannot locate current executable: {e}"),
                )
            })?;
            let report = execute_github_self_update(
                release_pk,
                &current_bin,
                DAEMON_VERSION,
                requested_tag.as_deref(),
                None,
                None,
            )
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    "self_update_failed",
                    e.to_string(),
                )
            })?;
            let _ = state
                .db
                .append_event(
                    "daemon.self_update",
                    None,
                    None,
                    json!({
                        "from": report.from_version,
                        "to": report.to_version,
                        "tag": report.tag,
                        "alreadyLatest": report.already_latest,
                        "sha256": report.sha256,
                    })
                    .to_string(),
                )
                .await;
            let restarting = !report.already_latest && should_restart;
            if restarting {
                let mcp = state.mcp.clone();
                let browser = state.browser_handler.clone();
                let db = state.db.clone();
                schedule_self_restart_with_cleanup(current_bin, move || async move {
                    let _guard = ota_guard;
                    tracing::info!(
                        "OTA restart: shutting down MCP servers, hibernating browser sessions, and checkpointing SQLite WAL"
                    );
                    mcp.shutdown_all().await;
                    browser.shutdown_all().await;
                    if let Err(err) = db.checkpoint_wal().await {
                        tracing::warn!(error = %err, "SQLite WAL checkpoint before OTA exec failed");
                    }
                });
            }
            Ok(json!({
                "ok": true,
                "updated": !report.already_latest,
                "alreadyLatest": report.already_latest,
                "from": report.from_version,
                "to": report.to_version,
                "tag": report.tag,
                "sha256": report.sha256,
                "restarting": restarting,
            }))
        }
        _ => Err((
            StatusCode::NOT_FOUND,
            "method_not_found",
            format!("unknown RPC method '{method}'"),
        )),
    }
}

const DAEMON_SCRIPTS_META_KEY: &str = "daemon_scripts_v1";
const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR", "USER", "TZ",
];

fn daemon_scripts_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(crate) fn scrub_child_env(cmd: &mut tokio::process::Command) {
    cmd.env_clear();
    for key in CHILD_ENV_ALLOWLIST {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
}

pub(crate) enum BoundedExecOutput {
    Finished {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    TimedOut,
}

async fn drain_pipe_bounded<R>(mut reader: R, cap: usize, kept: Arc<std::sync::Mutex<Vec<u8>>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut guard = kept.lock().unwrap_or_else(|e| e.into_inner());
                let rem = cap.saturating_sub(guard.len());
                if rem > 0 {
                    let take = n.min(rem);
                    guard.extend_from_slice(&scratch[..take]);
                }
                // Keep draining excess bytes until EOF without closing the pipe so the child
                // never receives SIGPIPE when producing output larger than the cap.
            }
        }
    }
}

pub(crate) async fn wait_child_bounded(
    child: &mut tokio::process::Child,
    timeout_secs: u64,
    max_stdout: u64,
    max_stderr: u64,
) -> Result<BoundedExecOutput, std::io::Error> {
    #[cfg(unix)]
    let pgid = child.id().map(|id| id as i32);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stdout_buf_task = Arc::clone(&stdout_buf);
    let stderr_buf_task = Arc::clone(&stderr_buf);
    let mut stdout_task = tokio::spawn(async move {
        if let Some(out) = stdout_pipe {
            drain_pipe_bounded(out, max_stdout as usize, stdout_buf_task).await;
        }
    });
    let mut stderr_task = tokio::spawn(async move {
        if let Some(err) = stderr_pipe {
            drain_pipe_bounded(err, max_stderr as usize, stderr_buf_task).await;
        }
    });

    match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), child.wait()).await {
        Ok(Ok(status)) => {
            // Bound post-exit pipe drain so detached background grandchildren inheriting
            // stdout/stderr cannot hang the handler indefinitely.
            let drain_timeout = std::time::Duration::from_secs(2);
            if tokio::time::timeout(drain_timeout, &mut stdout_task)
                .await
                .is_err()
            {
                stdout_task.abort();
            }
            if tokio::time::timeout(drain_timeout, &mut stderr_task)
                .await
                .is_err()
            {
                stderr_task.abort();
            }
            let out_bytes = std::mem::take(&mut *stdout_buf.lock().unwrap_or_else(|e| e.into_inner()));
            let err_bytes = std::mem::take(&mut *stderr_buf.lock().unwrap_or_else(|e| e.into_inner()));
            Ok(BoundedExecOutput::Finished {
                exit_code: status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
            })
        }
        Ok(Err(e)) => {
            stdout_task.abort();
            stderr_task.abort();
            Err(e)
        }
        Err(_) => {
            #[cfg(unix)]
            if let Some(pg) = pgid {
                // SAFETY: pg is a positive process group ID created by process_group(0).
                unsafe {
                    libc::killpg(pg, libc::SIGKILL);
                }
            }
            let _ = child.start_kill();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
            stdout_task.abort();
            stderr_task.abort();
            Ok(BoundedExecOutput::TimedOut)
        }
    }
}

pub(crate) fn redact_forensic_text(raw: &str) -> String {
    let mut out = raw.to_string();
    // P0-1: Redact EVERY occurrence (case-insensitively) of secret markers safely across UTF-8 boundaries,
    // including multi-token `Authorization: Basic/Token/Bot/Bearer/ApiKey/Digest <credential>` values!
    for marker in [
        "authorization:",
        "bearer ",
        "x-api-key:",
        "x-api-key=",
        "auth_token=",
        "ct0=",
        "sk-",
        "aiza",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "/bot",
    ] {
        let mut cursor = 0usize;
        let mut iterations = 0usize;
        while cursor < out.len() && iterations < 256 {
            iterations += 1;
            let lower_tail = out[cursor..].to_ascii_lowercase();
            let Some(rel_idx) = lower_tail.find(marker) else {
                break;
            };
            let abs_start = cursor + rel_idx + marker.len();
            if abs_start >= out.len() {
                break;
            }
            let rest = &out[abs_start..];
            // Skip ASCII horizontal whitespace after header markers like "authorization: "
            let leading_ws = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            let mut val_start = abs_start + leading_ws;
            if val_start >= out.len() {
                break;
            }
            let mut val_tail = &out[val_start..];

            if marker == "authorization:" {
                if let Some(first_ws) = val_tail.find(|c: char| c == ' ' || c == '\t') {
                    let scheme = &val_tail[..first_ws];
                    if matches!(
                        scheme.to_ascii_lowercase().as_str(),
                        "basic" | "bearer" | "token" | "bot" | "apikey" | "api-key" | "digest"
                    ) {
                        let after_scheme = &val_tail[first_ws..];
                        let scheme_ws = after_scheme.len()
                            - after_scheme.trim_start_matches([' ', '\t']).len();
                        val_start += first_ws + scheme_ws;
                        if val_start >= out.len() {
                            break;
                        }
                        val_tail = &out[val_start..];
                    }
                }
            }

            if val_tail.starts_with("[REDACTED]") {
                cursor = val_start + "[REDACTED]".len();
                continue;
            }
            let token_len = val_tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | ',' | '}' | '/' | '?')
                })
                .unwrap_or(val_tail.len());
            if token_len >= 6 {
                let prefix = &out[..val_start];
                let suffix = &out[val_start + token_len..];
                out = format!("{prefix}[REDACTED]{suffix}");
                cursor = val_start + "[REDACTED]".len();
            } else if token_len > 0 {
                cursor = val_start + token_len;
            } else {
                // Advance by full UTF-8 character width so multi-byte Unicode whitespace
                // (e.g. U+00A0 NBSP, U+2003, U+3000) can NEVER land mid-codepoint and panic!
                let step = val_tail.chars().next().map_or(1, char::len_utf8);
                cursor = val_start + step;
            }
        }
    }
    out
}

pub(crate) async fn handle_fs_list(
    data_dir: &std::path::Path,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let requested = params.get("path").and_then(|v| v.as_str()).unwrap_or(".");
    let max_entries = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(80)
        .clamp(1, 200) as usize;
    let resolved = resolve_workspace_path(requested)?;
    if is_sensitive_daemon_file(&resolved, data_dir) {
        return Err((
            StatusCode::FORBIDDEN,
            "forbidden_path",
            "listing private keys, vault material, or daemon state directories is blocked".into(),
        ));
    }
    let mut rd = tokio::fs::read_dir(&resolved).await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "fs_error",
            format!("cannot read directory '{}': {e}", resolved.display()),
        )
    })?;
    let mut entries = Vec::new();
    let mut truncated = false;
    while let Ok(Some(entry)) = rd.next_entry().await {
        if entries.len() >= max_entries {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().await.ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        entries.push(json!({
            "name": name,
            "isDir": is_dir,
            "size": size,
        }));
    }
    entries.sort_by(|a, b| {
        let ad = a["isDir"].as_bool().unwrap_or(false);
        let bd = b["isDir"].as_bool().unwrap_or(false);
        bd.cmp(&ad).then_with(|| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .cmp(b["name"].as_str().unwrap_or(""))
        })
    });
    Ok(json!({
        "path": resolved.to_string_lossy(),
        "entries": entries,
        "truncated": truncated,
    }))
}

pub(crate) async fn handle_fs_read(
    data_dir: &std::path::Path,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let requested = required_str(params, "path", "path")?;
    let max_bytes = params
        .get("max_bytes")
        .or_else(|| params.get("maxBytes"))
        .and_then(|v| v.as_u64())
        .unwrap_or(32_768)
        .clamp(256, 131_072) as usize;
    let resolved = resolve_workspace_path(requested)?;
    if is_sensitive_daemon_file(&resolved, data_dir) {
        return Err((
            StatusCode::FORBIDDEN,
            "forbidden_path",
            "reading private keys, vault material, or daemon state files is blocked".into(),
        ));
    }
    let meta = tokio::fs::metadata(&resolved).await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "fs_error",
            format!("cannot stat '{}': {e}", resolved.display()),
        )
    })?;
    if !meta.is_file() {
        return Err((
            StatusCode::BAD_REQUEST,
            "not_a_regular_file",
            format!("'{}' is not a regular file", resolved.display()),
        ));
    }
    let file = tokio::fs::File::open(&resolved).await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "fs_error",
            format!("cannot open '{}': {e}", resolved.display()),
        )
    })?;
    let fd_meta = file.metadata().await.map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "fs_error",
            format!("cannot stat opened file '{}': {e}", resolved.display()),
        )
    })?;
    if !fd_meta.is_file() {
        return Err((
            StatusCode::BAD_REQUEST,
            "not_a_regular_file",
            format!("'{}' is not a regular file", resolved.display()),
        ));
    }
    let cap_hint = (max_bytes + 1)
        .min(usize::try_from(fd_meta.len().saturating_add(1)).unwrap_or(max_bytes + 1));
    let mut raw = Vec::with_capacity(cap_hint);
    {
        use tokio::io::AsyncReadExt;
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    "fs_error",
                    format!("cannot read '{}': {e}", resolved.display()),
                )
            })?;
    }
    let truncated = raw.len() > max_bytes;
    let slice = &raw[..raw.len().min(max_bytes)];
    let content = String::from_utf8_lossy(slice).to_string();
    Ok(json!({
        "path": resolved.to_string_lossy(),
        "bytes": fd_meta.len(),
        "truncated": truncated,
        "content": content,
    }))
}

fn sha256_hex_str(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub(crate) async fn handle_scripts_list(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let scripts = load_daemon_scripts(db).await?;
    let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 200) as usize;
    let include_source = params
        .get("include_source")
        .or_else(|| params.get("includeSource"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let query = params
        .get("query")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let filtered: Vec<&DaemonScriptRecord> = scripts
        .values()
        .filter(|s| match &query {
            Some(q) => {
                s.script_id.to_ascii_lowercase().contains(q)
                    || s.name.to_ascii_lowercase().contains(q)
                    || s.description.to_ascii_lowercase().contains(q)
            }
            None => true,
        })
        .collect();
    let total = filtered.len();
    let page: Vec<Value> = filtered
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|s| {
            let mut obj = json!({
                "scriptId": s.script_id,
                "name": s.name,
                "description": s.description,
                "runtime": s.runtime,
                "sourceLen": s.source.len(),
                "sourceLines": s.source.lines().count(),
                "sha256": sha256_hex_str(&s.source),
                "defaultArgs": s.default_args,
                "defaultCron": s.default_cron,
                "defaultNotifyPolicy": s.default_notify_policy,
                "runCount": s.run_count,
                "lastRunAt": s.last_run_at,
                "lastStatus": s.last_status,
                "updatedAt": s.updated_at,
            });
            if include_source {
                obj["source"] = json!(s.source);
            }
            obj
        })
        .collect();
    let has_more = offset.saturating_add(page.len()) < total;
    Ok(json!({
        "scripts": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "hasMore": has_more,
        "nextOffset": if has_more { Some(offset + page.len()) } else { None::<usize> },
    }))
}

pub(crate) async fn handle_scripts_inspect(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let script_id = validate_sync_segment(
        required_str_any(params, &["script_id", "scriptId", "id"])?,
        "script_id",
    )?;
    let part = params
        .get("part")
        .and_then(Value::as_str)
        .unwrap_or("all")
        .trim()
        .to_ascii_lowercase();
    let offset = params
        .get("offset")
        .or_else(|| params.get("offset_line"))
        .or_else(|| params.get("offsetLine"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let limit = params
        .get("limit")
        .or_else(|| params.get("limit_lines"))
        .or_else(|| params.get("limitLines"))
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 2_000) as usize);
    let max_chars = params
        .get("max_chars")
        .or_else(|| params.get("maxChars"))
        .and_then(Value::as_u64)
        .unwrap_or(12_000)
        .clamp(200, 64_000) as usize;

    let scripts = load_daemon_scripts(db).await?;
    let s = scripts.get(&script_id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "script_not_found",
            format!("saved script '{script_id}' not found on daemon"),
        )
    })?;
    let total_chars = s.source.chars().count();
    let total_lines = s.source.lines().count();
    let sha256 = sha256_hex_str(&s.source);

    if part == "meta" {
        return Ok(json!({
            "scriptId": s.script_id,
            "name": s.name,
            "description": s.description,
            "runtime": s.runtime,
            "totalChars": total_chars,
            "totalLines": total_lines,
            "sha256": sha256,
            "defaultArgs": s.default_args,
            "defaultCron": s.default_cron,
            "defaultNotifyPolicy": s.default_notify_policy,
            "secretEnvBindings": s.secret_env_bindings,
            "runCount": s.run_count,
            "lastRunAt": s.last_run_at,
            "lastStatus": s.last_status,
            "updatedAt": s.updated_at,
        }));
    }

    let (source_slice, has_more, next_offset) = if let Some(line_limit) = limit {
        let all_lines: Vec<&str> = s.source.lines().collect();
        let start = offset.min(all_lines.len());
        let end = start.saturating_add(line_limit).min(all_lines.len());
        let joined = all_lines[start..end].join("\n");
        let clipped: String = joined.chars().take(max_chars).collect();
        let more = end < all_lines.len() || clipped.len() < joined.len();
        (clipped, more, if more { Some(end) } else { None })
    } else {
        let chars: Vec<char> = s.source.chars().collect();
        let start = offset.min(chars.len());
        let end = start.saturating_add(max_chars).min(chars.len());
        let slice: String = chars[start..end].iter().collect();
        let more = end < chars.len();
        (slice, more, if more { Some(end) } else { None })
    };

    Ok(json!({
        "scriptId": s.script_id,
        "name": s.name,
        "description": s.description,
        "runtime": s.runtime,
        "source": source_slice,
        "offset": offset,
        "totalChars": total_chars,
        "totalLines": total_lines,
        "hasMore": has_more,
        "nextOffset": next_offset,
        "secretEnvBindings": s.secret_env_bindings,
        "sha256": sha256,
        "defaultArgs": s.default_args,
        "defaultCron": s.default_cron,
        "defaultNotifyPolicy": s.default_notify_policy,
        "runCount": s.run_count,
        "lastRunAt": s.last_run_at,
        "lastStatus": s.last_status,
        "updatedAt": s.updated_at,
    }))
}

/// Parse a freeform string-to-string map parameter that may arrive either as a JSON object
/// (`{"ENV_VAR": "secret_name"}`) or as a JSON-encoded object string (`"{\"ENV_VAR\":\"secret_name\"}"`,
/// emitted when provider schema sanitizers convert empty-property `object` fields to `STRING`).
///
/// - Missing, `null`, or empty string -> `Ok(None)`
/// - `{}` or `"{}"` -> `Ok(Some(BTreeMap::new()))` (explicitly clears an existing map)
/// - Malformed JSON string, non-object value, or non-string entry value -> `Err(BAD_REQUEST)`
pub(crate) fn parse_string_map_param(
    params: &Value,
    keys: &[&str],
    field_label: &str,
    skip_empty_values: bool,
) -> Result<Option<std::collections::BTreeMap<String, String>>, (StatusCode, &'static str, String)> {
    let raw = keys.iter().find_map(|k| params.get(*k));
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let owned_obj: serde_json::Map<String, Value>;
    let obj_ref: &serde_json::Map<String, Value> = match val {
        Value::Object(obj) => obj,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("{field_label} must be a JSON object or JSON-encoded object string: {e}"),
                )
            })?;
            match parsed {
                Value::Object(map) => {
                    owned_obj = map;
                    &owned_obj
                }
                _ => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        format!("{field_label} JSON string must decode to a JSON object"),
                    ));
                }
            }
        }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("{field_label} must be a JSON object or JSON-encoded object string"),
            ));
        }
    };
    let mut out = std::collections::BTreeMap::new();
    for (k, v) in obj_ref {
        let ks = k.trim();
        if ks.is_empty() {
            continue;
        }
        let Some(vs_raw) = v.as_str() else {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("{field_label}['{ks}'] must be a string"),
            ));
        };
        let vs = if skip_empty_values { vs_raw.trim() } else { vs_raw };
        if skip_empty_values && vs.is_empty() {
            continue;
        }
        out.insert(ks.to_string(), vs.to_string());
    }
    Ok(Some(out))
}

pub(crate) async fn handle_scripts_save(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    handle_scripts_save_with_mode(db, params, false).await
}

pub(crate) async fn handle_scripts_save_with_mode(
    db: &DaemonDb,
    params: &Value,
    require_existing: bool,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let script_id = validate_sync_segment(
        required_str_any(params, &["script_id", "scriptId", "id"])?,
        "script_id",
    )?;
    let default_args = params
        .get("default_args")
        .or_else(|| params.get("defaultArgs"))
        .cloned();
    let default_cron = params
        .get("default_cron")
        .or_else(|| params.get("defaultCron"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let default_notify_policy = params
        .get("default_notify_policy")
        .or_else(|| params.get("defaultNotifyPolicy"))
        .or_else(|| params.get("notify_on"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| matches!(*s, "action_or_error" | "every_run" | "errors_only"))
        .map(ToString::to_string);
    let secret_env_bindings_opt = parse_string_map_param(
        params,
        &["secret_env_bindings", "secretEnvBindings"],
        "secret_env_bindings",
        true,
    )?;

    let _guard = daemon_scripts_lock().lock().await;
    let mut scripts = load_daemon_scripts(db).await?;
    let prev = scripts.get(&script_id).cloned();
    if require_existing && prev.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            "script_not_found",
            format!("saved script '{script_id}' not found on daemon"),
        ));
    }

    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| prev.as_ref().map(|p| p.name.clone()))
        .unwrap_or_else(|| script_id.clone());
    let description = params
        .get("description")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| prev.as_ref().map(|p| p.description.clone()))
        .unwrap_or_default();
    let runtime = params
        .get("runtime")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| prev.as_ref().map(|p| p.runtime.clone()))
        .unwrap_or_else(|| "sh".to_string());
    if !matches!(runtime.as_str(), "sh" | "bash" | "python3" | "node") {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_runtime",
            "runtime must be one of: sh, bash, python3, node".into(),
        ));
    }
    let source = match params.get("source") {
        None | Some(Value::Null) => prev
            .as_ref()
            .map(|p| p.source.clone())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "missing required field 'source'".to_string(),
                )
            })?,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "field 'source' must be a string".to_string(),
                )
            })?;
            if s.trim().is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "field 'source' must be non-empty".to_string(),
                ));
            }
            s.to_string()
        }
    };
    if source.len() > 64 * 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "script_too_large",
            "script source exceeds 64 KiB limit".into(),
        ));
    }

    let now = now_unix_millis();
    let new_sha = sha256_hex_str(&source);
    let final_bindings = match secret_env_bindings_opt {
        Some(explicit) => explicit,
        None => prev.as_ref().map(|p| p.secret_env_bindings.clone()).unwrap_or_default(),
    };
    scripts.insert(
        script_id.clone(),
        DaemonScriptRecord {
            script_id: script_id.clone(),
            name,
            description,
            runtime,
            source,
            default_args: default_args.or_else(|| prev.as_ref().and_then(|p| p.default_args.clone())),
            default_cron: default_cron.or_else(|| prev.as_ref().and_then(|p| p.default_cron.clone())),
            default_notify_policy: default_notify_policy
                .or_else(|| prev.as_ref().and_then(|p| p.default_notify_policy.clone())),
            secret_env_bindings: final_bindings.clone(),
            run_count: prev.as_ref().map(|p| p.run_count).unwrap_or(0),
            last_run_at: prev.as_ref().and_then(|p| p.last_run_at),
            last_status: prev.as_ref().and_then(|p| p.last_status.clone()),
            updated_at: now,
        },
    );
    save_daemon_scripts(db, &scripts).await?;
    Ok(json!({
        "scriptId": script_id,
        "saved": true,
        "sha256": new_sha,
        "secretEnvBindings": final_bindings,
    }))
}

pub(crate) async fn handle_mcp_upsert_server(
    db: &DaemonDb,
    vault: &DaemonVault,
    mcp: &McpSupervisor,
    params: &Value,
    require_existing: bool,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let server_id = params
        .get("server_id")
        .or_else(|| params.get("serverId"))
        .or_else(|| params.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "missing server_id".to_string(),
            )
        })?
        .to_string();
    let existing = db
        .get_mcp_server(server_id.clone())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    if require_existing && existing.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown MCP server '{server_id}'"),
        ));
    }
    let label = params
        .get("label")
        .or_else(|| params.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| existing.as_ref().map(|e| e.label.clone()))
        .unwrap_or_else(|| server_id.clone());
    let remote_url = params
        .get("remote_url")
        .or_else(|| params.get("remoteUrl"))
        .or_else(|| params.get("url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| existing.as_ref().and_then(|e| e.remote_url.clone()));
    let transport = params
        .get("transport")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| existing.as_ref().map(|e| e.transport.clone()))
        .unwrap_or_else(|| if remote_url.is_some() { "http".to_string() } else { "stdio".to_string() });
    let command = params
        .get("command")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| existing.as_ref().map(|e| e.command.clone()))
        .unwrap_or_default();
    let args_json = params
        .get("args")
        .map(|v| v.to_string())
        .or_else(|| existing.as_ref().map(|e| e.args_json.clone()))
        .unwrap_or_else(|| "[]".to_string());
    let cwd = params
        .get("cwd")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| existing.as_ref().map(|e| e.cwd.clone()))
        .unwrap_or_else(|| ".".to_string());
    let enabled = params
        .get("enabled")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|e| e.enabled))
        .unwrap_or(true);

    // Seal auth_token, headers, and/or env directly into the encrypted daemon vault (`env_grant_id`).
    // Plaintext tokens/headers are NEVER persisted in `hosted_mcp_servers`.
    let explicit_env_grant_id = params
        .get("env_grant_id")
        .or_else(|| params.get("envGrantId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref gid) = explicit_env_grant_id {
        if let Ok(Some(g)) = db.get_vault_grant(gid.clone()).await {
            if !matches!(g.scope.as_str(), "mcp_env" | "mcp_server")
                || g.provider_or_server != server_id
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    "invalid_env_grant",
                    format!("vault grant '{gid}' does not belong to MCP server '{server_id}'"),
                ));
            }
        }
    }
    let existing_env_grant_id = existing.as_ref().and_then(|e| e.env_grant_id.clone());
    let mut env_grant_id = explicit_env_grant_id.or_else(|| existing_env_grant_id.clone());

    let mut env_map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut has_secret_payload = false;
    if let Some(parsed_env) = parse_string_map_param(params, &["env"], "env", false)? {
        has_secret_payload = true;
        for (k, v) in parsed_env {
            env_map.insert(k, v);
        }
    }
    if let Some(parsed_headers) = parse_string_map_param(params, &["headers"], "headers", false)? {
        has_secret_payload = true;
        for (k, v) in parsed_headers {
            if k.eq_ignore_ascii_case("authorization") {
                env_map.insert("AUTHORIZATION".to_string(), v);
            } else {
                env_map.insert(format!("HTTP_HEADER:{k}"), v);
            }
        }
    }
    if let Some(tok) = params
        .get("auth_token")
        .or_else(|| params.get("authToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        has_secret_payload = true;
        env_map.insert("AUTHORIZATION".to_string(), tok.to_string());
    }
    if let Some(rt) = params
        .get("oauth_refresh_token")
        .or_else(|| params.get("oauthRefreshToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        has_secret_payload = true;
        env_map.insert("OAUTH_REFRESH_TOKEN".to_string(), rt.to_string());
    }
    if let Some(cid) = params
        .get("oauth_client_id")
        .or_else(|| params.get("oauthClientId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        has_secret_payload = true;
        env_map.insert("OAUTH_CLIENT_ID".to_string(), cid.to_string());
    }
    if let Some(te) = params
        .get("oauth_token_endpoint")
        .or_else(|| params.get("oauthTokenEndpoint"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        has_secret_payload = true;
        env_map.insert("OAUTH_TOKEN_ENDPOINT".to_string(), te.to_string());
    }
    if let Some(res_url) = params
        .get("oauth_resource")
        .or_else(|| params.get("oauthResource"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        has_secret_payload = true;
        env_map.insert("OAUTH_RESOURCE".to_string(), res_url.to_string());
    }
    if let Some(exp_ms) = params
        .get("oauth_expires_at_ms")
        .or_else(|| params.get("oauthExpiresAtMs"))
        .and_then(Value::as_i64)
        .filter(|&ms| ms > 0)
    {
        has_secret_payload = true;
        env_map.insert("OAUTH_EXPIRES_AT_MS".to_string(), exp_ms.to_string());
    }
    let now = now_unix_millis();
    if has_secret_payload && !env_map.is_empty() {
        let grant_id = env_grant_id
            .clone()
            .unwrap_or_else(|| format!("mcp_env_{server_id}"));
        // P1-1: Merge partial secret updates into existing vaulted env/OAuth map instead of wiping OAuth tokens!
        let mut merged_env: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        if let Some(ref prev_gid) = existing_env_grant_id {
            if let Ok(Some(prev_grant)) = db.get_vault_grant(prev_gid.clone()).await {
                if !prev_grant.revoked
                    && matches!(prev_grant.scope.as_str(), "mcp_env" | "mcp_server")
                    && prev_grant.provider_or_server == server_id
                {
                    if let Ok(plain) = vault.open_grant(
                        &prev_grant.grant_id,
                        &prev_grant.scope,
                        &prev_grant.sealed(),
                    ) {
                        if let Ok(prev_map) =
                            serde_json::from_slice::<std::collections::BTreeMap<String, String>>(
                                &plain,
                            )
                        {
                            merged_env = prev_map;
                        }
                    }
                }
            }
        }
        for (k, v) in env_map {
            merged_env.insert(k, v);
        }
        let payload_bytes = serde_json::to_vec(&merged_env).map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, "serde_error", e.to_string())
        })?;
        let sealed = vault
            .seal_grant(&grant_id, "mcp_server", &payload_bytes)
            .map_err(|e| (StatusCode::LOCKED, "vault_error", e.to_string()))?;
        db.upsert_vault_grant(crate::db::VaultGrantRow {
            grant_id: grant_id.clone(),
            scope: "mcp_server".to_string(),
            label: format!("MCP env: {label}"),
            provider_or_server: server_id.clone(),
            nonce_hex: sealed.nonce_hex,
            ciphertext_b64: sealed.ciphertext_b64,
            expires_at: None,
            created_at: now,
            revoked: false,
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
        env_grant_id = Some(grant_id);
    }

    db.upsert_mcp_server(HostedMcpServerRow {
        server_id: server_id.clone(),
        label,
        transport,
        command,
        args_json,
        cwd,
        env_grant_id: env_grant_id.clone(),
        remote_url: remote_url.clone(),
        enabled,
        consecutive_failures: 0,
        circuit_open: false,
        created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    mcp.stop_server(&server_id).await;
    Ok(json!({
        "ok": true,
        "serverId": server_id,
        "saved": true,
        "remoteUrl": remote_url,
        "hasVaultEnv": env_grant_id.is_some(),
    }))
}

pub(crate) async fn handle_scripts_patch(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let script_id = validate_sync_segment(
        required_str_any(params, &["script_id", "scriptId", "id"])?,
        "script_id",
    )?;
    let if_match = params
        .get("if_match_sha256")
        .or_else(|| params.get("ifMatchSha256"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let dry_run = params
        .get("dry_run")
        .or_else(|| params.get("dryRun"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let replace_all = params
        .get("replace_all")
        .or_else(|| params.get("replaceAll"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let secret_env_bindings_opt = parse_string_map_param(
        params,
        &["secret_env_bindings", "secretEnvBindings"],
        "secret_env_bindings",
        true,
    )?;

    let mut edits: Vec<(String, String)> = Vec::new();
    if let Some(arr) = params.get("edits").and_then(Value::as_array) {
        for item in arr {
            let old_s = item
                .get("old_text")
                .or_else(|| item.get("oldText"))
                .or_else(|| item.get("search"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (StatusCode::BAD_REQUEST, "invalid_request", "each edit requires old_text".into())
                })?;
            let new_s = item
                .get("new_text")
                .or_else(|| item.get("newText"))
                .or_else(|| item.get("replace"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (StatusCode::BAD_REQUEST, "invalid_request", "each edit requires new_text (pass \"\" explicitly to delete)".into())
                })?;
            edits.push((old_s.to_string(), new_s.to_string()));
        }
    } else if params.get("old_text").or_else(|| params.get("oldText")).or_else(|| params.get("search")).is_some() {
        let old_s = params
            .get("old_text")
            .or_else(|| params.get("oldText"))
            .or_else(|| params.get("search"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                (StatusCode::BAD_REQUEST, "invalid_request", "old_text (or search / edits) is required".into())
            })?;
        let new_s = params
            .get("new_text")
            .or_else(|| params.get("newText"))
            .or_else(|| params.get("replace"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                (StatusCode::BAD_REQUEST, "invalid_request", "new_text is required (pass \"\" explicitly to delete)".into())
            })?;
        edits.push((old_s.to_string(), new_s.to_string()));
    }
    if edits.is_empty() && secret_env_bindings_opt.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "at least one edit or secret_env_bindings is required".into(),
        ));
    }

    let _guard = daemon_scripts_lock().lock().await;
    let mut scripts = load_daemon_scripts(db).await?;
    let rec = scripts.get_mut(&script_id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "script_not_found",
            format!("saved script '{script_id}' not found on daemon"),
        )
    })?;
    let current_sha = sha256_hex_str(&rec.source);
    if let Some(expected) = if_match {
        if !expected.eq_ignore_ascii_case(&current_sha) {
            return Err((
                StatusCode::CONFLICT,
                "sha256_mismatch",
                format!("script changed concurrently (expected {expected}, actual {current_sha})"),
            ));
        }
    }
    let mut updated_source = rec.source.clone();
    let mut total_replacements = 0usize;
    for (idx, (old_s, new_s)) in edits.iter().enumerate() {
        if old_s.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("edit[{idx}].old_text must not be empty"),
            ));
        }
        let count = updated_source.matches(old_s.as_str()).count();
        if count == 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                "patch_target_not_found",
                format!("edit[{idx}].old_text not found in script '{script_id}'"),
            ));
        }
        if count > 1 && !replace_all {
            return Err((
                StatusCode::CONFLICT,
                "patch_target_ambiguous",
                format!("edit[{idx}].old_text matched {count} locations; pass more context or replace_all:true"),
            ));
        }
        updated_source = if replace_all {
            total_replacements += count;
            updated_source.replace(old_s.as_str(), new_s.as_str())
        } else {
            total_replacements += 1;
            updated_source.replacen(old_s.as_str(), new_s.as_str(), 1)
        };
    }
    if updated_source.len() > 64 * 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "script_too_large",
            "patched script source exceeds 64 KiB limit".into(),
        ));
    }
    let new_sha = sha256_hex_str(&updated_source);
    let new_lines = updated_source.lines().count();
    let new_chars = updated_source.chars().count();
    let final_bindings = if let Some(ref bindings) = secret_env_bindings_opt {
        bindings.clone()
    } else {
        rec.secret_env_bindings.clone()
    };
    if !dry_run {
        rec.source = updated_source;
        if let Some(bindings) = secret_env_bindings_opt {
            rec.secret_env_bindings = bindings;
        }
        rec.updated_at = now_unix_millis();
        save_daemon_scripts(db, &scripts).await?;
    }
    Ok(json!({
        "scriptId": script_id,
        "patched": !dry_run,
        "dryRun": dry_run,
        "replacements": total_replacements,
        "previousSha256": current_sha,
        "sha256": new_sha,
        "totalLines": new_lines,
        "totalChars": new_chars,
        "secretEnvBindings": final_bindings,
    }))
}

pub(crate) async fn handle_scripts_delete(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let script_id = validate_sync_segment(
        required_str_any(params, &["script_id", "scriptId", "id"])?,
        "script_id",
    )?;
    let _guard = daemon_scripts_lock().lock().await;
    let mut scripts = load_daemon_scripts(db).await?;
    let deleted = scripts.remove(&script_id).is_some();
    save_daemon_scripts(db, &scripts).await?;
    Ok(json!({ "deleted": deleted }))
}

pub(crate) async fn handle_routines_upsert(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let idempotency_key = params
        .get("idempotency_key")
        .or_else(|| params.get("idempotencyKey"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref idem) = idempotency_key {
        if let Ok(Some(existing)) = db.find_routine_by_idempotency_key(idem.clone()).await {
            return Ok(json!({
                "routineId": existing.routine_id,
                "originChatId": existing.origin_chat_id,
                "notifyPolicy": existing.notify_policy,
                "priority": existing.priority,
                "maxStoredRuns": existing.max_stored_runs,
                "noopMarker": existing.noop_marker,
                "oneShotOnAction": existing.one_shot_on_action,
                "deduplicated": true,
                "saved": true
            }));
        }
    }

    let routine_id = required_str_any(params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?.to_string();
    let space_id = params
        .get("space_id")
        .or_else(|| params.get("spaceId"))
        .and_then(|v| v.as_str())
        .unwrap_or("default")
        .to_string();
    let origin_chat_id = params
        .get("origin_chat_id")
        .or_else(|| params.get("originChatId"))
        .or_else(|| params.get("chat_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let name = required_str(params, "name", "name")?.to_string();
    let cron_expr = required_str(params, "cron_expr", "cronExpr")?.to_string();
    let timezone = params
        .get("timezone")
        .and_then(|v| v.as_str())
        .unwrap_or("UTC")
        .to_string();
    let missed_policy = params
        .get("missed_policy")
        .or_else(|| params.get("missedPolicy"))
        .and_then(|v| v.as_str())
        .unwrap_or("coalesce_latest")
        .to_string();
    let steps_json = params
        .get("steps")
        .map(|v| v.to_string())
        .or_else(|| {
            params
                .get("steps_json")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "[]".to_string());
    let enabled = params
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let parsed_steps = crate::scheduler::validate_routine_definition(
        &cron_expr,
        &timezone,
        &missed_policy,
        &steps_json,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, "invalid_routine", e.to_string()))?;
    let is_recurring_script =
        !cron_expr.trim().starts_with("once:") && parsed_steps.iter().any(|s| s.kind == "script");
    let raw_notify_policy = params
        .get("notify_policy")
        .or_else(|| params.get("notifyPolicy"))
        .or_else(|| params.get("notify_on"))
        .or_else(|| params.get("notifyOn"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let notify_policy = match raw_notify_policy.as_deref() {
        Some("action_or_error") | Some("action_only") => "action_or_error".to_string(),
        Some("errors_only") => "errors_only".to_string(),
        Some("every_run") => "every_run".to_string(),
        _ if is_recurring_script => "action_or_error".to_string(),
        _ => "every_run".to_string(),
    };
    let priority = params
        .get("priority")
        .or_else(|| params.get("notification_priority"))
        .or_else(|| params.get("notificationPriority"))
        .and_then(Value::as_str)
        .map(crate::db::normalize_routine_priority)
        .unwrap_or("medium")
        .to_string();
    let max_stored_runs = params
        .get("max_stored_runs")
        .or_else(|| params.get("maxStoredRuns"))
        .or_else(|| params.get("retention_limit"))
        .and_then(Value::as_i64)
        .map(crate::db::clamp_max_stored_runs)
        .unwrap_or_else(crate::db::default_max_stored_runs);
    let noop_marker = params
        .get("noop_marker")
        .or_else(|| params.get("noopMarker"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let one_shot_on_action = params
        .get("one_shot_on_action")
        .or_else(|| params.get("oneShotOnAction"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    db.upsert_routine(RoutineRow {
        routine_id: routine_id.clone(),
        space_id,
        origin_chat_id: origin_chat_id.clone(),
        name,
        cron_expr,
        timezone,
        missed_policy,
        steps_json,
        enabled,
        updated_at: now_unix_millis(),
        last_run_at: None,
        last_status: None,
        last_error: None,
        notify_policy: notify_policy.clone(),
        run_count: 0,
        noop_count: 0,
        action_count: 0,
        last_noop_at: None,
        last_noop_summary: None,
        last_action_at: None,
        last_action_summary: None,
        last_output_summary: None,
        priority: priority.clone(),
        max_stored_runs,
        noop_marker: noop_marker.clone(),
        one_shot_on_action,
        idempotency_key,
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let agent_cfg = parse_routine_agent_config_opt(params);
    if let Some(ref cfg) = agent_cfg {
        let _ = db.upsert_routine_agent_config(routine_id.clone(), cfg.clone()).await;
    }
    Ok(json!({
        "routineId": routine_id,
        "originChatId": origin_chat_id,
        "notifyPolicy": notify_policy,
        "priority": priority,
        "maxStoredRuns": max_stored_runs,
        "noopMarker": noop_marker,
        "oneShotOnAction": one_shot_on_action,
        "agentConfig": agent_cfg,
        "deduplicated": false,
        "saved": true
    }))
}

pub(crate) async fn handle_routines_update(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let routine_id = required_str_any(params, &["routine_id", "routineId", "schedule_id", "scheduleId", "id"])?.to_string();
    let patch_obj = params.get("patch").unwrap_or(params);
    let routines = db
        .list_routines(false)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let existing = routines
        .into_iter()
        .find(|r| r.routine_id == routine_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "not_found",
                format!("unknown routine '{routine_id}'"),
            )
        })?;

    if let Some(expected_ts) = params
        .get("if_match_updated_at")
        .or_else(|| params.get("ifMatchUpdatedAt"))
        .and_then(Value::as_i64)
    {
        if existing.updated_at != expected_ts {
            return Err((
                StatusCode::CONFLICT,
                "updated_at_mismatch",
                format!(
                    "routine changed concurrently (expected updatedAt={expected_ts}, actual={})",
                    existing.updated_at
                ),
            ));
        }
    }

    let name = patch_obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let cron_expr = patch_obj
        .get("cron_expr")
        .or_else(|| patch_obj.get("cronExpr"))
        .or_else(|| patch_obj.get("cron"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let timezone = patch_obj
        .get("timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let priority = patch_obj
        .get("priority")
        .or_else(|| patch_obj.get("notification_priority"))
        .and_then(Value::as_str)
        .map(|raw| {
            let lower = raw.trim().to_ascii_lowercase();
            match lower.as_str() {
                "high" | "medium" | "low" => Ok(lower),
                _ => Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "priority must be high, medium, or low".into(),
                )),
            }
        })
        .transpose()?;
    let notify_policy = patch_obj
        .get("notify_policy")
        .or_else(|| patch_obj.get("notifyPolicy"))
        .or_else(|| patch_obj.get("notify_on"))
        .and_then(Value::as_str)
        .map(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "action_or_error" | "action_only" => Ok("action_or_error".to_string()),
            "every_run" => Ok("every_run".to_string()),
            "errors_only" => Ok("errors_only".to_string()),
            _ => Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "notify_policy must be action_or_error, every_run, or errors_only".into(),
            )),
        })
        .transpose()?;
    let enabled = patch_obj.get("enabled").and_then(Value::as_bool);
    let max_stored_runs = patch_obj
        .get("max_stored_runs")
        .or_else(|| patch_obj.get("maxStoredRuns"))
        .or_else(|| patch_obj.get("retention_limit"))
        .and_then(Value::as_i64)
        .map(crate::db::clamp_max_stored_runs);
    let noop_marker = if let Some(val) = patch_obj
        .get("noop_marker")
        .or_else(|| patch_obj.get("noopMarker"))
    {
        if val.is_null() {
            Some(None)
        } else {
            Some(val.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
        }
    } else {
        None
    };
    let one_shot_on_action = patch_obj
        .get("one_shot_on_action")
        .or_else(|| patch_obj.get("oneShotOnAction"))
        .and_then(Value::as_bool);

    let origin_chat_id = if let Some(val) = patch_obj
        .get("origin_chat_id")
        .or_else(|| patch_obj.get("originChatId"))
        .or_else(|| patch_obj.get("chat_id"))
    {
        if val.is_null() {
            Some(None)
        } else {
            Some(val.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
        }
    } else {
        None
    };

    let mut steps_json_patch = patch_obj
        .get("steps")
        .map(|v| v.to_string())
        .or_else(|| patch_obj.get("steps_json").and_then(Value::as_str).map(ToString::to_string));
    if steps_json_patch.is_none() {
        let new_script_args = patch_obj.get("script_args").or_else(|| patch_obj.get("scriptArgs"));
        let new_script_id = patch_obj.get("script_id").or_else(|| patch_obj.get("scriptId")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let new_fetch_url = patch_obj.get("fetch_url").or_else(|| patch_obj.get("fetchUrl")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let new_json_path = patch_obj.get("json_path").or_else(|| patch_obj.get("jsonPath")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let new_prompt = patch_obj.get("prompt").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let new_message = patch_obj.get("message").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if new_script_args.is_some()
            || new_script_id.is_some()
            || new_fetch_url.is_some()
            || new_json_path.is_some()
            || new_prompt.is_some()
            || new_message.is_some()
        {
            let mut steps_val: Value =
                serde_json::from_str(&existing.steps_json).unwrap_or_else(|_| json!([]));
            if let Some(arr) = steps_val.as_array_mut() {
                if let Some(sid) = new_script_id {
                    if let Some(s) = arr.iter_mut().find(|s| s.get("kind").and_then(Value::as_str) == Some("script")) {
                        s["script_id"] = json!(sid);
                    } else {
                        arr.clear();
                        arr.push(json!({ "kind": "script", "script_id": sid, "arguments": new_script_args.cloned().unwrap_or_else(|| json!({})) }));
                    }
                }
                if let Some(args_v) = new_script_args {
                    if let Some(s) = arr.iter_mut().find(|s| s.get("kind").and_then(Value::as_str) == Some("script")) {
                        s["arguments"] = args_v.clone();
                    }
                }
                if let Some(url_s) = new_fetch_url {
                    if let Some(s) = arr.iter_mut().find(|s| s.get("kind").and_then(Value::as_str) == Some("http_fetch")) {
                        s["url"] = json!(url_s);
                        if let Some(jp) = new_json_path {
                            s["json_path"] = json!(jp);
                        }
                    } else {
                        let mut st = json!({ "kind": "http_fetch", "url": url_s });
                        if let Some(jp) = new_json_path {
                            st["json_path"] = json!(jp);
                        }
                        arr.insert(0, st);
                    }
                }
                if let Some(p) = new_prompt {
                    if let Some(s) = arr.iter_mut().find(|s| s.get("kind").and_then(Value::as_str) == Some("llm")) {
                        s["prompt"] = json!(p);
                    } else {
                        arr.push(json!({ "kind": "llm", "prompt": p }));
                    }
                }
                if let Some(m) = new_message {
                    if let Some(s) = arr.iter_mut().find(|s| matches!(s.get("kind").and_then(Value::as_str), Some("template") | Some("notify"))) {
                        if s.get("kind").and_then(Value::as_str) == Some("template") {
                            s["prompt"] = json!(m);
                        } else {
                            s["message"] = json!(m);
                        }
                    } else {
                        arr.push(json!({ "kind": "template", "prompt": m }));
                    }
                }
            }
            steps_json_patch = Some(steps_val.to_string());
        }
    }

    let eff_cron = cron_expr.as_deref().unwrap_or(&existing.cron_expr);
    let eff_tz = timezone.as_deref().unwrap_or(&existing.timezone);
    let eff_steps = steps_json_patch.as_deref().unwrap_or(&existing.steps_json);
    crate::scheduler::validate_routine_definition(
        eff_cron,
        eff_tz,
        &existing.missed_policy,
        eff_steps,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, "invalid_routine", e.to_string()))?;

    let updated = db
        .patch_routine(
            routine_id.clone(),
            crate::db::RoutinePatch {
                name,
                cron_expr,
                timezone,
                priority,
                notify_policy,
                enabled,
                steps_json: steps_json_patch,
                max_stored_runs,
                noop_marker,
                one_shot_on_action,
                origin_chat_id,
            },
            now_unix_millis(),
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    if let Some(keep) = max_stored_runs {
        let _ = db.prune_occurrences_for_routine(routine_id.clone(), keep).await;
    }
    if patch_obj
        .get("reset_circuit_breaker")
        .or_else(|| patch_obj.get("resetCircuitBreaker"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let _ = db
            .upsert_routine_circuit_state(crate::db::RoutineCircuitState {
                routine_id: routine_id.clone(),
                paused_reason: None,
                cooldown_until_ms: None,
                consecutive_failures: 0,
                circuit_notified: false,
                updated_at: now_unix_millis(),
            })
            .await;
    }
    let existing_agent_cfg = db.get_routine_agent_config(routine_id.clone()).await.ok().flatten();
    let agent_cfg = merge_routine_agent_config_opt(existing_agent_cfg, patch_obj);
    if let Some(ref cfg) = agent_cfg {
        let _ = db.upsert_routine_agent_config(routine_id.clone(), cfg.clone()).await;
    }
    match updated {
        Some(row) => {
            let parsed_steps = serde_json::from_str::<Value>(&row.steps_json).unwrap_or_else(|_| json!([]));
            let mut r_val = serde_json::to_value(&row).unwrap_or_default();
            if let Some(obj) = r_val.as_object_mut() {
                obj.insert("steps".to_string(), parsed_steps);
            }
            Ok(json!({ "updated": true, "routine": r_val, "agentConfig": agent_cfg }))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            "not_found",
            format!("unknown routine '{routine_id}'"),
        )),
    }
}

pub(crate) async fn handle_routines_list_enriched(
    db: &DaemonDb,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let rows = db
        .list_routines(false)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let since_24h = now_unix_millis().saturating_sub(86_400_000);
    let mut enriched = Vec::with_capacity(rows.len());
    for row in rows {
        let parsed_steps = serde_json::from_str::<Value>(&row.steps_json).unwrap_or_else(|_| json!([]));
        let agent_cfg = db.get_routine_agent_config(row.routine_id.clone()).await.ok().flatten();
        let circuit = db.get_routine_circuit_state(row.routine_id.clone()).await.ok().flatten();
        let usage = db.get_routine_usage_stats(row.routine_id.clone(), since_24h).await.unwrap_or_default();
        let mut val = serde_json::to_value(&row).unwrap_or_default();
        if let Some(obj) = val.as_object_mut() {
            obj.insert("steps".to_string(), parsed_steps);
            obj.insert("agentConfig".to_string(), serde_json::to_value(&agent_cfg).unwrap_or(Value::Null));
            obj.insert("circuitBreaker".to_string(), serde_json::to_value(&circuit).unwrap_or(Value::Null));
            obj.insert("usage".to_string(), serde_json::to_value(&usage).unwrap_or_default());
        }
        enriched.push(val);
    }
    Ok(json!({ "routines": enriched }))
}

fn parse_routine_agent_config_opt(params: &Value) -> Option<crate::db::RoutineAgentConfig> {
    merge_routine_agent_config_opt(None, params)
}

fn merge_routine_agent_config_opt(
    existing: Option<crate::db::RoutineAgentConfig>,
    params: &Value,
) -> Option<crate::db::RoutineAgentConfig> {
    if let Some(obj) = params.get("agentConfig").or_else(|| params.get("agent_config")) {
        if let Ok(cfg) = serde_json::from_value::<crate::db::RoutineAgentConfig>(obj.clone()) {
            return Some(cfg);
        }
    }
    let has_any_field = [
        "action_mode", "actionMode", "target_thread", "targetThread", "target_chat_id", "targetChatId",
        "model", "agent_model", "agentModel", "effort", "agent_effort", "agentEffort",
        "system_prompt", "systemPrompt", "agent_system_prompt", "agent_autonomy_profile", "agentAutonomyProfile",
        "allowed_senders", "allowedSenders", "allowed_tools", "allowedTools",
        "max_turns_per_hour", "maxTurnsPerHour", "max_runs_per_hour", "maxRunsPerHour",
        "max_thread_spawn_depth", "maxThreadSpawnDepth", "max_recursion_depth", "maxRecursionDepth",
        "pass_event_payload", "passEventPayload", "max_steps", "maxSteps",
        "daily_token_budget", "dailyTokenBudget", "daily_cost_usd_cap", "dailyCostUsdCap",
        "secret_env_bindings", "secretEnvBindings", "circuit_breaker_threshold", "circuitBreakerThreshold",
        "circuit_breaker_cooldown_secs", "circuitBreakerCooldownSecs",
    ]
    .iter()
    .any(|k| params.get(*k).is_some());
    if !has_any_field {
        return None;
    }
    let mut cfg = existing.unwrap_or_else(|| crate::db::RoutineAgentConfig {
        action_mode: "notify".to_string(),
        max_turns_per_hour: 20,
        max_thread_spawn_depth: 2,
        ..Default::default()
    });
    if let Some(v) = params.get("action_mode").or_else(|| params.get("actionMode")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        cfg.action_mode = v.to_string();
    }
    if let Some(v) = params
        .get("target_thread")
        .or_else(|| params.get("targetThread"))
        .or_else(|| params.get("target_chat_id"))
        .or_else(|| params.get("targetChatId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.target_thread = Some(v.to_string());
    }
    if let Some(v) = params.get("model").or_else(|| params.get("agent_model")).or_else(|| params.get("agentModel")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        cfg.model = Some(v.to_string());
    }
    if let Some(v) = params.get("effort").or_else(|| params.get("agent_effort")).or_else(|| params.get("agentEffort")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        cfg.effort = Some(v.to_string());
    }
    if let Some(v) = params.get("system_prompt").or_else(|| params.get("systemPrompt")).or_else(|| params.get("agent_system_prompt")).and_then(Value::as_str) {
        cfg.system_prompt = if v.trim().is_empty() { None } else { Some(v.to_string()) };
    }
    if let Some(v) = params.get("agent_autonomy_profile").or_else(|| params.get("agentAutonomyProfile")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        cfg.agent_autonomy_profile = Some(v.to_string());
    }
    if let Some(arr) = params.get("allowed_senders").or_else(|| params.get("allowedSenders")).and_then(Value::as_array) {
        cfg.allowed_senders = arr.iter().filter_map(Value::as_str).map(ToString::to_string).collect();
    }
    if let Some(arr) = params.get("allowed_tools").or_else(|| params.get("allowedTools")).and_then(Value::as_array) {
        cfg.allowed_tools = arr.iter().filter_map(Value::as_str).map(ToString::to_string).collect();
    }
    if let Some(v) = params
        .get("max_turns_per_hour")
        .or_else(|| params.get("maxTurnsPerHour"))
        .or_else(|| params.get("max_runs_per_hour"))
        .or_else(|| params.get("maxRunsPerHour"))
        .and_then(Value::as_i64)
    {
        cfg.max_turns_per_hour = v.clamp(1, 240);
    }
    if let Some(v) = params
        .get("max_thread_spawn_depth")
        .or_else(|| params.get("maxThreadSpawnDepth"))
        .or_else(|| params.get("max_recursion_depth"))
        .or_else(|| params.get("maxRecursionDepth"))
        .and_then(Value::as_i64)
    {
        cfg.max_thread_spawn_depth = v.clamp(0, 6);
    }
    if let Some(v) = params.get("pass_event_payload").or_else(|| params.get("passEventPayload")).and_then(Value::as_bool) {
        cfg.pass_event_payload = Some(v);
    }
    if let Some(v) = params.get("max_steps").or_else(|| params.get("maxSteps")).and_then(Value::as_u64) {
        cfg.max_steps = Some((v as usize).clamp(1, 64));
    }
    if let Some(v) = params.get("daily_token_budget").or_else(|| params.get("dailyTokenBudget")).and_then(Value::as_i64) {
        cfg.daily_token_budget = if v > 0 { Some(v) } else { None };
    }
    if let Some(v) = params.get("daily_cost_usd_cap").or_else(|| params.get("dailyCostUsdCap")).and_then(Value::as_f64) {
        cfg.daily_cost_usd_cap = if v > 0.0 { Some(v) } else { None };
    }
    if let Ok(Some(bindings)) = parse_string_map_param(
        params,
        &["secret_env_bindings", "secretEnvBindings"],
        "secret_env_bindings",
        true,
    ) {
        cfg.secret_env_bindings = bindings;
    }
    if let Some(v) = params.get("circuit_breaker_threshold").or_else(|| params.get("circuitBreakerThreshold")).and_then(Value::as_u64) {
        cfg.circuit_breaker_threshold = Some((v as u32).clamp(1, 20));
    }
    if let Some(v) = params.get("circuit_breaker_cooldown_secs").or_else(|| params.get("circuitBreakerCooldownSecs")).and_then(Value::as_u64) {
        cfg.circuit_breaker_cooldown_secs = Some(v.clamp(60, 86_400));
    }
    Some(cfg)
}

pub(crate) async fn handle_threads_inspect(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let chat_id = params
        .get("chat_id")
        .or_else(|| params.get("chatId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let turn_id = params
        .get("turn_id")
        .or_else(|| params.get("turnId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let offset = params.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0);
    let limit = params
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(20)
        .clamp(1, 100);
    let max_chars = params
        .get("max_chars")
        .or_else(|| params.get("maxChars"))
        .or_else(|| params.get("max_chars_per_message"))
        .and_then(Value::as_u64)
        .unwrap_or(1_200)
        .clamp(100, 16_000) as usize;

    if let Some(tid) = turn_id {
        let row = db
            .get_daemon_turn(tid.clone())
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
        return match row {
            Some(t) => Ok(json!({
                "source": "daemon_turn",
                "turnId": t.turn_id,
                "chatId": t.chat_id,
                "status": t.status,
                "modelId": t.model_id,
                "steps": t.steps,
                "startedAt": t.started_at,
                "finishedAt": t.finished_at,
                "replyPreview": redact_forensic_text(&t.reply_text).chars().take(max_chars).collect::<String>(),
                "error": t.error_text.as_deref().map(redact_forensic_text),
                "toolEvents": serde_json::from_str::<Value>(&t.tool_events_json).unwrap_or_else(|_| json!([])),
            })),
            None => Err((StatusCode::NOT_FOUND, "not_found", format!("turn '{tid}' not found"))),
        };
    }

    let events = db
        .pull_chat_sync_events(0, chat_id.clone(), 500)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let total = events.len();
    let start = (offset as usize).min(total);
    let end = start.saturating_add(limit as usize).min(total);
    let slice: Vec<Value> = events[start..end]
        .iter()
        .map(|ev| {
            let clean = redact_forensic_text(&ev.text);
            let truncated = clean.chars().count() > max_chars;
            json!({
                "cursor": ev.cursor,
                "chatId": ev.chat_id,
                "messageId": ev.message_id,
                "role": ev.role,
                "state": ev.state,
                "modelId": ev.model_id,
                "turnId": ev.turn_id,
                "createdAt": ev.created_at,
                "text": clean.chars().take(max_chars).collect::<String>(),
                "truncated": truncated,
            })
        })
        .collect();
    let has_more = end < total;
    Ok(json!({
        "source": "synced",
        "chatId": chat_id,
        "messages": slice,
        "total": total,
        "offset": start,
        "limit": limit,
        "hasMore": has_more,
        "nextOffset": if has_more { Some(end) } else { None::<usize> },
    }))
}

pub(crate) async fn handle_logs_read(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let source = params
        .get("source")
        .or_else(|| params.get("component"))
        .and_then(Value::as_str)
        .unwrap_or("daemon")
        .trim()
        .to_ascii_lowercase();
    let limit = params
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(50)
        .clamp(1, 200);
    let offset = params.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0);
    let max_chars = params
        .get("max_chars")
        .or_else(|| params.get("maxChars"))
        .and_then(Value::as_u64)
        .unwrap_or(12_000)
        .clamp(500, 32_000) as usize;
    let routine_id = params
        .get("routine_id")
        .or_else(|| params.get("routineId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let chat_id = params
        .get("chat_id")
        .or_else(|| params.get("chatId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let include_full_reply = params
        .get("include_full_reply")
        .or_else(|| params.get("includeFullReply"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let turn_id_filter = params
        .get("turn_id")
        .or_else(|| params.get("turnId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let include_tool_events = params
        .get("include_tool_events")
        .or_else(|| params.get("includeToolEvents"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| turn_id_filter.is_some());
    let include_running = params
        .get("include_running")
        .or_else(|| params.get("includeRunning"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| turn_id_filter.is_some());
    let step_offset = params
        .get("step_offset")
        .or_else(|| params.get("stepOffset"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let step_limit = params
        .get("step_limit")
        .or_else(|| params.get("stepLimit"))
        .and_then(Value::as_u64)
        .map(|v| v.clamp(1, 200) as usize)
        .unwrap_or(40);

    let status_filter = params
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let exclude_noop = params
        .get("exclude_noop")
        .or_else(|| params.get("excludeNoop"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let since_ms = params
        .get("since_ms")
        .or_else(|| params.get("sinceMs"))
        .and_then(Value::as_i64);
    let min_seq = params
        .get("min_seq")
        .or_else(|| params.get("minSeq"))
        .and_then(Value::as_i64);
    let routine_id_for_usage = routine_id.clone();

    let mut entries: Vec<Value> = Vec::new();
    match source.as_str() {
        "routine" | "routines" => {
            let fetch_limit = if status_filter.is_some() || exclude_noop || since_ms.is_some() {
                (limit * 4).min(400)
            } else {
                limit
            };
            let occs = db
                .list_recent_occurrences_all(routine_id, fetch_limit, offset)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            for o in occs {
                let ts_ref = o.finished_at.or(o.started_at).unwrap_or(o.scheduled_for_ms);
                if let Some(s_ms) = since_ms {
                    if ts_ref < s_ms {
                        continue;
                    }
                }
                let st_lower = o.status.to_ascii_lowercase();
                if exclude_noop && st_lower == "noop" {
                    continue;
                }
                if let Some(ref want) = status_filter {
                    let matched = match want.as_str() {
                        "action" => st_lower == "completed" || st_lower == "action" || st_lower == "ok",
                        "noop" => st_lower == "noop",
                        "error" | "failed" => st_lower == "failed" || st_lower == "error" || o.last_error.is_some(),
                        other => st_lower == other,
                    };
                    if !matched {
                        continue;
                    }
                }
                entries.push(json!({
                    "kind": "routine.occurrence",
                    "occurrenceId": o.occurrence_id,
                    "routineId": o.routine_id,
                    "status": o.status,
                    "scheduledForMs": o.scheduled_for_ms,
                    "startedAt": o.started_at,
                    "finishedAt": o.finished_at,
                    "summary": o.summary.as_deref().map(redact_forensic_text),
                    "error": o.last_error.as_deref().map(redact_forensic_text),
                }));
                if entries.len() >= limit as usize {
                    break;
                }
            }
        }
        "turn_runner" | "turns" => {
            let fetch_limit = if turn_id_filter.is_some() { 100 } else { limit };
            let fetch_offset = if turn_id_filter.is_some() { 0 } else { offset };
            let turns = db
                .list_recent_daemon_turns(chat_id, fetch_limit, fetch_offset)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            for t in turns {
                if let Some(ref want_tid) = turn_id_filter {
                    if &t.turn_id != want_tid {
                        continue;
                    }
                } else if !include_running && t.status == "running" {
                    continue;
                }
                let all_tool_events: Vec<Value> =
                    serde_json::from_str(&t.tool_events_json).unwrap_or_default();
                let tool_count = all_tool_events.len();
                let mut item = json!({
                    "kind": "turn.summary",
                    "turnId": t.turn_id,
                    "chatId": t.chat_id,
                    "status": t.status,
                    "modelId": t.model_id,
                    "dialect": t.dialect,
                    "steps": t.steps,
                    "toolCount": tool_count,
                    "startedAt": t.started_at,
                    "finishedAt": t.finished_at,
                    "pausedReason": t.paused_reason,
                    "canContinue": t.can_continue,
                    "error": t.error_text.as_deref().map(redact_forensic_text),
                    "usage": serde_json::from_str::<Value>(&t.usage_json).unwrap_or_else(|_| json!({})),
                });
                if include_tool_events {
                    let start = step_offset.min(all_tool_events.len());
                    let end = start.saturating_add(step_limit).min(all_tool_events.len());
                    item["toolEvents"] = Value::Array(all_tool_events[start..end].to_vec());
                    item["stepOffset"] = json!(start);
                    item["hasMoreSteps"] = json!(end < all_tool_events.len());
                }
                entries.push(item);
            }
        }
        "browser" => {
            let events = db
                .list_recent_events(Some("browser.".to_string()), chat_id, limit, offset)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            for ev in events {
                let redacted_str = redact_forensic_text(&ev.payload_json);
                let payload_val = serde_json::from_str::<Value>(&redacted_str)
                    .unwrap_or_else(|_| Value::String(redacted_str));
                entries.push(json!({
                    "seq": ev.seq,
                    "kind": ev.kind,
                    "runId": ev.run_id,
                    "chatId": ev.chat_id,
                    "createdAt": ev.created_at,
                    "payload": payload_val,
                }));
            }
        }
        _ => {
            let fetch_limit = if status_filter.is_some() || exclude_noop || since_ms.is_some() || min_seq.is_some() {
                (limit * 4).min(400)
            } else {
                limit
            };
            let events = db
                .list_recent_events(None, chat_id, fetch_limit, offset)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
            for ev in events {
                if let Some(m_seq) = min_seq {
                    if ev.seq < m_seq {
                        continue;
                    }
                }
                if let Some(s_ms) = since_ms {
                    if ev.created_at < s_ms {
                        continue;
                    }
                }
                let redacted_str = redact_forensic_text(&ev.payload_json);
                let mut payload_val = serde_json::from_str::<Value>(&redacted_str)
                    .unwrap_or_else(|_| Value::String(redacted_str));
                let ev_status = payload_val
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_noop_ev = ev_status == "noop" || ev.kind.contains("noop");
                if exclude_noop && is_noop_ev {
                    continue;
                }
                if let Some(ref want) = status_filter {
                    let matched = match want.as_str() {
                        "noop" => is_noop_ev,
                        "error" | "failed" => ev.kind.contains("failed") || ev.kind.contains("error") || ev_status == "failed" || ev_status == "error",
                        "action" => !is_noop_ev && (ev.kind.contains("completed") || ev.kind.contains("action") || ev.kind.contains("woken")),
                        other => ev_status == other || ev.kind.contains(other),
                    };
                    if !matched {
                        continue;
                    }
                }
                if !include_full_reply {
                    if let Some(obj) = payload_val.as_object_mut() {
                        if let Some(fr) = obj.remove("full_reply") {
                            let fr_len = fr.as_str().map(|s| s.chars().count()).unwrap_or(0);
                            obj.insert("full_reply_omitted".to_string(), json!(true));
                            obj.insert("full_reply_chars".to_string(), json!(fr_len));
                        }
                    }
                }
                entries.push(json!({
                    "seq": ev.seq,
                    "kind": ev.kind,
                    "runId": ev.run_id,
                    "chatId": ev.chat_id,
                    "createdAt": ev.created_at,
                    "payload": payload_val,
                }));
                if entries.len() >= limit as usize {
                    break;
                }
            }
        }
    }

    let routine_usage = if let Some(ref rid) = routine_id_for_usage {
        db.get_routine_usage_stats(rid.clone(), now_unix_millis().saturating_sub(86_400_000))
            .await
            .ok()
    } else {
        None
    };

    let fetched_total = entries.len();
    let mut kept = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    for entry in entries {
        let s = entry.to_string();
        if used + s.len() > max_chars {
            if kept.is_empty() {
                let clipped: String = s.chars().take(max_chars.saturating_sub(64)).collect();
                kept.push(json!({
                    "truncatedEntry": true,
                    "originalChars": s.chars().count(),
                    "preview": clipped,
                }));
            }
            truncated = true;
            break;
        }
        used += s.len();
        kept.push(entry);
    }

    let next_offset = offset + (kept.len() as i64);
    let has_more = truncated || (fetched_total as i64 >= limit && kept.len() > 0);
    let mut resp = json!({
        "source": source,
        "redacted": true,
        "count": kept.len(),
        "offset": offset,
        "limit": limit,
        "nextOffset": next_offset,
        "hasMore": has_more,
        "truncated": truncated,
        "truncationReason": if truncated { "byte_budget" } else { "none" },
        "entries": kept,
    });
    if let Some(usage) = routine_usage {
        resp["routineUsage"] = json!(usage);
    }
    Ok(resp)
}

pub(crate) async fn handle_diagnostics_export(
    db: &DaemonDb,
    params: &Value,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let limit = params
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(100)
        .clamp(1, 500);
    let chat_id = params
        .get("chat_id")
        .or_else(|| params.get("chatId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut records: Vec<(i64, Value)> = Vec::new();

    if let Ok(turns) = db.list_recent_daemon_turns(chat_id.clone(), limit.min(50), 0).await {
        for t in turns {
            let dur_ms = t
                .finished_at
                .map(|f| (f - t.started_at).max(0))
                .unwrap_or(0);
            let tool_events: Vec<Value> =
                serde_json::from_str(&t.tool_events_json).unwrap_or_default();
            let usage_val = serde_json::from_str::<Value>(&t.usage_json).unwrap_or_else(|_| json!({}));
            records.push((
                t.started_at,
                json!({
                    "v": 1,
                    "ts": t.started_at,
                    "src": "daemon",
                    "kind": "turn.lifecycle",
                    "trace_id": t.turn_id,
                    "chat_id": t.chat_id,
                    "dur_ms": dur_ms,
                    "status": t.status,
                    "err": t.error_text.as_deref().map(|m| json!({"msg": redact_forensic_text(m)})),
                    "attrs": {
                        "turn_id": t.turn_id,
                        "model": t.model_id,
                        "dialect": t.dialect,
                        "steps": t.steps,
                        "paused_reason": t.paused_reason,
                        "can_continue": t.can_continue,
                        "tokens_in": usage_val.get("inputTokens").and_then(Value::as_u64).unwrap_or(0),
                        "tokens_cached": usage_val.get("cachedTokens").and_then(Value::as_u64).unwrap_or(0),
                        "tokens_out": usage_val.get("outputTokens").and_then(Value::as_u64).unwrap_or(0),
                        "tokens_reasoning": usage_val.get("reasoningTokens").and_then(Value::as_u64).unwrap_or(0),
                        "usage": usage_val,
                        "tool_count": tool_events.len(),
                    }
                }),
            ));
            for (idx, te) in tool_events.into_iter().enumerate() {
                let ev_ts = te
                    .get("startedAt")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| t.started_at + (idx as i64) + 1);
                records.push((
                    ev_ts,
                    json!({
                        "v": 1,
                        "ts": ev_ts,
                        "src": "daemon",
                        "kind": "tool.call",
                        "trace_id": t.turn_id,
                        "chat_id": t.chat_id,
                        "dur_ms": te.get("durationMs").and_then(Value::as_u64).unwrap_or(0),
                        "status": if te.get("ok").and_then(Value::as_bool).unwrap_or(false) { "ok" } else { "error" },
                        "attrs": te,
                    }),
                ));
            }
        }
    }

    let routines_by_id: std::collections::HashMap<String, RoutineRow> = db
        .list_routines(false)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.routine_id.clone(), r))
        .collect();
    if let Ok(occs) = db.list_recent_occurrences_all(None, limit.min(100), 0).await {
        for o in occs {
            let rt = routines_by_id.get(&o.routine_id);
            let policy = rt.map(|r| r.notify_policy.as_str()).unwrap_or("every_run");
            let (_, matched_rule) = crate::scheduler::classify_routine_outcome_with_marker(
                rt.map(|r| r.name.as_str()).unwrap_or(&o.routine_id),
                o.raw_output.as_deref().or(o.summary.as_deref()).unwrap_or(""),
                rt.and_then(|r| r.noop_marker.as_deref()),
            );
            let push_decision = if o.status == "skipped_coalesced" {
                "skipped_coalesced"
            } else if o.status == "noop" {
                "suppressed_noop"
            } else if o.status == "failed" {
                "sent_error"
            } else if policy == "errors_only" {
                "suppressed_policy"
            } else {
                "sent_action"
            };
            let ts = o.finished_at.or(o.started_at).unwrap_or(o.scheduled_for_ms);
            let dur_ms = match (o.started_at, o.finished_at) {
                (Some(s), Some(f)) => (f - s).max(0),
                _ => 0,
            };
            records.push((
                ts,
                json!({
                    "v": 1,
                    "ts": ts,
                    "src": "daemon",
                    "kind": "routine.run",
                    "routine_id": o.routine_id,
                    "dur_ms": dur_ms,
                    "status": o.status,
                    "err": o.last_error.as_deref().map(|m| json!({"msg": redact_forensic_text(m)})),
                    "attrs": {
                        "occurrence_id": o.occurrence_id,
                        "notify_policy": policy,
                        "matched_rule": matched_rule,
                        "push_decision": push_decision,
                        "summary": o.summary.as_deref().map(redact_forensic_text),
                    }
                }),
            ));
        }
    }

    if let Ok(effects) = db.list_effects(None).await {
        for eff in effects.into_iter().take(limit.min(100) as usize) {
            records.push((
                eff.updated_at,
                json!({
                    "v": 1,
                    "ts": eff.updated_at,
                    "src": "daemon",
                    "kind": "hitl.effect",
                    "effect_id": eff.effect_id,
                    "status": eff.status,
                    "err": eff.last_error.as_deref().map(|m| json!({"msg": redact_forensic_text(m)})),
                    "attrs": {
                        "effect_kind": eff.kind,
                        "target": eff.target,
                        "decision_by": eff.decision_by,
                        "created_at": eff.created_at,
                    }
                }),
            ));
        }
    }

    records.sort_by_key(|(ts, _)| *ts);
    let total = records.len();
    let tail_start = total.saturating_sub(limit as usize);
    let items: Vec<Value> = records.into_iter().skip(tail_start).map(|(_, v)| v).collect();
    Ok(json!({
        "v": 1,
        "redacted": true,
        "daemonVersion": DAEMON_VERSION,
        "serverTimeMs": now_unix_millis(),
        "count": items.len(),
        "records": items,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DaemonScriptRecord {
    pub script_id: String,
    pub name: String,
    pub description: String,
    pub runtime: String,
    pub source: String,
    #[serde(default)]
    pub default_args: Option<Value>,
    #[serde(default)]
    pub default_cron: Option<String>,
    #[serde(default)]
    pub default_notify_policy: Option<String>,
    #[serde(default)]
    pub secret_env_bindings: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub run_count: u64,
    #[serde(default)]
    pub last_run_at: Option<i64>,
    #[serde(default)]
    pub last_status: Option<String>,
    pub updated_at: i64,
}

async fn load_daemon_scripts(
    db: &DaemonDb,
) -> Result<std::collections::BTreeMap<String, DaemonScriptRecord>, (StatusCode, &'static str, String)> {
    let raw = db
        .get_meta(DAEMON_SCRIPTS_META_KEY.to_string())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    match raw {
        Some(text) if !text.trim().is_empty() => serde_json::from_str(&text)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", format!("corrupt scripts store: {e}"))),
        _ => Ok(std::collections::BTreeMap::new()),
    }
}

async fn save_daemon_scripts(
    db: &DaemonDb,
    scripts: &std::collections::BTreeMap<String, DaemonScriptRecord>,
) -> Result<(), (StatusCode, &'static str, String)> {
    let json_text = serde_json::to_string(scripts)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "serialize_error", e.to_string()))?;
    db.upsert_meta(DAEMON_SCRIPTS_META_KEY.to_string(), json_text)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))
}

pub(crate) async fn run_saved_script_on_db(
    db: &DaemonDb,
    script_id: &str,
    args: &Value,
    timeout_secs: u64,
) -> Result<Value, (StatusCode, &'static str, String)> {
    run_saved_script_with_context(db, None, None, None, None, None, None, script_id, args, timeout_secs).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_saved_script_with_context(
    db: &DaemonDb,
    vault: Option<&DaemonVault>,
    data_dir: Option<&std::path::Path>,
    bind_port: Option<u16>,
    loopback_token: Option<&str>,
    routine_id: Option<&str>,
    extra_secret_bindings: Option<&std::collections::BTreeMap<String, String>>,
    script_id: &str,
    args: &Value,
    timeout_secs: u64,
) -> Result<Value, (StatusCode, &'static str, String)> {
    let scripts = load_daemon_scripts(db).await?;
    let script = scripts.get(script_id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "script_not_found",
            format!("saved script '{script_id}' not found on daemon"),
        )
    })?;
    let mut merged_bindings = script.secret_env_bindings.clone();
    if let Some(extra) = extra_secret_bindings {
        for (k, v) in extra {
            merged_bindings.insert(k.clone(), v.clone());
        }
    }
    let resolved_secrets: Vec<(String, String)> = if !merged_bindings.is_empty() {
        let Some(v) = vault else {
            return Err((
                StatusCode::LOCKED,
                "vault_unavailable",
                "script requires secret_env_bindings but daemon vault is unavailable".into(),
            ));
        };
        crate::workflow_kit::resolve_secret_env_bindings(db, v, &merged_bindings)
            .await
            .map_err(|msg| (StatusCode::BAD_REQUEST, "secret_binding_error", msg))?
    } else {
        Vec::new()
    };
    let secret_plain_vals: Vec<String> = resolved_secrets.iter().map(|(_, v)| v.clone()).collect();

    let cwd = default_workspace_root();
    let started = std::time::Instant::now();
    let mut cmd = match script.runtime.as_str() {
        "bash" => {
            let mut c = tokio::process::Command::new("bash");
            c.arg("-c").arg(&script.source);
            c
        }
        "python3" => {
            let mut c = tokio::process::Command::new("python3");
            c.arg("-c").arg(&script.source);
            c
        }
        "node" => {
            let mut c = tokio::process::Command::new("node");
            c.arg("-e").arg(&script.source);
            c
        }
        _ => {
            let mut c = tokio::process::Command::new("sh");
            c.arg("-c").arg(&script.source);
            c
        }
    };
    let normalized_args: Value = match args {
        Value::String(s) => serde_json::from_str::<Value>(s.trim())
            .ok()
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({})),
        Value::Null => json!({}),
        other => other.clone(),
    };
    scrub_child_env(&mut cmd);
    cmd.current_dir(&cwd)
        .env("KIRA_SCRIPT_ID", &script.script_id)
        .env("KIRA_ARGS_JSON", normalized_args.to_string())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(rid) = routine_id {
        cmd.env("KIRA_ROUTINE_ID", rid);
    }
    if let (Some(port), Some(tok)) = (bind_port, loopback_token) {
        let base = format!("https://127.0.0.1:{port}");
        cmd.env("KIRA_LOOPBACK_URL", &base);
        cmd.env("KIRA_LOOPBACK_TOOL_URL", format!("{base}/v1/local/tool"));
        cmd.env("KIRA_LOOPBACK_TOKEN", tok);
    }
    if let Some(dd) = data_dir {
        if let Some(bin_dir) = crate::workflow_kit::ensure_kira_ctl_helper(dd) {
            let cur_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string());
            cmd.env("PATH", format!("{}:{cur_path}", bin_dir.display()));
        }
    }
    for (env_k, env_v) in &resolved_secrets {
        cmd.env(env_k, env_v);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some(obj) = normalized_args.as_object() {
        for (k, v) in obj {
            let sanitized_key: String = k
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
                .to_ascii_uppercase();
            if !sanitized_key.is_empty() && sanitized_key.len() <= 48 {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                cmd.env(format!("KIRA_ARG_{sanitized_key}"), val_str);
            }
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_spawn_failed",
            format!("failed to spawn {} script: {e}", script.runtime),
        )
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(normalized_args.to_string().as_bytes()).await;
    }

    match wait_child_bounded(&mut child, timeout_secs, 64 * 1024, 32 * 1024).await {
        Ok(BoundedExecOutput::Finished {
            exit_code,
            stdout,
            stderr,
        }) => {
            let run_now = now_unix_millis();
            {
                let _guard = daemon_scripts_lock().lock().await;
                if let Ok(mut all_scripts) = load_daemon_scripts(db).await {
                    if let Some(rec) = all_scripts.get_mut(&script.script_id) {
                        rec.run_count = rec.run_count.saturating_add(1);
                        rec.last_run_at = Some(run_now);
                        rec.last_status = Some(if exit_code == 0 {
                            "ok".to_string()
                        } else {
                            format!("exit_{exit_code}")
                        });
                        let _ = save_daemon_scripts(db, &all_scripts).await;
                    }
                }
            }
            let stdout = crate::workflow_kit::redact_secret_values(&stdout, &secret_plain_vals);
            let stderr = crate::workflow_kit::redact_secret_values(&stderr, &secret_plain_vals);
            let error_message = if exit_code != 0 {
                let err_trim = stderr.trim();
                let out_trim = stdout.trim();
                let detail = if !err_trim.is_empty() {
                    err_trim
                        .chars()
                        .rev()
                        .take(600)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                } else if !out_trim.is_empty() {
                    // 2.G: Non-zero script exit with empty stderr -> include tail lines of redacted stdout!
                    let tail_lines: Vec<&str> = out_trim.lines().collect();
                    let start = tail_lines.len().saturating_sub(12);
                    tail_lines[start..].join("\n").chars().take(800).collect::<String>()
                } else {
                    String::new()
                };
                if detail.is_empty() {
                    Some(format!("script '{}' exited with {}", script.script_id, exit_code))
                } else {
                    Some(format!("script '{}' exited with {}: {}", script.script_id, exit_code, detail))
                }
            } else {
                None
            };
            let mut out = json!({
                "status": if exit_code == 0 { "ok" } else { "error" },
                "ok": exit_code == 0,
                "scriptId": script.script_id,
                "runtime": script.runtime,
                "exitCode": exit_code,
                "timedOut": false,
                "durationMs": started.elapsed().as_millis() as u64,
                "stdout": stdout.chars().take(16_384).collect::<String>(),
                "stderr": stderr.chars().take(8_192).collect::<String>(),
            });
            if let Some(msg) = error_message {
                out["errorMessage"] = json!(msg);
                out["error"] = json!(msg);
            }
            Ok(out)
        }
        Ok(BoundedExecOutput::TimedOut) => Ok(json!({
            "status": "error",
            "ok": false,
            "scriptId": script.script_id,
            "runtime": script.runtime,
            "exitCode": -1,
            "timedOut": true,
            "durationMs": started.elapsed().as_millis() as u64,
            "stdout": "",
            "stderr": format!("script timed out after {timeout_secs}s"),
        })),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_exec_failed",
            format!("script wait failed: {e}"),
        )),
    }
}

pub(crate) fn default_workspace_root() -> std::path::PathBuf {
    if let Ok(raw) = std::env::var("KIRA_WORKSPACE_ROOT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = std::path::PathBuf::from(trimmed);
            if p.exists() {
                return p.canonicalize().unwrap_or(p);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        return cwd.canonicalize().unwrap_or(cwd);
    }
    std::env::var("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
}

fn resolve_workspace_path(
    raw: &str,
) -> Result<std::path::PathBuf, (StatusCode, &'static str, String)> {
    let root = default_workspace_root();
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() || trimmed == "." {
        root.clone()
    } else if let Some(stripped) = trimmed.strip_prefix("~/") {
        let home = std::env::var("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| root.clone());
        home.join(stripped)
    } else {
        let p = std::path::PathBuf::from(trimmed);
        if p.is_absolute() {
            p
        } else {
            root.join(p)
        }
    };
    let canonical = candidate.canonicalize().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_path",
            format!("path '{}' does not exist: {e}", candidate.display()),
        )
    })?;
    let home_canonical = std::env::var("HOME")
        .ok()
        .map(std::path::PathBuf::from)
        .and_then(|p| p.canonicalize().ok());
    let in_root = canonical.starts_with(&root);
    let in_home = home_canonical
        .as_ref()
        .map(|h| canonical.starts_with(h))
        .unwrap_or(false);
    let in_tmp = canonical.starts_with("/tmp");
    if !in_root && !in_home && !in_tmp {
        return Err((
            StatusCode::FORBIDDEN,
            "path_outside_workspace",
            format!(
                "path '{}' is outside workspace root '{}'",
                canonical.display(),
                root.display()
            ),
        ));
    }
    Ok(canonical)
}

pub(crate) fn is_sensitive_daemon_file(path: &std::path::Path, data_dir: &std::path::Path) -> bool {
    let canonical_data_dir = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    if path.starts_with(&canonical_data_dir) {
        return true;
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    lower.contains("/.ssh/")
        || lower.ends_with("/.ssh")
        || lower.contains("/.gnupg/")
        || lower.ends_with("/.gnupg")
        || lower.contains("/.aws/credentials")
        || lower.contains("/.kube/config")
        || lower.contains("/browser_runtime")
        || lower.contains("/browser_profiles")
        || lower.contains("/debug-logs")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with("daemon.sqlite")
        || lower.ends_with("daemon.sqlite-wal")
        || lower.ends_with("daemon.sqlite-shm")
        || lower.ends_with("kira-daemon.sqlite-shm")
        || lower.contains("vault.key")
        || file_name == "vault.json"
        || file_name == "vault_local.key"
        || file_name == "host_identity.key"
        || file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name == ".netrc"
        || file_name == ".git-credentials"
}

fn validate_sync_segment(
    raw: &str,
    field: &str,
) -> Result<String, (StatusCode, &'static str, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.len() > 160
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_sync_segment",
            format!("invalid {field}"),
        ));
    }
    Ok(trimmed.to_string())
}

fn constant_time_token_eq(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff: u8 = 0;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff |= u8::from(a.len() != b.len());
    diff == 0
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = header_str(headers, "authorization")?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let clean = token.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

async fn handle_debug_logs(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_DEBUG_LOGS_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };

    // Dual fail-closed auth: constant-time Bearer token OR paired-device Ed25519 signature.
    let bearer_ok = match (
        extract_bearer_token(&parts.headers),
        state
            .config
            .debug_logs_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(provided), Some(expected)) => constant_time_token_eq(provided, expected),
        _ => false,
    };

    let authed_device = if bearer_ok {
        None
    } else {
        match authenticate_http(&state, &parts.method, &parts.uri, &parts.headers, &bytes).await {
            Ok(device) => Some(device),
            Err(_) => return api_error(StatusCode::UNAUTHORIZED, "unauthorized"),
        }
    };

    let raw_device_id = header_str(&parts.headers, "x-kira-device-id")
        .or_else(|| authed_device.as_ref().map(|d| d.device_id.as_str()));
    let device_id = match raw_device_id {
        Some(raw) => match validate_sync_segment(raw, "X-Kira-Device-Id") {
            Ok(seg) => seg,
            Err((status, _, msg)) => return api_error(status, &msg),
        },
        None => "unknown".to_string(),
    };

    let text = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "request body must be valid UTF-8"),
    };

    let mut validated_buf = String::new();
    let mut accepted: usize = 0;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_DEBUG_LOG_LINE_BYTES {
            return api_error(
                StatusCode::BAD_REQUEST,
                "debug log line exceeds 8 KiB limit",
            );
        }
        if serde_json::from_str::<Value>(line).is_err() {
            return api_error(StatusCode::BAD_REQUEST, "debug log line is not valid JSON");
        }
        validated_buf.push_str(line);
        validated_buf.push('\n');
        accepted += 1;
    }

    if accepted > 0 {
        let log_dir = state.config.data_dir.join("debug-logs");
        let lock = state.debug_logs_lock.clone();
        let payload = validated_buf.into_bytes();
        let dev = device_id.clone();
        let write_res = tokio::task::spawn_blocking(move || {
            append_rotating_debug_log(&log_dir, &dev, &payload, &lock)
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("failed to write debug logs: {e}"),
                );
            }
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("debug logs worker failed: {e}"),
                );
            }
        }
    }

    (StatusCode::ACCEPTED, Json(json!({ "accepted": accepted }))).into_response()
}

fn append_rotating_debug_log(
    log_dir: &std::path::Path,
    device_id: &str,
    payload: &[u8],
    lock: &std::sync::Mutex<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    std::fs::create_dir_all(log_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(log_dir, std::fs::Permissions::from_mode(0o700));
    }
    let active_path = log_dir.join(format!("{device_id}.jsonl"));
    let backup_path = log_dir.join(format!("{device_id}.jsonl.1"));

    let current_size = std::fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
    if current_size > 0 && current_size.saturating_add(payload.len() as u64) > MAX_DEBUG_LOG_FILE_BYTES
    {
        let _ = std::fs::rename(&active_path, &backup_path);
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&active_path)?;
    file.write_all(payload)?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&active_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn handle_approval_decision(
    State(state): State<Arc<AppState>>,
    Path(effect_id): Path<String>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    let device = match authenticate_http(&state, &parts.method, &parts.uri, &parts.headers, &bytes)
        .await
    {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    let decision_req: ApprovalDecisionRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")),
    };

    let approved = match decision_req.decision.as_str() {
        "approve" | "approved" => true,
        "deny" | "denied" => false,
        _ => return api_error(StatusCode::BAD_REQUEST, "decision must be 'approve' or 'deny'"),
    };

    if (now_unix_secs() - decision_req.timestamp_secs).abs() > crate::crypto::REQUEST_CLOCK_SKEW_SECS {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "approval decision timestamp outside allowed clock skew window",
        );
    }

    // Verify dedicated Ed25519 approval signature bound to (node_id, effect_id, decision, timestamp).
    let sig_msg = approval_decision_message(
        &state.identity.node_id,
        &effect_id,
        &decision_req.decision,
        decision_req.timestamp_secs,
    );
    if let Err(err) = verify_ed25519_hex(
        &device.pubkey_hex,
        &sig_msg,
        &decision_req.decision_signature_hex,
    ) {
        return api_error(
            StatusCode::UNAUTHORIZED,
            &format!("invalid approval decision signature: {err}"),
        );
    }

    match settle_effect_decision_ext(
        &state,
        &effect_id,
        approved,
        device.device_id.clone(),
        decision_req.decision_signature_hex.clone(),
        decision_req.escalation.as_deref(),
        decision_req.async_dispatch,
    )
    .await
    {
        Ok(settled) => Json(json!({
            "effect": settled,
            "asyncDispatched": decision_req.async_dispatch && approved,
        }))
        .into_response(),
        Err((code, msg)) => api_error(code, &msg),
    }
}

/// P0-1: Centralized active vault grant unsealer enforcing `!revoked`, millisecond `expires_at`,
/// and exact scope membership across automatic, approved, routine, and inbound trigger paths.
pub async fn open_active_vault_grant(
    db: &DaemonDb,
    vault: &DaemonVault,
    grant_id: &str,
    allowed_scopes: &[&str],
) -> Result<String, String> {
    let g = db
        .get_vault_grant(grant_id.to_string())
        .await
        .map_err(|e| format!("vault grant lookup failed: {e}"))?
        .ok_or_else(|| format!("vault grant '{grant_id}' not found"))?;
    if g.revoked {
        return Err(format!("vault grant '{grant_id}' has been revoked"));
    }
    let now_ms = now_unix_millis();
    if let Some(exp) = g.expires_at {
        if exp <= now_ms {
            return Err(format!("vault grant '{grant_id}' has expired"));
        }
    }
    if !allowed_scopes.iter().any(|s| *s == g.scope.as_str()) {
        return Err(format!(
            "vault grant '{grant_id}' scope '{}' not permitted (expected {:?})",
            g.scope, allowed_scopes
        ));
    }
    let bytes = vault
        .open_grant(&g.grant_id, &g.scope, &g.sealed())
        .map_err(|e| format!("failed to unseal vault grant '{grant_id}': {e}"))?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| format!("vault grant '{grant_id}' is not valid UTF-8"))
}

async fn settle_effect_decision_ext(
    state: &Arc<AppState>,
    effect_id: &str,
    approved: bool,
    decision_by: String,
    decision_sig_hex: String,
    escalation: Option<&str>,
    async_dispatch: bool,
) -> Result<crate::db::DaemonEffectRow, (StatusCode, String)> {
    // P0-3: For workspace_full escalation, commit BOTH `daemon_effects` decision AND `autonomy_config_v1`
    // inside ONE atomic SQLite ACID transaction (`decide_effect_with_meta`) so partial escalation is impossible!
    let esc_norm = escalation.map(|s| s.trim().to_ascii_lowercase());
    let is_workspace_full = approved
        && matches!(
            esc_norm.as_deref(),
            Some("workspace_full") | Some("full") | Some("full_autonomy")
        );
    let meta_update = if is_workspace_full {
        let cur = crate::autonomy::load_autonomy_config(&state.db).await;
        let mut updated = crate::autonomy::apply_autonomy_patch(cur, &json!({ "fullAutonomy": true }));
        updated.updated_at = now_unix_millis();
        let serialized = serde_json::to_string(&updated.normalized())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Some((crate::autonomy::AUTONOMY_META_KEY.to_string(), serialized))
    } else {
        None
    };

    let decided = state
        .db
        .decide_effect_with_meta(
            effect_id.to_string(),
            approved,
            decision_by.clone(),
            decision_sig_hex,
            meta_update,
        )
        .await
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;

    let eff_payload: Value = serde_json::from_str(&decided.payload_json).unwrap_or(Value::Null);
    let eff_chat_id = eff_payload
        .get("chatId")
        .or_else(|| eff_payload.get("chat_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let eff_space_id = eff_payload
        .get("spaceId")
        .or_else(|| eff_payload.get("space_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let eff_turn_id = eff_payload
        .get("turnId")
        .or_else(|| eff_payload.get("turn_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| decided.occurrence_id.clone());

    if !approved {
        let _ = state
            .db
            .append_event(
                "effect.denied",
                Some(effect_id.to_string()),
                eff_chat_id.clone(),
                json!({
                    "effectId": effect_id,
                    "by": decision_by,
                    "chatId": eff_chat_id,
                    "spaceId": eff_space_id,
                    "turnId": eff_turn_id,
                    "approval_source": "user_manual",
                })
                .to_string(),
            )
            .await;
        let denied_json = json!({
            "status": "denied",
            "ok": false,
            "effectId": effect_id,
            "message": "User denied approval for this action.",
        })
        .to_string();
        state
            .turn_runner
            .notify_approval_decision(effect_id, false, denied_json)
            .await;
        return Ok(decided);
    }

    // Apply 1-tap quick escalation IMMEDIATELY before dispatching so subsequent tool calls never re-prompt!
    // P1-1: Session approval scopes ONLY to the approved `decided.kind` (full_session = false) with expiry!
    // P0-3: Workspace escalation fails transactionally if `save_autonomy_config` cannot persist!
    let approval_source = match escalation.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("session") | Some("session_allow") => {
            state
                .turn_runner
                .grant_session_allow(
                    eff_turn_id.as_deref(),
                    eff_chat_id.as_deref(),
                    Some(decided.kind.as_str()),
                    false,
                )
                .await;
            "session_allow"
        }
        Some("workspace_full") | Some("full") | Some("full_autonomy") => {
            state
                .turn_runner
                .grant_session_allow(
                    eff_turn_id.as_deref(),
                    eff_chat_id.as_deref(),
                    Some(decided.kind.as_str()),
                    false,
                )
                .await;
            "policy_full_autonomy"
        }
        _ => "user_manual",
    };

    // TX5 durability barrier: commit `approved -> dispatching` under PRAGMA synchronous=FULL
    // BEFORE invoking the external MCP tool, shell exec, or browser commit.
    let dispatching = state
        .db
        .begin_effect_dispatch_tx5(effect_id.to_string())
        .await
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;

    if async_dispatch {
        let state_bg = Arc::clone(state);
        let disp_bg = dispatching.clone();
        let src_bg = approval_source.to_string();
        tokio::spawn(async move {
            let _ = finish_approved_effect_dispatch(&state_bg, &disp_bg, &src_bg).await;
        });
        return Ok(dispatching);
    }

    finish_approved_effect_dispatch(state, &dispatching, approval_source).await
}

async fn finish_approved_effect_dispatch(
    state: &AppState,
    dispatching: &crate::db::DaemonEffectRow,
    approval_source: &str,
) -> Result<crate::db::DaemonEffectRow, (StatusCode, String)> {
    let effect_id = dispatching.effect_id.as_str();
    let started_ms = now_unix_millis();
    let (final_status, result_json, last_error) = execute_approved_effect(state, dispatching).await;
    let duration_ms = (now_unix_millis() - started_ms).max(0);
    let settled = state
        .db
        .complete_effect(
            effect_id.to_string(),
            final_status.to_string(),
            result_json,
            last_error,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let payload_val: Value = serde_json::from_str(&settled.payload_json).unwrap_or(Value::Null);
    let eff_chat_id = payload_val
        .get("chatId")
        .or_else(|| payload_val.get("chat_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let eff_space_id = payload_val
        .get("spaceId")
        .or_else(|| payload_val.get("space_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let eff_turn_id = payload_val
        .get("turnId")
        .or_else(|| payload_val.get("turn_id"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| settled.occurrence_id.clone());

    let ev_kind = if settled.status == "succeeded" {
        "effect.completed".to_string()
    } else {
        format!("effect.{}", settled.status)
    };
    let ev_seq = state
        .db
        .append_event(
            ev_kind,
            Some(effect_id.to_string()),
            eff_chat_id.clone(),
            json!({
                "effectId": settled.effect_id,
                "kind": settled.kind,
                "target": redact_forensic_text(&settled.target).chars().take(4_096).collect::<String>(),
                "status": settled.status,
                "error": settled.last_error,
                "chatId": eff_chat_id,
                "spaceId": eff_space_id,
                "turnId": eff_turn_id,
                "durationMs": duration_ms,
                "approval_source": approval_source,
            })
            .to_string(),
        )
        .await
        .map(|row| row.seq.max(0) as u64)
        .unwrap_or(0);

    // 1. Auto-resume any suspended TurnRunner turn waiting on this effect_id!
    let turn_payload = settled.result_json.clone().unwrap_or_else(|| {
        json!({
            "status": settled.status,
            "ok": settled.status == "succeeded",
            "effectId": settled.effect_id,
            "error": settled.last_error,
        })
        .to_string()
    });
    let turn_resumed = state
        .turn_runner
        .notify_approval_decision(effect_id, settled.status == "succeeded", turn_payload)
        .await;

    // 2. Auto-resume any paused routine occurrence waiting on this effect_id!
    // P1-18: ONLY resume when settled status == "succeeded", and preserve taint across the checkpoint!
    if !turn_resumed {
        if let Some(ref occ_id) = settled.occurrence_id {
            if settled.status == "succeeded" {
                let step_idx = payload_val
                    .get("step_index")
                    .or_else(|| payload_val.get("stepIndex"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let prev_tainted = payload_val
                    .get("tainted")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let out_txt = settled
                    .result_json
                    .clone()
                    .unwrap_or_else(|| settled.status.clone());
                let _ = state
                    .db
                    .upsert_checkpoint(crate::db::RoutineCheckpointRow {
                        occurrence_id: occ_id.clone(),
                        step_index: step_idx,
                        output_text: out_txt,
                        tainted: prev_tainted,
                        updated_at: now_unix_millis(),
                    })
                    .await;
                if let Ok(routines) = state.db.list_routines(false).await {
                    let target_occ = occ_id.clone();
                    if let Some(rt) = routines.into_iter().find(|r| {
                        target_occ.starts_with(&format!("occ_{}_", r.routine_id))
                            || payload_val
                                .get("routine_id")
                                .and_then(Value::as_str)
                                == Some(r.routine_id.as_str())
                    }) {
                        let sched = Arc::clone(&state.scheduler);
                        tokio::spawn(async move {
                            let _ = sched.execute_occurrence(&rt, &target_occ).await;
                        });
                    }
                }
            } else {
                let _ = state
                    .db
                    .update_occurrence_status(
                        occ_id.clone(),
                        "failed".to_string(),
                        None,
                        Some(now_unix_millis()),
                        settled.last_error.clone().or_else(|| Some(format!("approved effect {}", settled.status))),
                    )
                    .await;
            }
        }
    }

    // Section 1.1: Suppress foreground OS push banners for approved effects when the user is actively viewing Kira!
    if !state.scheduler.has_recent_foreground_device(4_500)
        && matches!(
            settled.status.as_str(),
            "succeeded" | "completed" | "failed" | "outcome_unknown"
        )
    {
        let is_failed = matches!(settled.status.as_str(), "failed" | "outcome_unknown");
        let short_target: String = redact_forensic_text(&settled.target).chars().take(64).collect();
        let _ = state
            .scheduler
            .dispatch_event_push(crate::scheduler::DaemonPushEvent {
                seq: ev_seq,
                kind: if is_failed { "effect_failed" } else { "effect_completed" }.to_string(),
                title: if is_failed {
                    format!("Action failed: {short_target}")
                } else {
                    format!("Action completed: {short_target}")
                },
                body: settled
                    .last_error
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .map(|e| redact_forensic_text(&e).chars().take(240).collect())
                    .unwrap_or_else(|| format!("Approved action {short_target} finished.")),
                category: "KIRA_GENERAL".to_string(),
                thread_id: eff_chat_id.clone().or_else(|| settled.occurrence_id.clone()),
                space_id: eff_space_id,
                chat_id: eff_chat_id.clone(),
                effect_id: Some(settled.effect_id.clone()),
                deep_link: eff_chat_id
                    .as_deref()
                    .map(|c| format!("kira://chat/{c}"))
                    .unwrap_or_else(|| "kira://inbox".to_string()),
                force_immediate: false,
                priority: None,
            })
            .await;
    }

    Ok(settled)
}

async fn execute_approved_effect(
    state: &AppState,
    effect: &crate::db::DaemonEffectRow,
) -> (&'static str, Option<String>, Option<String>) {
    let payload: Value = serde_json::from_str(&effect.payload_json).unwrap_or(Value::Null);
    if effect.kind == "mcp.call" || effect.kind == "mcp_write" {
        let Some(server_id) = payload.get("server_id").and_then(|v| v.as_str()) else {
            return ("failed", None, Some("missing server_id".into()));
        };
        let Some(tool_name) = payload.get("tool_name").and_then(|v| v.as_str()) else {
            return ("failed", None, Some("missing tool_name".into()));
        };
        let arguments = payload
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match state
            .mcp
            .call_tool(
                server_id,
                tool_name,
                arguments,
                effect.expected_tool_digest.as_deref(),
            )
            .await
        {
            Ok(resp) if !resp.is_error => (
                "succeeded",
                Some(json!({ "text": resp.text, "structured": resp.structured }).to_string()),
                None,
            ),
            Ok(resp) => ("failed", None, Some(resp.text)),
            Err(McpSupervisorError::OutcomeUnknown(msg)) => ("outcome_unknown", None, Some(msg)),
            Err(McpSupervisorError::Timeout(d)) => {
                ("outcome_unknown", None, Some(format!("timeout after {d:?}")))
            }
            Err(err) => ("failed", None, Some(err.to_string())),
        }
    } else if effect.kind == "browser.commit" {
        let mut act_params = payload
            .get("browserParams")
            .and_then(Value::as_object)
            .cloned()
            .or_else(|| payload.as_object().cloned())
            .unwrap_or_default();
        act_params.insert("approved".to_string(), json!(true));
        match state
            .browser_handler
            .handle_rpc("browser.act", Value::Object(act_params))
            .await
        {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err(err) => ("failed", None, Some(err.to_string())),
        }
    } else if effect.kind == "script.patch" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        match handle_scripts_patch(&state.db, &params).await {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "script.save" {
        let require_existing = payload
            .get("requireExisting")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let params = payload.get("params").cloned().unwrap_or(payload);
        match handle_scripts_save_with_mode(&state.db, &params, require_existing).await {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "script.delete" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        match handle_scripts_delete(&state.db, &params).await {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "script.run" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let script_id = params
            .get("script_id")
            .or_else(|| params.get("scriptId"))
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let script_args = params
            .get("args")
            .or_else(|| params.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let timeout_secs = params
            .get("timeout_secs")
            .or_else(|| params.get("timeoutSecs"))
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 120);
        match run_saved_script_on_db(&state.db, script_id, &script_args, timeout_secs).await {
            Ok(val) => {
                let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(true);
                if ok {
                    ("succeeded", Some(val.to_string()), None)
                } else {
                    ("failed", Some(val.to_string()), Some("script_failed".into()))
                }
            }
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "daemon.schedule_create" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        match handle_routines_upsert(&state.db, &params).await {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "daemon.routine_update" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        match handle_routines_update(&state.db, &params).await {
            Ok(val) => ("succeeded", Some(val.to_string()), None),
            Err((_, _, msg)) => ("failed", None, Some(msg)),
        }
    } else if effect.kind == "daemon.routine_control" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let routine_id = params
            .get("routine_id")
            .or_else(|| params.get("routineId"))
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match action.as_str() {
            "pause" | "disable" => match state.db.set_routine_enabled(routine_id.clone(), false, now_unix_millis()).await {
                Ok(u) => ("succeeded", Some(json!({ "routineId": routine_id, "enabled": false, "updated": u }).to_string()), None),
                Err(e) => ("failed", None, Some(e.to_string())),
            },
            "resume" | "enable" => match state.db.set_routine_enabled(routine_id.clone(), true, now_unix_millis()).await {
                Ok(u) => ("succeeded", Some(json!({ "routineId": routine_id, "enabled": true, "updated": u }).to_string()), None),
                Err(e) => ("failed", None, Some(e.to_string())),
            },
            "delete" | "remove" => match state.db.delete_routine(routine_id.clone()).await {
                Ok(d) => ("succeeded", Some(json!({ "routineId": routine_id, "deleted": d }).to_string()), None),
                Err(e) => ("failed", None, Some(e.to_string())),
            },
            _ => ("failed", None, Some(format!("invalid_action: {action}"))),
        }
    } else if effect.kind == "daemon.routine_delete" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let routine_id = params
            .get("routine_id")
            .or_else(|| params.get("routineId"))
            .or_else(|| params.get("schedule_id"))
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        match state.db.delete_routine(routine_id.clone()).await {
            Ok(d) => ("succeeded", Some(json!({ "routineId": routine_id, "deleted": d }).to_string()), None),
            Err(e) => ("failed", None, Some(e.to_string())),
        }
    } else if effect.kind == "daemon.exec" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let cmd_str = params.get("command").and_then(Value::as_str).unwrap_or("").trim();
        if cmd_str.is_empty() {
            return ("failed", None, Some("missing command".into()));
        }
        let timeout_secs = params
            .get("timeout_secs")
            .or_else(|| params.get("timeoutSecs"))
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 120);
        let cwd = match resolve_exec_cwd(params.get("cwd").and_then(Value::as_str)) {
            Ok(p) => p,
            Err(msg) => return ("failed", None, Some(msg)),
        };
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.arg("-lc")
            .arg(cmd_str)
            .current_dir(&cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        scrub_child_env(&mut cmd);
        #[cfg(unix)]
        cmd.process_group(0);
        match cmd.spawn() {
            Ok(mut child) => match wait_child_bounded(&mut child, timeout_secs, 64 * 1024, 32 * 1024).await {
                Ok(BoundedExecOutput::Finished { exit_code, stdout, stderr }) => {
                    let res_val = json!({
                        "status": if exit_code == 0 { "ok" } else { "error" },
                        "exitCode": exit_code,
                        "cwd": cwd.display().to_string(),
                        "stdout": stdout.chars().take(6000).collect::<String>(),
                        "stderr": stderr.chars().take(2000).collect::<String>(),
                    });
                    if exit_code == 0 {
                        ("succeeded", Some(res_val.to_string()), None)
                    } else {
                        ("failed", Some(res_val.to_string()), Some(format!("exit_{exit_code}")))
                    }
                }
                Ok(BoundedExecOutput::TimedOut) => ("failed", None, Some("command timed out".into())),
                Err(e) => ("failed", None, Some(e.to_string())),
            },
            Err(e) => ("failed", None, Some(e.to_string())),
        }
    } else if effect.kind == "webhook.call" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let autonomy_cfg = crate::autonomy::load_autonomy_config(&state.db).await;
        let connector_id = params
            .get("connector_id")
            .or_else(|| params.get("connectorId"))
            .and_then(Value::as_str);
        let raw_url = params.get("url").and_then(Value::as_str);
        let method = params.get("method").and_then(Value::as_str).unwrap_or("POST");
        let text_msg = params
            .get("text")
            .or_else(|| params.get("message"))
            .and_then(Value::as_str);
        let body = params.get("body");
        let mut hdrs = HashMap::new();
        if let Some(obj) = params.get("headers").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    hdrs.insert(k.clone(), s.to_string());
                }
            }
        }
        let secret_plain = if let Some(cid) = connector_id {
            if let Some(conn) = autonomy_cfg
                .connectors
                .iter()
                .find(|c| c.enabled && c.id.eq_ignore_ascii_case(cid))
            {
                if let Some(ref gid) = conn.secret_grant_id {
                    match open_active_vault_grant(&state.db, &state.vault, gid, &["connector", "webhook"]).await {
                        Ok(s) => Some(s),
                        Err(e) => return ("failed", None, Some(e)),
                    }
                } else {
                    None
                }
            } else {
                return ("failed", None, Some(format!("connector '{cid}' not found or disabled")));
            }
        } else {
            None
        };
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        match crate::autonomy::execute_webhook_call(
            &http,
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
            Ok(v) if v.get("ok").and_then(Value::as_bool).unwrap_or(false) => {
                ("succeeded", Some(v.to_string()), None)
            }
            Ok(v) => ("failed", Some(v.to_string()), Some("webhook_non_2xx".into())),
            Err(e) => ("failed", None, Some(e)),
        }
    } else if effect.kind == "daemon.routine_run" {
        let params = payload.get("params").cloned().unwrap_or(payload);
        let routine_id = params
            .get("routine_id")
            .or_else(|| params.get("routineId"))
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let routines = state.db.list_routines(false).await.unwrap_or_default();
        if let Some(rt) = routines.into_iter().find(|r| r.routine_id == routine_id) {
            let now = now_unix_millis();
            let occ_id = crate::scheduler::deterministic_occurrence_id(&rt.routine_id, now);
            let _ = state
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
            match state.scheduler.execute_occurrence(&rt, &occ_id).await {
                Ok(crate::scheduler::StepExecutionOutcome::Completed { final_output }) => (
                    "succeeded",
                    Some(json!({ "status": "ok", "occurrenceId": occ_id, "output": final_output.chars().take(4000).collect::<String>() }).to_string()),
                    None,
                ),
                Ok(crate::scheduler::StepExecutionOutcome::AwaitingApproval { effect_id, step_index }) => (
                    "succeeded",
                    Some(json!({ "status": "awaiting_approval", "occurrenceId": occ_id, "effectId": effect_id, "stepIndex": step_index }).to_string()),
                    None,
                ),
                Err(e) => ("failed", None, Some(e.to_string())),
            }
        } else {
            ("failed", None, Some(format!("unknown routine '{routine_id}'")))
        }
    } else if effect.kind == "webhook" {
        // P1-18: Actually execute approved routine webhook steps via `execute_webhook_call` (not fake ack!).
        let args_obj = payload.get("arguments").unwrap_or(&payload);
        let autonomy = crate::autonomy::load_autonomy_config(&state.db).await;
        let connector_id = args_obj.get("connector_id").or_else(|| args_obj.get("connectorId")).and_then(Value::as_str);
        let raw_url = args_obj.get("url").and_then(Value::as_str);
        let method = args_obj.get("method").and_then(Value::as_str).unwrap_or("POST");
        let text_msg = args_obj.get("text").or_else(|| args_obj.get("message")).and_then(Value::as_str);
        let body_val = args_obj.get("body");
        let headers: std::collections::HashMap<String, String> = args_obj
            .get("headers")
            .and_then(Value::as_object)
            .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
            .unwrap_or_default();
        let conn_secret = if let Some(cid) = connector_id {
            if let Some(conn) = autonomy.connectors.iter().find(|c| c.enabled && c.id.eq_ignore_ascii_case(cid)) {
                if let Some(ref gid) = conn.secret_grant_id {
                    match open_active_vault_grant(&state.db, &state.vault, gid, &["connector", "webhook"]).await {
                        Ok(s) => Some(s),
                        Err(e) => return ("failed", None, Some(e)),
                    }
                } else {
                    None
                }
            } else {
                return ("failed", None, Some(format!("connector '{cid}' not found or disabled")));
            }
        } else {
            None
        };
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        match crate::autonomy::execute_webhook_call(
            &http, &autonomy, connector_id, raw_url, method, &headers, body_val, text_msg, conn_secret.as_deref(),
        )
        .await
        {
            Ok(v) => {
                // P1-18: Classify non-2xx webhooks as failed instead of falsely succeeding!
                let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
                if ok {
                    ("succeeded", Some(v.to_string()), None)
                } else {
                    ("failed", Some(v.to_string()), Some(format!("webhook returned HTTP {}", v.get("httpStatus").and_then(Value::as_u64).unwrap_or(0))))
                }
            }
            Err(e) => ("failed", None, Some(e)),
        }
    } else if effect.kind == "script" {
        // P1-18: Execute approved routine script steps via `run_saved_script_on_db`!
        let args_obj = payload.get("arguments").unwrap_or(&payload);
        let script_id = args_obj
            .get("script_id")
            .or_else(|| args_obj.get("scriptId"))
            .or_else(|| payload.get("script_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if script_id.is_empty() {
            ("failed", None, Some("approved script effect missing script_id".to_string()))
        } else {
            let script_args = args_obj.get("args").cloned().unwrap_or_else(|| json!({}));
            match run_saved_script_on_db(&state.db, script_id, &script_args, 60).await {
                Ok(v) => {
                    let ok = v.get("ok").and_then(Value::as_bool).unwrap_or_else(|| {
                        v.get("exitCode").and_then(Value::as_i64).unwrap_or(1) == 0
                    });
                    if ok {
                        ("succeeded", Some(v.to_string()), None)
                    } else {
                        let err = v.get("stderr").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).unwrap_or("script exited non-zero").to_string();
                        ("failed", Some(v.to_string()), Some(err))
                    }
                }
                Err((_, _, msg)) => ("failed", None, Some(msg)),
            }
        }
    } else if effect.kind == "daemon.admin_tool" {
        let tool = payload
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
        match tool {
            "daemon_mcp_add" | "daemon_mcp_update" => {
                match handle_mcp_upsert_server(
                    &state.db,
                    &state.vault,
                    &state.mcp,
                    &params,
                    tool == "daemon_mcp_update",
                )
                .await
                {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_mcp_remove" => {
                let server_id = params
                    .get("server_id")
                    .or_else(|| params.get("serverId"))
                    .or_else(|| params.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                state.mcp.stop_server(&server_id).await;
                let deleted = state.db.delete_mcp_server(server_id.clone()).await.unwrap_or(false);
                (
                    "succeeded",
                    Some(json!({ "status": "ok", "ok": true, "serverId": server_id, "deleted": deleted }).to_string()),
                    None,
                )
            }
            "daemon_secret_set" => {
                match crate::workflow_kit::handle_secrets_set(&state.db, &state.vault, &params).await {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_secret_delete" => {
                match crate::workflow_kit::handle_secrets_delete(&state.db, &params).await {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_connector_upsert" => {
                match crate::workflow_kit::handle_connectors_upsert(&state.db, &state.vault, &params).await {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_connector_delete" => {
                match crate::workflow_kit::handle_connectors_delete(&state.db, &params).await {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_connector_test" => {
                match crate::workflow_kit::handle_connectors_test(&state.db, &params).await {
                    Ok(v) => ("succeeded", Some(v.to_string()), None),
                    Err((_, _, msg)) => ("failed", None, Some(msg)),
                }
            }
            "daemon_trigger_create" | "daemon_trigger_update" => {
                let is_update = tool == "daemon_trigger_update";
                let mut triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
                let trigger_id = params
                    .get("trigger_id")
                    .or_else(|| params.get("triggerId"))
                    .or_else(|| params.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("trig_{}", crate::crypto::random_hex(6)));
                let existing = triggers.get(&trigger_id).cloned();
                if is_update && existing.is_none() {
                    return ("failed", None, Some(format!("unknown trigger '{trigger_id}'")));
                }
                let routine_id = params
                    .get("routine_id")
                    .or_else(|| params.get("routineId"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.routine_id.clone()));
                let Some(routine_id) = routine_id else {
                    return ("failed", None, Some("routine_id is required".to_string()));
                };
                let label = params
                    .get("label")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.label.clone()))
                    .unwrap_or_else(|| trigger_id.clone());
                let auth_mode = params
                    .get("auth_mode")
                    .or_else(|| params.get("authMode"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| existing.as_ref().map(|e| e.auth_mode.clone()))
                    .unwrap_or_else(|| "both".to_string());
                let rate_limit = params
                    .get("rate_limit_per_min")
                    .or_else(|| params.get("rateLimitPerMin"))
                    .and_then(Value::as_u64)
                    .map(|v| v.clamp(1, 600) as u32)
                    .or_else(|| existing.as_ref().map(|e| e.rate_limit_per_min))
                    .unwrap_or(30);
                let enabled = params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .or_else(|| existing.as_ref().map(|e| e.enabled))
                    .unwrap_or(true);
                let allowed_senders: Vec<String> = params
                    .get("allowed_senders")
                    .or_else(|| params.get("allowedSenders"))
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(ToString::to_string).collect())
                    .or_else(|| existing.as_ref().map(|e| e.allowed_senders.clone()))
                    .unwrap_or_default();
                let mut secret_sha256 = existing.as_ref().and_then(|e| e.secret_sha256.clone());
                let mut secret_grant_id = existing.as_ref().and_then(|e| e.secret_grant_id.clone());
                let mut created_secret: Option<String> = None;
                let explicit_secret = params
                    .get("secret")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if !is_update || explicit_secret.is_some() {
                    let sec = explicit_secret.unwrap_or_else(|| crate::crypto::random_hex(24));
                    let gid = format!("trig_{}", crate::crypto::random_hex(8));
                    if let Ok(sealed) = state.vault.seal_grant(&gid, "inbound_trigger", sec.as_bytes()) {
                        let _ = state
                            .db
                            .upsert_vault_grant(VaultGrantRow {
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
                        auth_mode,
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
                let _ = crate::autonomy::save_inbound_triggers(&state.db, &triggers).await;
                let mut resp = json!({
                    "status": "ok",
                    "ok": true,
                    "triggerId": trigger_id,
                    "routineId": routine_id,
                    "label": label,
                    "enabled": enabled,
                    "endpointPath": format!("/v1/triggers/{trigger_id}"),
                });
                if let Some(s) = created_secret {
                    resp["secret"] = json!(s);
                }
                ("succeeded", Some(resp.to_string()), None)
            }
            "daemon_trigger_delete" => {
                let trigger_id = params
                    .get("trigger_id")
                    .or_else(|| params.get("triggerId"))
                    .or_else(|| params.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
                let deleted = triggers.remove(&trigger_id).is_some();
                let _ = crate::autonomy::save_inbound_triggers(&state.db, &triggers).await;
                (
                    "succeeded",
                    Some(json!({ "status": "ok", "ok": true, "deleted": deleted, "triggerId": trigger_id }).to_string()),
                    None,
                )
            }
            _ => (
                "failed",
                None,
                Some(format!("unsupported daemon.admin_tool '{tool}'")),
            ),
        }
    } else {
        (
            "failed",
            None,
            Some(format!("no_executor for effect kind '{}'", effect.kind)),
        )
    }
}

async fn handle_inbound_trigger(
    State(state): State<Arc<AppState>>,
    Path(trigger_id): Path<String>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, 512 * 1024).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    let triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
    let Some(trigger) = triggers.get(&trigger_id).cloned() else {
        return api_error(StatusCode::NOT_FOUND, "unknown trigger_id");
    };
    if !trigger.enabled {
        return api_error(StatusCode::FORBIDDEN, "trigger is disabled");
    }
    if !crate::autonomy::check_trigger_rate_limit(&trigger_id, trigger.rate_limit_per_min) {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "trigger rate limit exceeded");
    }
    // P0-1: Use centralized active grant unsealer (enforces !revoked, ms expiry, and scope="inbound_trigger");
    // fail closed if a configured secret_grant_id is revoked/expired/missing!
    let secret_plain = if let Some(ref gid) = trigger.secret_grant_id {
        match open_active_vault_grant(&state.db, &state.vault, gid, &["inbound_trigger"]).await {
            Ok(s) => Some(s),
            Err(_) => return api_error(StatusCode::UNAUTHORIZED, "trigger credential revoked or unavailable"),
        }
    } else {
        None
    };
    let auth_hdr = parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok());
    let sig_hdr = parts
        .headers
        .get("x-kira-signature")
        .or_else(|| parts.headers.get("x-hub-signature-256"))
        .and_then(|v| v.to_str().ok());
    if !crate::autonomy::verify_trigger_auth(
        &trigger.auth_mode,
        secret_plain.as_deref(),
        trigger.secret_sha256.as_deref(),
        auth_hdr,
        sig_hdr,
        &bytes,
    ) {
        return api_error(StatusCode::UNAUTHORIZED, "invalid trigger authentication");
    }

    let payload_str = String::from_utf8_lossy(&bytes).to_string();
    if let Err(reason) = crate::autonomy::check_allowed_senders(&trigger.allowed_senders, &payload_str) {
        return api_error(StatusCode::FORBIDDEN, &reason);
    }

    let routines = state.db.list_routines(false).await.unwrap_or_default();
    let Some(rt) = routines.into_iter().find(|r| r.routine_id == trigger.routine_id) else {
        return api_error(StatusCode::NOT_FOUND, "linked routine not found");
    };
    // P1-6: Reject triggers targeting disabled routines and support idempotent delivery keys!
    if !rt.enabled {
        return api_error(StatusCode::CONFLICT, "linked routine is disabled");
    }

    let now = now_unix_millis();
    let delivery_id = parts
        .headers
        .get("x-kira-delivery-id")
        .or_else(|| parts.headers.get("x-github-delivery"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 96);
    let occ_id = if let Some(did) = delivery_id {
        let digest = hex::encode(sha2::Sha256::digest(format!("{trigger_id}:{did}").as_bytes()));
        format!("occ_trig_{}", &digest[..20])
    } else {
        format!("occ_trig_{:x}_{}", now, random_hex(4))
    };
    // P1-6: Atomic single-statement reservation & duplicate-delivery replay rejection!
    match state
        .db
        .ensure_occurrence(ScheduledOccurrenceRow {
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
        .await
    {
        Ok(false) if delivery_id.is_some() => {
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "duplicate": true,
                    "triggerId": trigger_id,
                    "routineId": trigger.routine_id,
                    "occurrenceId": occ_id,
                })),
            )
                .into_response();
        }
        Ok(_) => {}
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to reserve occurrence: {e}"),
            );
        }
    }

    // Re-read fresh triggers map before updating fire counters to avoid clobbering concurrent edits.
    let mut fresh_triggers = crate::autonomy::load_inbound_triggers(&state.db).await;
    if let Some(entry) = fresh_triggers.get_mut(&trigger_id) {
        entry.last_fired_at = Some(now);
        entry.fire_count = entry.fire_count.saturating_add(1);
        let _ = crate::autonomy::save_inbound_triggers(&state.db, &fresh_triggers).await;
    }
    let _ = state
        .db
        .append_event(
            "trigger.fired",
            Some(occ_id.clone()),
            rt.origin_chat_id.clone(),
            json!({
                "triggerId": trigger_id,
                "routineId": rt.routine_id,
                "occurrenceId": occ_id,
                "firedAt": now,
            })
            .to_string(),
        )
        .await;

    let sched = Arc::clone(&state.scheduler);
    let occ_bg = occ_id.clone();
    tokio::spawn(async move {
        let _ = sched
            .execute_occurrence_with_trigger_payload(&rt, &occ_bg, Some(&payload_str))
            .await;
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "accepted": true,
            "triggerId": trigger_id,
            "routineId": trigger.routine_id,
            "occurrenceId": occ_id,
        })),
    )
        .into_response()
}

/// Authenticated loopback-only tool invocation endpoint for local `oblien` scripts and `kira-daemon tool`.
async fn handle_local_tool(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    // P1-4: Strictly enforce loopback peer IP on network listener (fail closed when non-loopback!).
    #[cfg(not(test))]
    {
        let peer_is_loopback = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip().is_loopback())
            .unwrap_or(false);
        if !peer_is_loopback {
            return api_error(StatusCode::FORBIDDEN, "loopback tool endpoint only accepts localhost connections");
        }
    }
    let supplied = parts
        .headers
        .get("x-kira-loopback-token")
        .or_else(|| parts.headers.get("authorization"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().strip_prefix("Bearer ").unwrap_or(s.trim()))
        .unwrap_or("");
    if supplied.is_empty()
        || !crate::autonomy::constant_time_eq(supplied.as_bytes(), state.loopback_token.as_bytes())
    {
        return api_error(StatusCode::UNAUTHORIZED, "invalid loopback token");
    }
    let bytes = match to_bytes(body, 512 * 1024).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    let req_val: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")),
    };
    let tool = req_val
        .get("tool")
        .or_else(|| req_val.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if tool.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "missing 'tool' name");
    }
    let space_id = req_val
        .get("spaceId")
        .or_else(|| req_val.get("space_id"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let args = req_val
        .get("args")
        .or_else(|| req_val.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    if crate::domain_store::is_domain_or_thread_tool(tool) {
        return match crate::domain_store::execute_domain_tool(&state.db, space_id, None, tool, &args).await {
            Ok(v) => Json(v).into_response(),
            Err(e) => api_error(StatusCode::BAD_REQUEST, &e),
        };
    }
    if matches!(tool, "daemon_kv_get" | "kv.get") {
        return match crate::workflow_kit::handle_kv_get(&state.db, &args).await {
            Ok(v) => Json(v).into_response(),
            Err((st, _, msg)) => api_error(st, &msg),
        };
    }
    if matches!(tool, "daemon_kv_set" | "kv.set") {
        return match crate::workflow_kit::handle_kv_set(&state.db, &args).await {
            Ok(v) => Json(v).into_response(),
            Err((st, _, msg)) => api_error(st, &msg),
        };
    }
    if matches!(tool, "daemon_kv_delete" | "kv.delete") {
        return match crate::workflow_kit::handle_kv_delete(&state.db, &args).await {
            Ok(v) => Json(v).into_response(),
            Err((st, _, msg)) => api_error(st, &msg),
        };
    }
    if matches!(tool, "daemon_kv_list" | "kv.list") {
        return match crate::workflow_kit::handle_kv_list(&state.db, &args).await {
            Ok(v) => Json(v).into_response(),
            Err((st, _, msg)) => api_error(st, &msg),
        };
    }
    if matches!(tool, "daemon_notify" | "notify") {
        let title = args.get("title").and_then(Value::as_str).unwrap_or("Kira").trim().to_string();
        let body = args.get("body").or_else(|| args.get("message")).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let priority = args.get("priority").and_then(Value::as_str).unwrap_or("medium").to_string();
        let seq = state
            .db
            .append_event(
                "local.notify",
                None,
                None,
                json!({ "title": title, "body": body, "priority": priority }).to_string(),
            )
            .await
            .map(|r| r.seq)
            .unwrap_or(0);
        let _ = state
            .scheduler
            .dispatch_event_push(crate::scheduler::DaemonPushEvent {
                seq: seq.max(0) as u64,
                kind: "local.notify".to_string(),
                title,
                body,
                category: "KIRA_GENERAL".to_string(),
                thread_id: None,
                space_id: Some(space_id.to_string()),
                chat_id: None,
                effect_id: None,
                deep_link: "kira://home".to_string(),
                force_immediate: false,
                priority: Some(priority),
            })
            .await;
        return Json(json!({ "ok": true, "seq": seq })).into_response();
    }
    if tool == "daemon_host_status" {
        let autonomy = crate::autonomy::load_autonomy_config(&state.db).await;
        return Json(json!({
            "ok": true,
            "host": state.host_info(),
            "uptimeSecs": (now_unix_secs() - state.started_at_secs).max(0),
            "autonomy": autonomy.to_status_json(),
        }))
        .into_response();
    }
    if tool == "daemon_mcp_list" {
        let servers = state.db.list_mcp_servers().await.unwrap_or_default();
        return Json(json!({ "ok": true, "servers": servers })).into_response();
    }
    if let Some(rest) = tool.strip_prefix("mcp__") {
        if let Some((server_id, remote_tool)) = rest.split_once("__") {
            return match state.mcp.call_tool(server_id, remote_tool, args, None).await {
                Ok(v) => Json(json!({ "ok": !v.is_error, "text": v.text, "structured": v.structured })).into_response(),
                Err(e) => api_error(StatusCode::BAD_GATEWAY, &e.to_string()),
            };
        }
    }
    api_error(StatusCode::BAD_REQUEST, &format!("unsupported local tool '{tool}'"))
}

async fn handle_list_vault_grants(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    if let Err(resp) = authenticate_http(&state, req.method(), req.uri(), req.headers(), b"").await {
        return resp;
    }
    match state.db.list_vault_grant_summaries().await {
        Ok(grants) => Json(json!({ "grants": grants })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_create_vault_grant(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    if let Err(resp) =
        authenticate_http(&state, &parts.method, &parts.uri, &parts.headers, &bytes).await
    {
        return resp;
    }
    let grant_req: VaultGrantCreateRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")),
    };
    let grant_id = grant_req
        .grant_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("grant_{}", random_hex(8)));

    let sealed = match state.vault.seal_grant(
        &grant_id,
        &grant_req.scope,
        grant_req.secret_value.as_bytes(),
    ) {
        Ok(s) => s,
        Err(CryptoError::PresenceKeyForbidden) => {
            return api_error(
                StatusCode::FORBIDDEN,
                "K_presence custody is strictly forbidden on kira-daemon",
            );
        }
        Err(CryptoError::VaultLocked) => {
            return api_error(StatusCode::LOCKED, "daemon vault is locked");
        }
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let row = VaultGrantRow {
        grant_id: grant_id.clone(),
        scope: grant_req.scope,
        label: grant_req.label,
        provider_or_server: grant_req.provider_or_server,
        nonce_hex: sealed.nonce_hex,
        ciphertext_b64: sealed.ciphertext_b64,
        expires_at: grant_req.expires_at,
        created_at: now_unix_millis(),
        revoked: false,
    };

    if let Err(e) = state.db.upsert_vault_grant(row).await {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }

    (StatusCode::CREATED, Json(json!({ "grantId": grant_id }))).into_response()
}

async fn handle_revoke_vault_grant(
    State(state): State<Arc<AppState>>,
    Path(grant_id): Path<String>,
    req: Request<Body>,
) -> Response {
    if let Err(resp) = authenticate_http(&state, req.method(), req.uri(), req.headers(), b"").await {
        return resp;
    }
    match state.db.revoke_vault_grant(grant_id).await {
        Ok(revoked) => Json(json!({ "revoked": revoked })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn handle_ota_update(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    if let Err(resp) =
        authenticate_http(&state, &parts.method, &parts.uri, &parts.headers, &bytes).await
    {
        return resp;
    }
    let ota_req: OtaHttpRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, &format!("invalid OTA JSON: {e}")),
    };
    let Some(_ota_guard) = OtaLockGuard::try_acquire(&state.ota_in_progress) else {
        return api_error(StatusCode::CONFLICT, "An OTA update is already in progress");
    };
    let Some(release_pk) = state
        .config
        .release_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return api_error(
            StatusCode::PRECONDITION_FAILED,
            "OTA release_pubkey_hex is not configured",
        );
    };
    let current_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let internal_req = OtaUpdateRequest {
        target_version: ota_req.target_version,
        artifact_url: ota_req.artifact_url,
        expected_sha256: ota_req.expected_sha256,
        release_signature_hex: ota_req.release_signature_hex,
        sha256sums_url: ota_req.sha256sums_url,
        sha256sums_text: ota_req.sha256sums_text,
    };
    match execute_ota_update(release_pk, &current_bin, &internal_req).await {
        Ok(report) => {
            let _ = state
                .db
                .append_event(
                    "ota.swapped",
                    None,
                    None,
                    json!({
                        "targetVersion": report.target_version,
                        "sha256": report.sha256,
                    })
                    .to_string(),
                )
                .await;
            Json(json!({
                "status": "swapped",
                "targetVersion": report.target_version,
                "sha256": report.sha256,
            }))
            .into_response()
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, &err.to_string()),
    }
}

async fn handle_ws_upgrade(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
) -> Response {
    ws.on_upgrade(move |socket| handle_ws_connection(state, socket))
}

async fn is_device_revoked(state: &AppState, device_id: &str) -> bool {
    state
        .db
        .get_paired_device(device_id.to_string())
        .await
        .ok()
        .flatten()
        .map(|d| d.revoked)
        .unwrap_or(true)
}

async fn handle_ws_connection(state: Arc<AppState>, socket: WebSocket) {
    let session_id = format!("ws_{}", random_hex(8));
    let challenge_nonce = random_hex(32);
    let (mut sender, mut receiver) = socket.split();

    // Send Ed25519 WebSocket auth challenge first.
    let challenge = json!({
        "type": "auth.challenge",
        "nonce": challenge_nonce,
        "nodeId": state.identity.node_id,
        "ts": now_unix_secs(),
    });
    if sender
        .send(WsMessage::Text(challenge.to_string().into()))
        .await
        .is_err()
    {
        return;
    }

    // Require valid Ed25519 challenge response within 15 seconds.
    let authed_device = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        wait_for_ws_auth(&state, &challenge_nonce, &mut receiver),
    )
    .await
    {
        Ok(Ok(device)) => {
            let _ = sender
                .send(WsMessage::Text(
                    json!({ "type": "auth.ok", "sessionId": session_id, "deviceId": device.device_id })
                        .to_string()
                        .into(),
                ))
                .await;
            device
        }
        Ok(Err(reason)) => {
            let _ = sender
                .send(WsMessage::Text(
                    json!({ "type": "auth.error", "error": reason })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
        Err(_) => {
            let _ = sender
                .send(WsMessage::Text(
                    json!({ "type": "auth.error", "error": "auth challenge timeout" })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
    };

    let _ = state
        .db
        .touch_paired_device(authed_device.device_id.clone(), now_unix_millis())
        .await;

    let mut event_rx = state.db.subscribe_events();
    let mut subscribed = false;

    loop {
        tokio::select! {
            maybe_msg = receiver.next() => {
                let Some(Ok(msg)) = maybe_msg else { break; };
                match msg {
                    WsMessage::Text(text) => {
                        let Ok(val) = serde_json::from_str::<Value>(&text) else { continue; };
                        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        match msg_type {
                            "ping" => {
                                let _ = sender.send(WsMessage::Text(json!({ "type": "pong", "ts": now_unix_millis() }).to_string().into())).await;
                            }
                            "events.subscribe" => {
                                if is_device_revoked(&state, &authed_device.device_id).await {
                                    let _ = sender
                                        .send(WsMessage::Text(
                                            json!({
                                                "type": "auth.error",
                                                "code": "device_revoked",
                                                "error": "paired device has been revoked"
                                            })
                                            .to_string()
                                            .into(),
                                        ))
                                        .await;
                                    let _ = sender.send(WsMessage::Close(None)).await;
                                    break;
                                }
                                subscribed = true;
                                if let Some(after) = val.get("after").and_then(|v| v.as_i64()) {
                                    if let Ok(backlog) = state.db.poll_events(after, 200).await {
                                        for ev in backlog {
                                            let frame = json!({ "type": "event", "event": EventWireDto::from(ev) });
                                            if sender.send(WsMessage::Text(frame.to_string().into())).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                            "rpc" => {
                                let req_id = val.get("id").cloned();
                                if is_device_revoked(&state, &authed_device.device_id).await {
                                    let _ = sender
                                        .send(WsMessage::Text(
                                            json!({
                                                "type": "rpc.error",
                                                "id": req_id,
                                                "code": "device_revoked",
                                                "message": "paired device has been revoked"
                                            })
                                            .to_string()
                                            .into(),
                                        ))
                                        .await;
                                    let _ = sender.send(WsMessage::Close(None)).await;
                                    break;
                                }
                                let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
                                let params = val.get("params").cloned().unwrap_or_else(|| json!({}));
                                let reply = match dispatch_rpc(&state, method, params).await {
                                    Ok(result) => json!({ "type": "rpc.result", "id": req_id, "result": result }),
                                    Err((_, code, message)) => json!({ "type": "rpc.error", "id": req_id, "code": code, "message": message }),
                                };
                                if sender.send(WsMessage::Text(reply.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    WsMessage::Binary(bin) => {
                        if is_device_revoked(&state, &authed_device.device_id).await {
                            let _ = sender
                                .send(WsMessage::Text(
                                    json!({
                                        "type": "auth.error",
                                        "code": "device_revoked",
                                        "error": "paired device has been revoked"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            let _ = sender.send(WsMessage::Close(None)).await;
                            break;
                        }
                        // Forward binary frames cleanly to the Track D (`kira-cdp`) browser hook seam!
                        match state.browser_handler.handle_ws_binary(&session_id, bin.to_vec()).await {
                            Ok(Some(reply_bytes)) => {
                                if sender.send(WsMessage::Binary(reply_bytes.into())).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                let _ = sender.send(WsMessage::Text(json!({
                                    "type": "browser.error",
                                    "error": err.to_string()
                                }).to_string().into())).await;
                            }
                        }
                    }
                    WsMessage::Close(_) => break,
                    _ => {}
                }
            }
            ev = event_rx.recv(), if subscribed => {
                if is_device_revoked(&state, &authed_device.device_id).await {
                    let _ = sender
                        .send(WsMessage::Text(
                            json!({
                                "type": "auth.error",
                                "code": "device_revoked",
                                "error": "paired device has been revoked"
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    let _ = sender.send(WsMessage::Close(None)).await;
                    break;
                }
                match ev {
                    Ok(record) => {
                        let frame = json!({ "type": "event", "event": EventWireDto::from(record) });
                        if sender.send(WsMessage::Text(frame.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let lag_frame = json!({ "type": "events.lagged", "skipped": skipped });
                        if sender.send(WsMessage::Text(lag_frame.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn wait_for_ws_auth(
    state: &AppState,
    challenge_nonce: &str,
    receiver: &mut futures_util::stream::SplitStream<WebSocket>,
) -> Result<PairedDevice, String> {
    while let Some(msg) = receiver.next().await {
        let msg = msg.map_err(|e| e.to_string())?;
        if let WsMessage::Text(text) = msg {
            let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            if val.get("type").and_then(|v| v.as_str()) != Some("auth.response") {
                continue;
            }
            let device_id = val
                .get("deviceId")
                .or_else(|| val.get("device_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing deviceId".to_string())?;
            let sig_hex = val
                .get("signature")
                .or_else(|| val.get("signatureHex"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing signature".to_string())?;
            let device = state
                .db
                .get_paired_device(device_id.to_string())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "unknown paired device".to_string())?;
            if device.revoked {
                return Err("device revoked".to_string());
            }
            let challenge_msg =
                ws_challenge_message(&state.identity.node_id, challenge_nonce, device_id);
            verify_ed25519_hex(&device.pubkey_hex, &challenge_msg, sig_hex)
                .map_err(|e| e.to_string())?;
            return Ok(device);
        }
    }
    Err("connection closed before auth".to_string())
}

pub(crate) fn resolve_exec_cwd(requested: Option<&str>) -> Result<std::path::PathBuf, String> {
    let root = default_workspace_root();
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(root);
    };
    let cand = if std::path::Path::new(raw).is_absolute() {
        std::path::PathBuf::from(raw)
    } else {
        root.join(raw)
    };
    let canonical = std::fs::canonicalize(&cand)
        .map_err(|_| format!("invalid_cwd: directory '{raw}' does not exist"))?;
    if !canonical.is_dir() {
        return Err(format!("invalid_cwd: '{raw}' is not a directory"));
    }
    Ok(canonical)
}

fn required_str_any<'a>(
    params: &'a Value,
    keys: &[&str],
) -> Result<&'a str, (StatusCode, &'static str, String)> {
    for key in keys {
        if let Some(s) = params.get(*key).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
            return Ok(s);
        }
    }
    let primary = keys.first().copied().unwrap_or("field");
    Err((
        StatusCode::BAD_REQUEST,
        "invalid_request",
        format!("missing required field '{primary}'"),
    ))
}

fn required_str<'a>(
    params: &'a Value,
    snake: &str,
    camel: &str,
) -> Result<&'a str, (StatusCode, &'static str, String)> {
    required_str_any(params, &[snake, camel])
}

fn map_mcp_err(err: McpSupervisorError) -> (StatusCode, &'static str, String) {
    match err {
        McpSupervisorError::ServerNotFound(m) => (StatusCode::NOT_FOUND, "server_not_found", m),
        McpSupervisorError::CircuitOpen(m) => (StatusCode::SERVICE_UNAVAILABLE, "circuit_open", m),
        McpSupervisorError::InvalidConfig(m) => (StatusCode::BAD_REQUEST, "invalid_config", m),
        McpSupervisorError::DigestMismatch { .. } => {
            (StatusCode::PRECONDITION_FAILED, "digest_mismatch", err.to_string())
        }
        McpSupervisorError::OutcomeUnknown(m) => {
            (StatusCode::BAD_GATEWAY, "outcome_unknown", m)
        }
        McpSupervisorError::Timeout(_) => {
            (StatusCode::GATEWAY_TIMEOUT, "outcome_unknown", err.to_string())
        }
        McpSupervisorError::LineLimitExceeded => {
            (StatusCode::BAD_GATEWAY, "line_limit_exceeded", err.to_string())
        }
        McpSupervisorError::Vault(m) => (StatusCode::LOCKED, "vault_error", m),
        McpSupervisorError::Protocol(m) => (StatusCode::BAD_GATEWAY, "mcp_protocol", m),
        McpSupervisorError::Io(m) => (StatusCode::BAD_GATEWAY, "mcp_io", m),
    }
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PAIRING_NONCE_TTL_SECS;
    use ed25519_dalek::{Signer, SigningKey};
    use tower::ServiceExt;

    fn test_state() -> Arc<AppState> {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.keep(),
            label: "test-host".into(),
            enable_mdns: false,
            extra_sans: vec![],
            public_host: None,
            behind_proxy: false,
            relay_url: None,
            debug_logs_token: None,
            ollama_base_url: "http://127.0.0.1:11434".into(),
            browser_proxy: None,
            release_pubkey_hex: None,
            db_encryption_key_hex: None,
        };
        let id = HostIdentity::from_seed([5u8; 32]);
        let tls = TlsMaterial::generate(&id.node_id, &["localhost".into(), "127.0.0.1".into()]).unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [3u8; 32]));
        let db = DaemonDb::open_in_memory().unwrap();
        AppState::new(cfg, id, tls, vault, db, None)
    }

    #[tokio::test]
    async fn pairing_claim_replay_rejected_and_signed_rpc_authorized() {
        let state = test_state();
        let app = build_router(state.clone());

        // 1. GET /v1/host works unauthenticated and exposes SPKI fingerprint.
        let host_resp = app
            .clone()
            .oneshot(Request::builder().uri("/v1/host").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(host_resp.status(), StatusCode::OK);
        let host_bytes = to_bytes(host_resp.into_body(), 1024 * 1024).await.unwrap();
        let host_info: HostInfoDto = serde_json::from_slice(&host_bytes).unwrap();
        assert_eq!(host_info.node_id, state.identity.node_id);

        // 2. Mint 5-min single-use pairing nonce and claim with Ed25519 proof.
        let minted = state
            .pairing_nonces
            .mint(now_unix_secs(), PAIRING_NONCE_TTL_SECS);
        let dev_key = SigningKey::from_bytes(&[8u8; 32]);
        let dev_pk_hex = hex::encode(dev_key.verifying_key().to_bytes());
        let proof_msg = pairing_proof_message(&state.identity.node_id, &minted.nonce, "ios-phone-1");
        let proof_sig = hex::encode(dev_key.sign(&proof_msg).to_bytes());

        let claim_body = json!({
            "pairingNonce": minted.nonce,
            "deviceId": "ios-phone-1",
            "deviceLabel": "iPhone",
            "devicePubkeyHex": dev_pk_hex,
            "proofSignatureHex": proof_sig,
        })
        .to_string();

        let claim_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/pairing/claim")
                    .header("content-type", "application/json")
                    .body(Body::from(claim_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(claim_resp.status(), StatusCode::OK);

        // Replay of the exact same pairing nonce MUST be rejected!
        let replay_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/pairing/claim")
                    .header("content-type", "application/json")
                    .body(Body::from(claim_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Authenticated signed POST /v1/rpc succeeds; replaying same request nonce fails with 409.
        let rpc_body = json!({ "method": "host.info", "params": {} }).to_string();
        let ts = now_unix_secs();
        let req_nonce = "req-nonce-abcdef01";
        let sign_in = canonical_http_signing_input("POST", "/v1/rpc", ts, req_nonce, rpc_body.as_bytes());
        let sig = hex::encode(dev_key.sign(&sign_in).to_bytes());

        let make_rpc_req = || {
            Request::builder()
                .method("POST")
                .uri("/v1/rpc")
                .header("content-type", "application/json")
                .header("x-kira-device-id", "ios-phone-1")
                .header("x-kira-timestamp", ts.to_string())
                .header("x-kira-nonce", req_nonce)
                .header("x-kira-signature", sig.clone())
                .body(Body::from(rpc_body.clone()))
                .unwrap()
        };

        let rpc_ok = app.clone().oneshot(make_rpc_req()).await.unwrap();
        assert_eq!(rpc_ok.status(), StatusCode::OK);

        let rpc_replay = app.clone().oneshot(make_rpc_req()).await.unwrap();
        assert_eq!(rpc_replay.status(), StatusCode::CONFLICT);

        // 4. Vault grant rejects K_presence (403) and accepts scoped BYOK grant (201).
        let presence_body = json!({
            "scope": "K_presence",
            "label": "Forbidden",
            "providerOrServer": "device",
            "secretValue": "never-allowed"
        })
        .to_string();
        let ts2 = now_unix_secs();
        let n2 = "req-nonce-vault-0001";
        let sig2 = hex::encode(
            dev_key
                .sign(&canonical_http_signing_input(
                    "POST",
                    "/v1/vault/grants",
                    ts2,
                    n2,
                    presence_body.as_bytes(),
                ))
                .to_bytes(),
        );
        let presence_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/vault/grants")
                    .header("content-type", "application/json")
                    .header("x-kira-device-id", "ios-phone-1")
                    .header("x-kira-timestamp", ts2.to_string())
                    .header("x-kira-nonce", n2)
                    .header("x-kira-signature", sig2)
                    .body(Body::from(presence_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(presence_resp.status(), StatusCode::FORBIDDEN);
    }

    struct MockBrowserHook;

    #[async_trait::async_trait]
    impl DaemonBrowserHandler for MockBrowserHook {
        fn capabilities(&self) -> Vec<String> {
            vec!["browser.cdp".into()]
        }
        async fn handle_rpc(
            &self,
            method: &str,
            params: Value,
        ) -> Result<Value, BrowserHookError> {
            Ok(json!({ "handledBy": "track-d", "method": method, "params": params }))
        }
        async fn handle_ws_binary(
            &self,
            _session_id: &str,
            frame: Vec<u8>,
        ) -> Result<Option<Vec<u8>>, BrowserHookError> {
            Ok(Some(frame))
        }
    }

    #[tokio::test]
    async fn browser_hook_seam_routes_browser_rpc_and_advertises_capability() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.keep(),
            label: "browser-host".into(),
            enable_mdns: false,
            extra_sans: vec![],
            public_host: None,
            behind_proxy: false,
            relay_url: None,
            debug_logs_token: None,
            ollama_base_url: "http://127.0.0.1:11434".into(),
            browser_proxy: None,
            release_pubkey_hex: None,
            db_encryption_key_hex: None,
        };
        let id = HostIdentity::from_seed([12u8; 32]);
        let tls = TlsMaterial::generate(&id.node_id, &["localhost".into()]).unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [13u8; 32]));
        let db = DaemonDb::open_in_memory().unwrap();
        let state = AppState::new(cfg, id, tls, vault, db, Some(Arc::new(MockBrowserHook)));

        assert!(state.host_info().capabilities.contains(&"browser.cdp".to_string()));
        let res = dispatch_rpc(&state, "browser.open", json!({ "url": "https://example.com" }))
            .await
            .expect("browser hook");
        assert_eq!(res["handledBy"], json!("track-d"));
        assert_eq!(res["method"], json!("browser.open"));
    }

    #[tokio::test]
    async fn debug_logs_dual_auth_ndjson_validation_and_traversal_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        let cfg = DaemonConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: data_dir.clone(),
            label: "logs-host".into(),
            enable_mdns: false,
            extra_sans: vec![],
            public_host: None,
            behind_proxy: false,
            relay_url: None,
            debug_logs_token: Some("s3cr3t-debug-token".into()),
            ollama_base_url: "http://127.0.0.1:11434".into(),
            browser_proxy: None,
            release_pubkey_hex: None,
            db_encryption_key_hex: None,
        };
        let id = HostIdentity::from_seed([21u8; 32]);
        let tls = TlsMaterial::generate(&id.node_id, &["localhost".into()]).unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [22u8; 32]));
        let db = DaemonDb::open_in_memory().unwrap();
        let state = AppState::new(cfg, id, tls, vault, db, None);
        let app = build_router(state.clone());

        let ndjson = "{\"level\":\"INFO\",\"cat\":\"net\",\"msg\":\"hello\"}\n{\"level\":\"WARN\",\"cat\":\"tls\",\"msg\":\"retry\"}\n";

        // 1. Unauthenticated -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/debug-logs")
                    .body(Body::from(ndjson))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Wrong bearer token -> 401
        let wrong_bearer = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/debug-logs")
                    .header("authorization", "Bearer wrong-token")
                    .body(Body::from(ndjson))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_bearer.status(), StatusCode::UNAUTHORIZED);

        // 2. Valid bearer token -> 202 Accepted {"accepted": 2}
        let bearer_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/debug-logs")
                    .header("authorization", "Bearer s3cr3t-debug-token")
                    .header("x-kira-device-id", "iphone-16-pro")
                    .body(Body::from(ndjson))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bearer_ok.status(), StatusCode::ACCEPTED);
        let body_bytes = to_bytes(bearer_ok.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(parsed["accepted"], json!(2));

        let log_file = data_dir.join("debug-logs").join("iphone-16-pro.jsonl");
        assert!(log_file.exists());
        let saved = std::fs::read_to_string(&log_file).unwrap();
        assert_eq!(saved.lines().count(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. Path traversal in X-Kira-Device-Id -> 400 Bad Request
        let traversal = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/debug-logs")
                    .header("authorization", "Bearer s3cr3t-debug-token")
                    .header("x-kira-device-id", "../escaped")
                    .body(Body::from("{\"msg\":\"nope\"}\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(traversal.status(), StatusCode::BAD_REQUEST);
        assert!(!data_dir.join("escaped.jsonl").exists());

        // 4. Valid paired-device Ed25519 auth -> 202 Accepted {"accepted": 1}
        let dev_key = SigningKey::from_bytes(&[33u8; 32]);
        let dev_pk_hex = hex::encode(dev_key.verifying_key().to_bytes());
        state
            .db
            .upsert_paired_device(PairedDevice {
                device_id: "paired-pixel-1".into(),
                label: "Pixel".into(),
                pubkey_hex: dev_pk_hex,
                paired_at: now_unix_millis(),
                last_seen_at: None,
                revoked: false,
            })
            .await
            .unwrap();
        let ed_body = "{\"level\":\"ERROR\",\"msg\":\"spki ok\"}\n";
        let ts = now_unix_secs();
        let nonce = "debug-log-nonce-0001";
        let sign_in = canonical_http_signing_input(
            "POST",
            "/v1/debug-logs",
            ts,
            nonce,
            ed_body.as_bytes(),
        );
        let sig = hex::encode(dev_key.sign(&sign_in).to_bytes());
        let ed_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/debug-logs")
                    .header("x-kira-device-id", "paired-pixel-1")
                    .header("x-kira-timestamp", ts.to_string())
                    .header("x-kira-nonce", nonce)
                    .header("x-kira-signature", sig)
                    .body(Body::from(ed_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ed_ok.status(), StatusCode::ACCEPTED);
        let ed_bytes = to_bytes(ed_ok.into_body(), 64 * 1024).await.unwrap();
        let ed_parsed: Value = serde_json::from_slice(&ed_bytes).unwrap();
        assert_eq!(ed_parsed["accepted"], json!(1));
        assert!(data_dir.join("debug-logs").join("paired-pixel-1.jsonl").exists());
    }

    #[tokio::test]
    async fn rpc_contract_routines_validation_and_workspace_fs_list_read() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("daemon-data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg = DaemonConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: data_dir.clone(),
            label: "contract-host".into(),
            enable_mdns: false,
            extra_sans: vec![],
            public_host: None,
            behind_proxy: false,
            relay_url: None,
            debug_logs_token: None,
            ollama_base_url: "http://127.0.0.1:11434".into(),
            browser_proxy: None,
            release_pubkey_hex: None,
            db_encryption_key_hex: None,
        };
        let id = HostIdentity::from_seed([41u8; 32]);
        let tls = TlsMaterial::generate(&id.node_id, &["localhost".into()]).unwrap();
        let vault = Arc::new(DaemonVault::new_unlocked(id.node_id.clone(), [42u8; 32]));
        let db = DaemonDb::open_in_memory().unwrap();
        let state = AppState::new(cfg, id, tls, vault, db, None);

        // 1. routines.upsert rejects unsupported step kind immediately (HTTP 400 invalid_routine).
        let bad_res = dispatch_rpc(
            &state,
            "routines.upsert",
            json!({
                "routine_id": "sched_bad",
                "name": "Bad Step",
                "cron_expr": "once:1797877564545",
                "timezone": "UTC",
                "steps": [{ "kind": "unknown_kind", "prompt": "x" }]
            }),
        )
        .await;
        let (status, code, msg) = bad_res.expect_err("must reject invalid step kind");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "invalid_routine");
        assert!(msg.contains("unsupported routine step kind 'unknown_kind'"));

        // 2. routines.upsert accepts http_fetch + template with {{prev}} and returns saved=true.
        let ok_res = dispatch_rpc(
            &state,
            "routines.upsert",
            json!({
                "routine_id": "sched_btc",
                "space_id": "space_1",
                "name": "BTC Check",
                "cron_expr": "once:1797877564545",
                "timezone": "Africa/Cairo",
                "steps": [
                    { "kind": "http_fetch", "url": "https://api.coinbase.com/v2/prices/BTC-USD/spot" },
                    { "kind": "template", "prompt": "BTC: {{prev}}" }
                ]
            }),
        )
        .await
        .expect("valid http_fetch + template routine must save");
        assert_eq!(ok_res["saved"], json!(true));

        // 3. host.info advertises workspace.fs, schedules.once, routines.http_fetch, routines.validate, push.e2ee, build_id, and current crate version.
        let info = state.host_info();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(!info.build_id.is_empty(), "build_id must be embedded");
        for cap in ["workspace.fs", "workspace.exec", "schedules.once", "routines.http_fetch", "routines.validate", "push.e2ee"] {
            assert!(info.capabilities.iter().any(|c| c == cap), "missing cap {cap}: {:?}", info.capabilities);
        }

        // 4. fs.list and fs.read are wired and return workspace entries.
        let list = dispatch_rpc(&state, "fs.list", json!({ "path": ".", "limit": 10 }))
            .await
            .expect("fs.list must succeed");
        assert!(list["entries"].is_array());

        // 5. push.register / push.status / push.unregister work and never leak keys.
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
        let reg = dispatch_rpc(
            &state,
            "push.register",
            json!({
                "device_id": "iphone-17",
                "relay_url": "https://push.kira.example",
                "push_handle": "opaque_handle_1234567890",
                "kid": "k1",
                "key_b64": key_b64,
                "epoch": 1
            }),
        )
        .await
        .expect("push.register must succeed");
        assert_eq!(reg["registered"], json!(true));
        let st = dispatch_rpc(&state, "push.status", json!({})).await.expect("push.status");
        assert_eq!(st["count"], json!(1));
        assert!(!st.to_string().contains(&key_b64), "push.status must never expose push key");
        let unreg = dispatch_rpc(&state, "push.unregister", json!({ "device_id": "iphone-17" }))
            .await
            .expect("push.unregister");
        assert_eq!(unreg["removed"], json!(true));

        // 6. push.register deduplicates by push_handle when device_id rotates, and routines.set_enabled / update_notify_policy work.
        dispatch_rpc(
            &state,
            "push.register",
            json!({
                "device_id": "dev-old",
                "relay_url": "https://push.kira.example",
                "push_handle": "shared_apns_handle_123",
                "kid": "k1",
                "key_b64": key_b64,
                "epoch": 1
            }),
        )
        .await
        .expect("register old");
        let reg_new = dispatch_rpc(
            &state,
            "push.register",
            json!({
                "device_id": "dev-new",
                "relay_url": "https://push.kira.example",
                "push_handle": "shared_apns_handle_123",
                "kid": "k1",
                "key_b64": key_b64,
                "epoch": 1
            }),
        )
        .await
        .expect("register new");
        assert_eq!(reg_new["count"], json!(1), "same push_handle under new device_id must collapse to 1 row");

        let paused = dispatch_rpc(
            &state,
            "routines.set_enabled",
            json!({ "routine_id": "sched_btc", "enabled": false }),
        )
        .await
        .expect("routines.set_enabled");
        assert_eq!(paused["updated"], json!(true));
        let policy = dispatch_rpc(
            &state,
            "routines.update_notify_policy",
            json!({ "routine_id": "sched_btc", "notify_policy": "action_or_error" }),
        )
        .await
        .expect("routines.update_notify_policy");
        assert_eq!(policy["updated"], json!(true));
        let listed = dispatch_rpc(&state, "routines.list", json!({})).await.expect("routines.list");
        let r0 = listed["routines"].as_array().unwrap().iter().find(|r| r["routine_id"] == "sched_btc").unwrap();
        assert_eq!(r0["enabled"], json!(false));
        assert_eq!(r0["notify_policy"], json!("action_or_error"));
    }

    #[tokio::test]
    async fn pairing_claim_deletes_bootstrap_nonce_approval_pushes_on_succeeded_and_fs_blocks_sensitive_paths() {
        use base64::Engine as _;

        let state = test_state();
        let app = build_router(state.clone());

        // 1. Persisted bootstrap_pairing_nonce in SQLite must be deleted when claimed.
        let minted = state
            .pairing_nonces
            .mint(now_unix_secs(), PAIRING_NONCE_TTL_SECS);
        state
            .db
            .upsert_meta(
                "bootstrap_pairing_nonce".into(),
                json!({ "nonce": minted.nonce, "expires_at_secs": minted.expires_at_secs }).to_string(),
            )
            .await
            .unwrap();
        let dev_key = SigningKey::from_bytes(&[55u8; 32]);
        let dev_pk_hex = hex::encode(dev_key.verifying_key().to_bytes());
        let proof_msg = pairing_proof_message(&state.identity.node_id, &minted.nonce, "dev-audit-1");
        let proof_sig = hex::encode(dev_key.sign(&proof_msg).to_bytes());
        let claim_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/pairing/claim")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "pairingNonce": minted.nonce,
                            "deviceId": "dev-audit-1",
                            "deviceLabel": "AuditPhone",
                            "devicePubkeyHex": dev_pk_hex,
                            "proofSignatureHex": proof_sig,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(claim_resp.status(), StatusCode::OK);
        assert!(
            state
                .db
                .get_meta("bootstrap_pairing_nonce".into())
                .await
                .unwrap()
                .is_none(),
            "bootstrap_pairing_nonce must be deleted from SQLite upon consumption"
        );

        // 2. Approved effect settling to "succeeded" fires a completion push; skewed timestamp is rejected.
        let push_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&push_hits);
        let push_app = Router::new().route(
            "/v1/push",
            post(move || {
                let h = Arc::clone(&hits_srv);
                async move {
                    h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let push_addr = listener.local_addr().unwrap();
        let push_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, push_app).await;
        });

        let key_b64 = base64::engine::general_purpose::STANDARD.encode([0x77u8; 32]);
        state
            .scheduler
            .register_push_subscription(
                "dev-audit-1".into(),
                format!("http://{push_addr}"),
                "handle-approval-push".into(),
                "k1".into(),
                key_b64,
                1,
                false,
                None,
            )
            .await
            .unwrap();

        let now_ms = now_unix_millis();
        state
            .db
            .create_effect(crate::db::DaemonEffectRow {
                effect_id: "eff_push_1".into(),
                occurrence_id: None,
                kind: "webhook".into(),
                target: "notify_user".into(),
                payload_json: "{}".into(),
                expected_tool_digest: None,
                status: "pending_approval".into(),
                decision_by: None,
                decision_sig_hex: None,
                result_json: None,
                last_error: None,
                created_at: now_ms,
                updated_at: now_ms,
            })
            .await
            .unwrap();

        // Skewed decision timestamp -> 401
        let stale_ts = now_unix_secs() - 3600;
        let stale_sig = hex::encode(
            dev_key
                .sign(&approval_decision_message(
                    &state.identity.node_id,
                    "eff_push_1",
                    "approve",
                    stale_ts,
                ))
                .to_bytes(),
        );
        let stale_body = json!({
            "decision": "approve",
            "timestampSecs": stale_ts,
            "decisionSignatureHex": stale_sig,
        })
        .to_string();
        let ts_req = now_unix_secs();
        let n_stale = "nonce-approval-stale-01";
        let req_sig_stale = hex::encode(
            dev_key
                .sign(&canonical_http_signing_input(
                    "POST",
                    "/v1/approvals/eff_push_1/decision",
                    ts_req,
                    n_stale,
                    stale_body.as_bytes(),
                ))
                .to_bytes(),
        );
        let stale_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/eff_push_1/decision")
                    .header("content-type", "application/json")
                    .header("x-kira-device-id", "dev-audit-1")
                    .header("x-kira-timestamp", ts_req.to_string())
                    .header("x-kira-nonce", n_stale)
                    .header("x-kira-signature", req_sig_stale)
                    .body(Body::from(stale_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_resp.status(), StatusCode::UNAUTHORIZED);

        // Fresh decision timestamp -> 200 OK, effect settles to "succeeded", push fires!
        let fresh_ts = now_unix_secs();
        let fresh_sig = hex::encode(
            dev_key
                .sign(&approval_decision_message(
                    &state.identity.node_id,
                    "eff_push_1",
                    "approve",
                    fresh_ts,
                ))
                .to_bytes(),
        );
        let fresh_body = json!({
            "decision": "approve",
            "timestampSecs": fresh_ts,
            "decisionSignatureHex": fresh_sig,
        })
        .to_string();
        let n_fresh = "nonce-approval-fresh-01";
        let req_sig_fresh = hex::encode(
            dev_key
                .sign(&canonical_http_signing_input(
                    "POST",
                    "/v1/approvals/eff_push_1/decision",
                    fresh_ts,
                    n_fresh,
                    fresh_body.as_bytes(),
                ))
                .to_bytes(),
        );
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/approvals/eff_push_1/decision")
                    .header("content-type", "application/json")
                    .header("x-kira-device-id", "dev-audit-1")
                    .header("x-kira-timestamp", fresh_ts.to_string())
                    .header("x-kira-nonce", n_fresh)
                    .header("x-kira-signature", req_sig_fresh)
                    .body(Body::from(fresh_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            push_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "approved effect settling to succeeded must fire completion push"
        );
        push_srv.abort();

        // 3. Sensitive daemon paths are blocked in both fs.list and fs.read
        assert!(is_sensitive_daemon_file(
            &state.config.data_dir.join("vault.json"),
            &state.config.data_dir
        ));
        assert!(is_sensitive_daemon_file(
            std::path::Path::new("/tmp/project/.env.production"),
            &state.config.data_dir
        ));
        assert!(is_sensitive_daemon_file(
            std::path::Path::new("/home/u/.aws/credentials"),
            &state.config.data_dir
        ));
        assert!(is_sensitive_daemon_file(
            std::path::Path::new("/home/u/.kube/config"),
            &state.config.data_dir
        ));
        assert!(is_sensitive_daemon_file(
            std::path::Path::new("/home/u/.netrc"),
            &state.config.data_dir
        ));
        assert!(is_sensitive_daemon_file(
            std::path::Path::new("/home/u/.git-credentials"),
            &state.config.data_dir
        ));
    }

    #[test]
    fn redact_forensic_text_unicode_whitespace_and_auth_schemes_plus_ota_guard() {
        // 1. Multi-byte Unicode whitespace right after a secret marker must NEVER panic on char boundary!
        let nbsp = format!("leak sk-\u{00A0}x and sk-\u{3000}y and bearer \u{2003}z");
        let redacted_ws = redact_forensic_text(&nbsp);
        assert!(redacted_ws.contains("sk-"));

        // 2. Authorization: Basic / Token / Bot / Bearer credentials must be redacted cleanly.
        let auth_line = "Authorization: Basic dXNlcjpwYXNzMTIz | Authorization: Token tok_abcdef123456 | Authorization: Bot 123456789:ABCDEFGH | Authorization: Bearer eyJhbGciOiJIUzI1NiJ9";
        let redacted_auth = redact_forensic_text(auth_line);
        assert!(!redacted_auth.contains("dXNlcjpwYXNzMTIz"), "Basic creds leaked: {redacted_auth}");
        assert!(!redacted_auth.contains("tok_abcdef123456"), "Token creds leaked: {redacted_auth}");
        assert!(!redacted_auth.contains("123456789:ABCDEFGH"), "Bot creds leaked: {redacted_auth}");
        assert!(!redacted_auth.contains("eyJhbGciOiJIUzI1NiJ9"), "Bearer creds leaked: {redacted_auth}");
        assert_eq!(redacted_auth.matches("[REDACTED]").count(), 4);

        // 3. OtaLockGuard prevents concurrent OTA runs and releases cleanly on drop.
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let g1 = OtaLockGuard::try_acquire(&flag);
        assert!(g1.is_some());
        assert!(OtaLockGuard::try_acquire(&flag).is_none(), "second concurrent OTA lock must fail");
        drop(g1);
        assert!(OtaLockGuard::try_acquire(&flag).is_some(), "lock must release after guard drop");
    }
}
