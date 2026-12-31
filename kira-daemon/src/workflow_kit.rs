use crate::crypto::DaemonVault;
use crate::db::{DaemonDb, VaultGrantRow};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;

const CONNECTORS_META_KEY: &str = "outbound_connectors_v1";
const MAX_FS_WRITE_BYTES: usize = 512 * 1024;
const MAX_BG_JOBS: usize = 64;
const MAX_BG_BUFFER_BYTES: usize = 64 * 1024;

pub type RpcErr = (StatusCode, &'static str, String);

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn random_hex(n_bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; n_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Resolves a workspace target path that may not exist yet (for `daemon_fs_write`), enforcing
/// strict workspace-root containment and blocking sensitive daemon files (`vault.key`, `.ssh`, etc.).
pub(crate) fn resolve_writable_workspace_path(
    raw: &str,
    data_dir: &Path,
) -> Result<PathBuf, RpcErr> {
    let root = crate::server::default_workspace_root();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "invalid_request", "path is required".into()));
    }
    let candidate = if let Some(stripped) = trimmed.strip_prefix("~/") {
        let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| root.clone());
        home.join(stripped)
    } else if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        root.join(trimmed)
    };

    // Normalize lexical components without following symlinks on non-existent leaf, then canonicalize
    // the nearest existing ancestor to defeat symlink escapes.
    let mut normalized = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err((StatusCode::FORBIDDEN, "path_forbidden", "path escapes workspace root".into()));
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut ancestor = normalized.clone();
    let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
    while !ancestor.exists() {
        let Some(name) = ancestor.file_name() else {
            break;
        };
        tail_parts.push(name.to_os_string());
        if !ancestor.pop() {
            break;
        }
    }
    let mut resolved = ancestor.canonicalize().unwrap_or(ancestor);
    for part in tail_parts.into_iter().rev() {
        resolved.push(part);
    }

    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.clone());
    if !resolved.starts_with(&canonical_root) {
        return Err((
            StatusCode::FORBIDDEN,
            "path_forbidden",
            format!(
                "path '{}' escapes workspace root '{}'",
                resolved.display(),
                canonical_root.display()
            ),
        ));
    }
    if crate::server::is_sensitive_daemon_file(&resolved, data_dir) {
        return Err((
            StatusCode::FORBIDDEN,
            "path_forbidden",
            "refusing to write to sensitive daemon or credential file".into(),
        ));
    }
    Ok(resolved)
}

/// 2.B: Atomic workspace file write with optional `create_dirs`, Unix `mode`, and `if_match_sha256`.
pub(crate) async fn handle_fs_write(data_dir: &Path, params: &Value) -> Result<Value, RpcErr> {
    let raw_path = params
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "path is required".into()))?;
    let content = params
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "content string is required".into()))?;
    if content.len() > MAX_FS_WRITE_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            format!("content exceeds {} byte limit", MAX_FS_WRITE_BYTES),
        ));
    }
    let create_dirs = params
        .get("create_dirs")
        .or_else(|| params.get("createDirs"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let if_match = params
        .get("if_match_sha256")
        .or_else(|| params.get("ifMatchSha256"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mode_opt = params.get("mode").and_then(|v| {
        v.as_u64().or_else(|| {
            v.as_str()
                .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0o"), 8).ok())
        })
    });

    let target = resolve_writable_workspace_path(raw_path, data_dir)?;
    let existed = target.exists();
    let prev_sha = if existed {
        let prev = tokio::fs::read(&target).await.map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, "fs_error", format!("failed reading existing file: {e}"))
        })?;
        Some(sha256_hex(&prev))
    } else {
        None
    };

    if let Some(expected) = if_match {
        match prev_sha.as_deref() {
            Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
            Some(actual) => {
                return Err((
                    StatusCode::CONFLICT,
                    "sha256_mismatch",
                    format!("file changed concurrently (expected {expected}, actual {actual})"),
                ));
            }
            None => {
                return Err((
                    StatusCode::CONFLICT,
                    "sha256_mismatch",
                    format!("if_match_sha256 provided ({expected}) but file does not exist"),
                ));
            }
        }
    }

    if let Some(parent) = target.parent() {
        if !parent.exists() {
            if create_dirs {
                tokio::fs::create_dir_all(parent).await.map_err(|e| {
                    (StatusCode::INTERNAL_SERVER_ERROR, "fs_error", format!("failed creating parent dirs: {e}"))
                })?;
            } else {
                return Err((StatusCode::BAD_REQUEST, "parent_missing", "parent directory does not exist (set create_dirs=true)".into()));
            }
        }
    }

    atomic_write_file(&target, content.as_bytes(), mode_opt).await?;
    let new_sha = sha256_hex(content.as_bytes());
    Ok(json!({
        "ok": true,
        "path": target.to_string_lossy(),
        "bytesWritten": content.len(),
        "sha256": new_sha,
        "previousSha256": prev_sha,
        "created": !existed,
    }))
}

/// 2.B: Targeted search/replace or multi-hunk patch on a workspace file with `dry_run` diff preview.
pub(crate) async fn handle_fs_patch(data_dir: &Path, params: &Value) -> Result<Value, RpcErr> {
    let raw_path = params
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "path is required".into()))?;
    let dry_run = params
        .get("dry_run")
        .or_else(|| params.get("dryRun"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_replace_all = params
        .get("replace_all")
        .or_else(|| params.get("replaceAll"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let if_match = params
        .get("if_match_sha256")
        .or_else(|| params.get("ifMatchSha256"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut edits: Vec<(String, String, bool)> = Vec::new();
    if let Some(arr) = params.get("edits").and_then(Value::as_array) {
        for (i, item) in arr.iter().enumerate() {
            let old_s = item
                .get("old_text")
                .or_else(|| item.get("oldText"))
                .or_else(|| item.get("search"))
                .and_then(Value::as_str)
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", format!("edits[{i}].old_text is required")))?;
            let new_s = item
                .get("new_text")
                .or_else(|| item.get("newText"))
                .or_else(|| item.get("replace"))
                .and_then(Value::as_str)
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", format!("edits[{i}].new_text is required")))?;
            let r_all = item
                .get("replace_all")
                .or_else(|| item.get("replaceAll"))
                .and_then(Value::as_bool)
                .unwrap_or(default_replace_all);
            edits.push((old_s.to_string(), new_s.to_string(), r_all));
        }
    } else {
        let old_s = params
            .get("old_text")
            .or_else(|| params.get("oldText"))
            .or_else(|| params.get("search"))
            .and_then(Value::as_str)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "old_text (or edits) is required".into()))?;
        let new_s = params
            .get("new_text")
            .or_else(|| params.get("newText"))
            .or_else(|| params.get("replace"))
            .and_then(Value::as_str)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "new_text is required".into()))?;
        edits.push((old_s.to_string(), new_s.to_string(), default_replace_all));
    }
    if edits.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "invalid_request", "at least one edit is required".into()));
    }

    let target = resolve_writable_workspace_path(raw_path, data_dir)?;
    let original_bytes = tokio::fs::read(&target).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (StatusCode::NOT_FOUND, "not_found", format!("file not found: {}", target.display()))
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, "fs_error", format!("failed reading file: {e}"))
        }
    })?;
    let current_sha = sha256_hex(&original_bytes);
    if let Some(expected) = if_match {
        if !expected.eq_ignore_ascii_case(&current_sha) {
            return Err((
                StatusCode::CONFLICT,
                "sha256_mismatch",
                format!("file changed concurrently (expected {expected}, actual {current_sha})"),
            ));
        }
    }
    let original = String::from_utf8(original_bytes).map_err(|_| {
        (StatusCode::BAD_REQUEST, "binary_file", "cannot text-patch a non-UTF-8 binary file".into())
    })?;

    let mut updated = original.clone();
    let mut total_replacements = 0usize;
    let mut hunk_previews: Vec<String> = Vec::new();
    for (idx, (old_s, new_s, replace_all)) in edits.iter().enumerate() {
        if old_s.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "invalid_request", format!("edit[{idx}].old_text must not be empty")));
        }
        let count = updated.matches(old_s.as_str()).count();
        if count == 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                "patch_target_not_found",
                format!("edit[{idx}].old_text not found in {}", target.display()),
            ));
        }
        if count > 1 && !replace_all {
            return Err((
                StatusCode::CONFLICT,
                "patch_target_ambiguous",
                format!("edit[{idx}].old_text matched {count} times; provide more surrounding context or replace_all:true"),
            ));
        }
        updated = if *replace_all {
            total_replacements += count;
            updated.replace(old_s.as_str(), new_s.as_str())
        } else {
            total_replacements += 1;
            updated.replacen(old_s.as_str(), new_s.as_str(), 1)
        };
        let mut preview = format!("@@ hunk {} ({}x) @@\n", idx + 1, if *replace_all { count } else { 1 });
        for l in old_s.lines().take(12) {
            preview.push('-');
            preview.push_str(l);
            preview.push('\n');
        }
        for l in new_s.lines().take(12) {
            preview.push('+');
            preview.push_str(l);
            preview.push('\n');
        }
        hunk_previews.push(preview);
    }

    if updated.len() > MAX_FS_WRITE_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            format!("patched file exceeds {} byte limit", MAX_FS_WRITE_BYTES),
        ));
    }

    let new_sha = sha256_hex(updated.as_bytes());
    if !dry_run {
        atomic_write_file(&target, updated.as_bytes(), None).await?;
    }
    Ok(json!({
        "ok": true,
        "path": target.to_string_lossy(),
        "patched": !dry_run,
        "dryRun": dry_run,
        "replacements": total_replacements,
        "previousSha256": current_sha,
        "sha256": new_sha,
        "totalLines": updated.lines().count(),
        "diffPreview": hunk_previews.join("\n").chars().take(4_000).collect::<String>(),
    }))
}

async fn atomic_write_file(target: &Path, bytes: &[u8], mode_opt: Option<u64>) -> Result<(), RpcErr> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.kira_tmp_{}",
        target.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        random_hex(6)
    );
    let tmp_path = parent.join(tmp_name);
    tokio::fs::write(&tmp_path, bytes).await.map_err(|e| {
        (StatusCode::INTERNAL_SERVER_ERROR, "fs_error", format!("failed writing temp file: {e}"))
    })?;
    #[cfg(unix)]
    if let Some(mode) = mode_opt {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode((mode as u32) & 0o777));
    }
    if let Err(e) = tokio::fs::rename(&tmp_path, target).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "fs_error", format!("atomic rename failed: {e}")));
    }
    Ok(())
}

/// 2.E: Scoped encrypted secret vault management (NEVER returns secret values!).
pub(crate) async fn handle_secrets_list(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let scope_filter = params
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let grants = db
        .list_vault_grant_summaries()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let items: Vec<Value> = grants
        .into_iter()
        .filter(|g| !g.revoked)
        .filter(|g| {
            if let Some(want) = scope_filter {
                g.scope == want
            } else {
                matches!(g.scope.as_str(), "script_secret" | "routine_secret" | "connector")
            }
        })
        .map(|g| {
            json!({
                "name": g.provider_or_server,
                "scope": g.scope,
                "label": g.label,
                "grantId": g.grant_id,
                "createdAt": g.created_at,
                "expiresAt": g.expires_at,
            })
        })
        .collect();
    Ok(json!({ "ok": true, "secrets": items, "count": items.len() }))
}

pub(crate) async fn handle_secrets_set(
    db: &DaemonDb,
    vault: &DaemonVault,
    params: &Value,
) -> Result<Value, RpcErr> {
    let name = params
        .get("name")
        .or_else(|| params.get("secret_name"))
        .or_else(|| params.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 96 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "name must be 1..96 ASCII characters [A-Za-z0-9_.-]".into(),
            )
        })?;
    let value = params
        .get("value")
        .or_else(|| params.get("secret"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 16_384)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "non-empty secret value is required".into()))?;
    let scope = params
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| matches!(*s, "script_secret" | "routine_secret" | "connector"))
        .unwrap_or("script_secret");
    let label = params
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    let expires_at = params
        .get("ttl_secs")
        .or_else(|| params.get("ttlSecs"))
        .and_then(Value::as_i64)
        .filter(|v| *v > 0)
        .map(|s| now_ms().saturating_add(s.saturating_mul(1000)));

    let grant_id = format!("sec_{scope}_{name}");
    let sealed = vault
        .seal_grant(&grant_id, scope, value.as_bytes())
        .map_err(|e| (StatusCode::LOCKED, "vault_error", e.to_string()))?;
    db.upsert_vault_grant(VaultGrantRow {
        grant_id: grant_id.clone(),
        scope: scope.to_string(),
        label: label.to_string(),
        provider_or_server: name.to_string(),
        nonce_hex: sealed.nonce_hex,
        ciphertext_b64: sealed.ciphertext_b64,
        expires_at,
        created_at: now_ms(),
        revoked: false,
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    Ok(json!({
        "ok": true,
        "saved": true,
        "name": name,
        "scope": scope,
        "grantId": grant_id,
        "expiresAt": expires_at,
    }))
}

pub(crate) async fn handle_secrets_delete(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let name = params
        .get("name")
        .or_else(|| params.get("secret_name"))
        .or_else(|| params.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "name is required".into()))?;
    let scope_opt = params.get("scope").and_then(Value::as_str).map(str::trim);
    let grants = db
        .list_vault_grant_summaries()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let mut revoked_count = 0usize;
    for g in grants {
        let scope_ok = match scope_opt {
            Some(s) => g.scope == s,
            None => matches!(g.scope.as_str(), "script_secret" | "routine_secret" | "connector"),
        };
        if !g.revoked && scope_ok && (g.provider_or_server == name || g.grant_id == name) {
            if db.revoke_vault_grant(g.grant_id).await.unwrap_or(false) {
                revoked_count += 1;
            }
        }
    }
    Ok(json!({ "ok": true, "deleted": revoked_count > 0, "revokedCount": revoked_count, "name": name }))
}

/// Resolves `secret_env_bindings` (`{ "ENV_VAR": "secret_name" }`) into decrypted `(env_name, value)` pairs
/// for runtime env injection. Fails closed on expired/revoked/missing secrets.
pub(crate) async fn resolve_secret_env_bindings(
    db: &DaemonDb,
    vault: &DaemonVault,
    bindings: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, String> {
    if bindings.is_empty() {
        return Ok(Vec::new());
    }
    let grants = db.list_vault_grant_summaries().await.map_err(|e| e.to_string())?;
    let now = now_ms();
    let mut out = Vec::with_capacity(bindings.len());
    for (env_key, secret_name) in bindings {
        let clean_env = env_key.trim();
        if clean_env.is_empty()
            || clean_env.len() > 64
            || !clean_env
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(format!("invalid secret env var name '{clean_env}'"));
        }
        let summary = grants
            .iter()
            .filter(|g| !g.revoked)
            .filter(|g| matches!(g.scope.as_str(), "script_secret" | "routine_secret" | "connector"))
            .filter(|g| g.expires_at.map(|exp| exp > now).unwrap_or(true))
            .find(|g| g.provider_or_server == secret_name.trim() || g.grant_id == secret_name.trim())
            .ok_or_else(|| format!("active secret '{secret_name}' not found or expired in vault"))?;
        let grant = db
            .get_vault_grant(summary.grant_id.clone())
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("active secret '{secret_name}' missing from vault"))?;
        let plain = vault
            .open_grant(
                &grant.grant_id,
                &grant.scope,
                &crate::crypto::SealedSecret {
                    nonce_hex: grant.nonce_hex.clone(),
                    ciphertext_b64: grant.ciphertext_b64.clone(),
                },
            )
            .map_err(|e| format!("failed decrypting secret '{secret_name}': {e}"))?;
        let val = String::from_utf8(plain.to_vec())
            .map_err(|_| format!("secret '{secret_name}' is not valid UTF-8"))?;
        out.push((clean_env.to_string(), val));
    }
    Ok(out)
}

/// Scrubs all injected secret values (raw + URL-encoded if >= 6 chars) from any text output.
pub(crate) fn redact_secret_values(input: &str, secret_vals: &[String]) -> String {
    let mut out = crate::server::redact_forensic_text(input);
    for secret in secret_vals {
        if secret.len() >= 4 {
            out = out.replace(secret.as_str(), "[REDACTED_SECRET]");
        }
    }
    out
}

/// 2.F: Atomic SQLite KV store handlers (`daemon_kv_*` & loopback `kv.*`).
pub(crate) async fn handle_kv_get(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let namespace = params
        .get("namespace")
        .or_else(|| params.get("routine_id"))
        .or_else(|| params.get("script_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let key = params
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "key is required".into()))?;
    let rec = db
        .kv_get(namespace.to_string(), key.to_string(), now_ms())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    match rec {
        Some((val_json, expires_at, updated_at)) => {
            let parsed = serde_json::from_str::<Value>(&val_json).unwrap_or(Value::String(val_json));
            Ok(json!({
                "ok": true,
                "found": true,
                "namespace": namespace,
                "key": key,
                "value": parsed,
                "expiresAt": expires_at,
                "updatedAt": updated_at,
            }))
        }
        None => Ok(json!({
            "ok": true,
            "found": false,
            "namespace": namespace,
            "key": key,
            "value": Value::Null,
        })),
    }
}

pub(crate) async fn handle_kv_set(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let namespace = params
        .get("namespace")
        .or_else(|| params.get("routine_id"))
        .or_else(|| params.get("script_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or("default");
    let key = params
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "key (1..128 chars) is required".into()))?;
    let value = params
        .get("value")
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "value is required".into()))?;
    let serialized = value.to_string();
    if serialized.len() > 256 * 1024 {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "value_too_large", "KV value exceeds 256 KiB limit".into()));
    }
    let now = now_ms();
    let expires_at = params
        .get("ttl_secs")
        .or_else(|| params.get("ttlSecs"))
        .and_then(Value::as_i64)
        .filter(|s| *s > 0)
        .map(|s| now.saturating_add(s.saturating_mul(1000)));
    db.kv_set(namespace.to_string(), key.to_string(), serialized, expires_at, now)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    Ok(json!({
        "ok": true,
        "saved": true,
        "namespace": namespace,
        "key": key,
        "expiresAt": expires_at,
        "updatedAt": now,
    }))
}

pub(crate) async fn handle_kv_delete(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let namespace = params
        .get("namespace")
        .or_else(|| params.get("routine_id"))
        .or_else(|| params.get("script_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let key = params
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "key is required".into()))?;
    let deleted = db
        .kv_delete(namespace.to_string(), key.to_string())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    Ok(json!({ "ok": true, "deleted": deleted, "namespace": namespace, "key": key }))
}

pub(crate) async fn handle_kv_list(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let namespace = params
        .get("namespace")
        .or_else(|| params.get("routine_id"))
        .or_else(|| params.get("script_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let prefix = params
        .get("prefix")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let limit = params.get("limit").and_then(Value::as_i64).unwrap_or(100).clamp(1, 500);
    let rows = db
        .kv_list(namespace.clone(), prefix, now_ms(), limit)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(ns, k, v_json, exp, upd)| {
            let parsed = serde_json::from_str::<Value>(&v_json).unwrap_or(Value::String(v_json));
            json!({
                "namespace": ns,
                "key": k,
                "value": parsed,
                "expiresAt": exp,
                "updatedAt": upd,
            })
        })
        .collect();
    Ok(json!({ "ok": true, "items": items, "count": items.len() }))
}

/// 2.A: Outbound Connectors & `webhookAllowlist` management.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConnectorRecord {
    pub connector_id: String,
    pub label: String,
    pub url: String,
    #[serde(default = "default_connector_method")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_connector_method() -> String {
    "POST".to_string()
}

fn default_true() -> bool {
    true
}

pub(crate) async fn load_connectors(db: &DaemonDb) -> BTreeMap<String, OutboundConnectorRecord> {
    db.get_meta(CONNECTORS_META_KEY.to_string())
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn save_connectors(
    db: &DaemonDb,
    map: &BTreeMap<String, OutboundConnectorRecord>,
) -> Result<(), RpcErr> {
    let encoded = serde_json::to_string(map).map_err(|e| {
        (StatusCode::INTERNAL_SERVER_ERROR, "serde_error", e.to_string())
    })?;
    db.upsert_meta(CONNECTORS_META_KEY.to_string(), encoded)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()))?;
    // Synchronize enabled connector URLs with AutonomyConfig.webhook_allowlist so approved
    // connectors are automatically allowed for outbound webhook steps.
    let mut cfg = crate::autonomy::load_autonomy_config(db).await;
    for c in map.values().filter(|c| c.enabled) {
        if let Ok(parsed) = url::Url::parse(&c.url) {
            if let Some(host) = parsed.host_str() {
                let entry = host.to_ascii_lowercase();
                if !cfg.webhook_allowlist.iter().any(|w| w.eq_ignore_ascii_case(&entry)) {
                    cfg.webhook_allowlist.push(entry);
                }
            }
        }
    }
    let _ = crate::autonomy::save_autonomy_config(db, cfg).await;
    Ok(())
}

pub(crate) async fn handle_connectors_list(db: &DaemonDb) -> Result<Value, RpcErr> {
    let map = load_connectors(db).await;
    let cfg = crate::autonomy::load_autonomy_config(db).await;
    let items: Vec<Value> = map.values().map(|c| serde_json::to_value(c).unwrap_or_default()).collect();
    Ok(json!({
        "ok": true,
        "connectors": items,
        "count": items.len(),
        "webhookAllowlist": cfg.webhook_allowlist,
    }))
}

pub(crate) async fn handle_connectors_upsert(
    db: &DaemonDb,
    vault: &DaemonVault,
    params: &Value,
) -> Result<Value, RpcErr> {
    let connector_id = params
        .get("connector_id")
        .or_else(|| params.get("connectorId"))
        .or_else(|| params.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("conn_{}", random_hex(6)));
    let url = params
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "url is required".into()))?;
    crate::scheduler::validate_http_fetch_url_static(url)
        .map_err(|e| (StatusCode::BAD_REQUEST, "invalid_url", e.to_string()))?;
    let label = params
        .get("label")
        .or_else(|| params.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&connector_id)
        .to_string();
    let method = params
        .get("method")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
        .unwrap_or_else(|| "POST".to_string());
    let enabled = params.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let headers: BTreeMap<String, String> =
        crate::server::parse_string_map_param(params, &["headers"], "headers", false)?
            .unwrap_or_default();
    let mut secret_name = params
        .get("secret_name")
        .or_else(|| params.get("secretName"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(raw_token) = params
        .get("auth_token")
        .or_else(|| params.get("authToken"))
        .or_else(|| params.get("secret"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let sec_key = secret_name
            .clone()
            .unwrap_or_else(|| format!("connector_{connector_id}"));
        let _ = handle_secrets_set(
            db,
            vault,
            &json!({ "name": sec_key, "value": raw_token, "scope": "connector", "label": format!("connector:{connector_id}") }),
        )
        .await?;
        secret_name = Some(sec_key);
    }

    let mut map = load_connectors(db).await;
    let rec = OutboundConnectorRecord {
        connector_id: connector_id.clone(),
        label,
        url: url.to_string(),
        method,
        headers,
        secret_name,
        enabled,
        updated_at: now_ms(),
    };
    map.insert(connector_id.clone(), rec.clone());
    save_connectors(db, &map).await?;
    Ok(json!({ "ok": true, "saved": true, "connector": rec }))
}

pub(crate) async fn handle_connectors_delete(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let connector_id = params
        .get("connector_id")
        .or_else(|| params.get("connectorId"))
        .or_else(|| params.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "connector_id is required".into()))?;
    let mut map = load_connectors(db).await;
    let deleted = map.remove(connector_id).is_some();
    save_connectors(db, &map).await?;
    Ok(json!({ "ok": true, "deleted": deleted, "connectorId": connector_id }))
}

pub(crate) async fn handle_connectors_test(db: &DaemonDb, params: &Value) -> Result<Value, RpcErr> {
    let connector_id = params
        .get("connector_id")
        .or_else(|| params.get("connectorId"))
        .or_else(|| params.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid_request", "connector_id is required".into()))?;
    let map = load_connectors(db).await;
    let conn = map.get(connector_id).ok_or_else(|| {
        (StatusCode::NOT_FOUND, "not_found", format!("connector '{connector_id}' not found"))
    })?;
    crate::scheduler::validate_http_fetch_url_static(&conn.url)
        .map_err(|e| (StatusCode::BAD_REQUEST, "invalid_url", e.to_string()))?;
    let started = std::time::Instant::now();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "http_error", e.to_string()))?;
    let resp = client.head(&conn.url).send().await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match resp {
        Ok(r) => Ok(json!({
            "ok": r.status().is_success() || r.status().as_u16() == 405,
            "connectorId": connector_id,
            "url": conn.url,
            "statusCode": r.status().as_u16(),
            "latencyMs": latency_ms,
        })),
        Err(e) => Ok(json!({
            "ok": false,
            "connectorId": connector_id,
            "url": conn.url,
            "error": crate::server::redact_forensic_text(&e.to_string()),
            "latencyMs": latency_ms,
        })),
    }
}

/// 2.H: Background long-running command manager (`daemon_workspace_exec` background:true + `daemon_exec_status`).
#[derive(Debug)]
struct BackgroundExecJob {
    job_id: String,
    command: String,
    cwd: String,
    status: String, // running | completed | failed | killed | timed_out
    pid: Option<u32>,
    started_at: i64,
    finished_at: Option<i64>,
    exit_code: Option<i32>,
    stdout_buf: String,
    stderr_buf: String,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

pub(crate) struct BackgroundExecManager {
    jobs: Mutex<HashMap<String, BackgroundExecJob>>,
}

impl BackgroundExecManager {
    pub fn global() -> &'static Arc<BackgroundExecManager> {
        static INST: OnceLock<Arc<BackgroundExecManager>> = OnceLock::new();
        INST.get_or_init(|| {
            Arc::new(BackgroundExecManager {
                jobs: Mutex::new(HashMap::new()),
            })
        })
    }

    pub async fn start_job(
        self: &Arc<Self>,
        command: String,
        cwd: PathBuf,
        timeout_secs: u64,
    ) -> Result<Value, RpcErr> {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c")
            .arg(&command)
            .current_dir(&cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        crate::server::scrub_child_env(&mut cmd);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, "exec_failed", format!("failed spawning background job: {e}"))
        })?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let job_id = format!("job_{:x}_{}", now_ms(), random_hex(4));
        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();
        let started_at = now_ms();
        let cwd_str = cwd.to_string_lossy().to_string();

        {
            let mut guard = self.jobs.lock().await;
            if guard.len() >= MAX_BG_JOBS {
                // Evict oldest finished job first
                if let Some(old_id) = guard
                    .values()
                    .filter(|j| j.status != "running")
                    .min_by_key(|j| j.started_at)
                    .map(|j| j.job_id.clone())
                {
                    guard.remove(&old_id);
                }
            }
            guard.insert(
                job_id.clone(),
                BackgroundExecJob {
                    job_id: job_id.clone(),
                    command: command.chars().take(240).collect(),
                    cwd: cwd_str.clone(),
                    status: "running".to_string(),
                    pid,
                    started_at,
                    finished_at: None,
                    exit_code: None,
                    stdout_buf: String::new(),
                    stderr_buf: String::new(),
                    kill_tx: Some(kill_tx),
                },
            );
        }

        let mgr_out = Arc::clone(self);
        let jid_out = job_id.clone();
        if let Some(out) = stdout {
            tokio::spawn(async move {
                let mut reader = BufReader::new(out).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let mut guard = mgr_out.jobs.lock().await;
                    if let Some(job) = guard.get_mut(&jid_out) {
                        append_bounded(&mut job.stdout_buf, &line, MAX_BG_BUFFER_BYTES);
                    } else {
                        break;
                    }
                }
            });
        }
        let mgr_err = Arc::clone(self);
        let jid_err = job_id.clone();
        if let Some(err) = stderr {
            tokio::spawn(async move {
                let mut reader = BufReader::new(err).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let mut guard = mgr_err.jobs.lock().await;
                    if let Some(job) = guard.get_mut(&jid_err) {
                        append_bounded(&mut job.stderr_buf, &line, MAX_BG_BUFFER_BYTES);
                    } else {
                        break;
                    }
                }
            });
        }

        let mgr_wait = Arc::clone(self);
        let jid_wait = job_id.clone();
        tokio::spawn(async move {
            let sleep_fut = tokio::time::sleep(std::time::Duration::from_secs(timeout_secs));
            tokio::pin!(sleep_fut);
            let (final_status, exit_code) = tokio::select! {
                res = child.wait() => {
                    match res {
                        Ok(st) => {
                            let code = st.code().unwrap_or(-1);
                            (if code == 0 { "completed" } else { "failed" }, Some(code))
                        }
                        Err(_) => ("failed", Some(-1)),
                    }
                }
                _ = &mut kill_rx => {
                    let _ = child.kill().await;
                    ("killed", Some(-9))
                }
                _ = &mut sleep_fut => {
                    let _ = child.kill().await;
                    ("timed_out", Some(-1))
                }
            };
            let mut guard = mgr_wait.jobs.lock().await;
            if let Some(job) = guard.get_mut(&jid_wait) {
                job.status = final_status.to_string();
                job.exit_code = exit_code;
                job.finished_at = Some(now_ms());
                job.kill_tx = None;
            }
        });

        Ok(json!({
            "ok": true,
            "status": "running",
            "background": true,
            "jobId": job_id,
            "pid": pid,
            "cwd": cwd_str,
            "timeoutSecs": timeout_secs,
        }))
    }

    pub async fn handle_status(&self, params: &Value) -> Result<Value, RpcErr> {
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("poll")
            .trim()
            .to_ascii_lowercase();
        let tail_lines = params
            .get("tail_lines")
            .or_else(|| params.get("tailLines"))
            .and_then(Value::as_u64)
            .unwrap_or(60)
            .clamp(1, 400) as usize;
        let job_id = params
            .get("job_id")
            .or_else(|| params.get("jobId"))
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut guard = self.jobs.lock().await;
        if action == "list" || job_id.is_none() {
            let mut items: Vec<Value> = guard
                .values()
                .map(|j| {
                    json!({
                        "jobId": j.job_id,
                        "command": j.command,
                        "cwd": j.cwd,
                        "status": j.status,
                        "pid": j.pid,
                        "startedAt": j.started_at,
                        "finishedAt": j.finished_at,
                        "exitCode": j.exit_code,
                    })
                })
                .collect();
            items.sort_by(|a, b| b["startedAt"].as_i64().cmp(&a["startedAt"].as_i64()));
            return Ok(json!({ "ok": true, "jobs": items, "count": items.len() }));
        }
        let jid = job_id.unwrap();
        let job = guard.get_mut(jid).ok_or_else(|| {
            (StatusCode::NOT_FOUND, "not_found", format!("unknown background job '{jid}'"))
        })?;
        if action == "kill" || action == "cancel" {
            if let Some(tx) = job.kill_tx.take() {
                let _ = tx.send(());
                job.status = "killed".to_string();
                job.finished_at = Some(now_ms());
            }
        }
        let stdout_tail = tail_str(&job.stdout_buf, tail_lines);
        let stderr_tail = tail_str(&job.stderr_buf, tail_lines);
        Ok(json!({
            "ok": true,
            "jobId": job.job_id,
            "command": job.command,
            "cwd": job.cwd,
            "status": job.status,
            "pid": job.pid,
            "startedAt": job.started_at,
            "finishedAt": job.finished_at,
            "exitCode": job.exit_code,
            "stdout": crate::server::redact_forensic_text(&stdout_tail),
            "stderr": crate::server::redact_forensic_text(&stderr_tail),
        }))
    }
}

fn append_bounded(buf: &mut String, line: &str, max_bytes: usize) {
    if !buf.is_empty() {
        buf.push('\n');
    }
    buf.push_str(line);
    if buf.len() > max_bytes {
        let mut cut = buf.len() - max_bytes;
        while cut < buf.len() && !buf.is_char_boundary(cut) {
            cut += 1;
        }
        buf.drain(..cut);
    }
}

fn tail_str(buf: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = buf.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// 1.A: Installs the documented `kira-ctl` helper into `<data_dir>/bin/kira-ctl` so Python/Bash
/// scripts on the daemon host can deterministically call `/v1/local/tool` (KV, threads, notes,
/// reminders, memory, calendar, life hub, notify) in `<10ms` without spinning up an LLM turn.
pub(crate) fn ensure_kira_ctl_helper(data_dir: &Path) -> Option<PathBuf> {
    let bin_dir = data_dir.join("bin");
    std::fs::create_dir_all(&bin_dir).ok()?;
    let script_path = bin_dir.join("kira-ctl");
    let body = r#"#!/usr/bin/env python3
"""kira-ctl: Deterministic local bridge to kira-daemon (/v1/local/tool).

Usage:
  kira-ctl tool <tool_name> ['{"arg":"value"}'] [--space <space_id>]
  kira-ctl kv get <key> [--ns <namespace>]
  kira-ctl kv set <key> <json_or_string_value> [--ns <namespace>] [--ttl <secs>]
  kira-ctl kv delete <key> [--ns <namespace>]
  kira-ctl kv list [--ns <namespace>] [--prefix <prefix>]
  kira-ctl notify <title> <body> [--priority high|medium|low]
"""
import json, os, ssl, sys, urllib.request, urllib.error

def call_local(tool, args, space_id="default"):
    url = os.environ.get("KIRA_LOOPBACK_TOOL_URL") or (
        os.environ.get("KIRA_LOOPBACK_URL", "https://127.0.0.1:8443").rstrip("/") + "/v1/local/tool"
    )
    token = os.environ.get("KIRA_LOOPBACK_TOKEN", "").strip()
    if not token:
        tok_file = os.path.expanduser("~/.kira-daemon/loopback.token")
        if os.path.exists(tok_file):
            token = open(tok_file).read().strip()
    if not token:
        sys.stderr.write("kira-ctl: missing KIRA_LOOPBACK_TOKEN\n")
        sys.exit(2)
    payload = json.dumps({"tool": tool, "args": args, "spaceId": space_id}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-Kira-Loopback-Token": token,
        },
        method="POST",
    )
    ctx = ssl._create_unverified_context() if url.startswith("https://127.0.0.1") or url.startswith("https://localhost") else None
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            print(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        sys.stderr.write(e.read().decode("utf-8", errors="replace") + "\n")
        sys.exit(1)

def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        sys.exit(0)
    cmd = argv[0]
    default_ns = os.environ.get("KIRA_ROUTINE_ID") or os.environ.get("KIRA_SCRIPT_ID") or "default"
    if cmd == "tool" and len(argv) >= 2:
        tool = argv[1]
        args = {}
        space = "default"
        i = 2
        while i < len(argv):
            if argv[i] == "--space" and i + 1 < len(argv):
                space = argv[i + 1]; i += 2
            else:
                args = json.loads(argv[i]); i += 1
        call_local(tool, args, space)
    elif cmd == "kv" and len(argv) >= 2:
        sub = argv[1]
        ns = default_ns
        ttl = None
        prefix = None
        pos = []
        i = 2
        while i < len(argv):
            if argv[i] == "--ns" and i + 1 < len(argv):
                ns = argv[i + 1]; i += 2
            elif argv[i] == "--ttl" and i + 1 < len(argv):
                ttl = int(argv[i + 1]); i += 2
            elif argv[i] == "--prefix" and i + 1 < len(argv):
                prefix = argv[i + 1]; i += 2
            else:
                pos.append(argv[i]); i += 1
        if sub == "get" and pos:
            call_local("daemon_kv_get", {"namespace": ns, "key": pos[0]})
        elif sub == "set" and len(pos) >= 2:
            try:
                val = json.loads(pos[1])
            except Exception:
                val = pos[1]
            body = {"namespace": ns, "key": pos[0], "value": val}
            if ttl is not None:
                body["ttl_secs"] = ttl
            call_local("daemon_kv_set", body)
        elif sub == "delete" and pos:
            call_local("daemon_kv_delete", {"namespace": ns, "key": pos[0]})
        elif sub == "list":
            body = {"namespace": ns}
            if prefix:
                body["prefix"] = prefix
            call_local("daemon_kv_list", body)
        else:
            sys.stderr.write("kira-ctl kv: invalid arguments\n"); sys.exit(2)
    elif cmd == "notify" and len(argv) >= 3:
        title, body = argv[1], argv[2]
        prio = "medium"
        if "--priority" in argv:
            idx = argv.index("--priority")
            if idx + 1 < len(argv):
                prio = argv[idx + 1]
        call_local("daemon_notify", {"title": title, "body": body, "priority": prio})
    else:
        sys.stderr.write(__doc__.strip() + "\n"); sys.exit(2)

if __name__ == "__main__":
    main()
"#;
    std::fs::write(&script_path, body).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755));
    }
    Some(bin_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secret_values_masks_injected_secrets() {
        let out = redact_secret_values(
            "Sent webhook with token super_secret_9911 and ok",
            &["super_secret_9911".to_string()],
        );
        assert!(!out.contains("super_secret_9911"));
        assert!(out.contains("[REDACTED_SECRET]"));
    }

    #[tokio::test]
    async fn kv_and_secrets_and_connectors_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let db = DaemonDb::open_file(&dir.path().join("test.sqlite"), None).unwrap();
        let vault = DaemonVault::new_unlocked("test_node".to_string(), [7u8; 32]);

        // KV set / get / list / delete
        let set_res = handle_kv_set(
            &db,
            &json!({ "namespace": "x_reply", "key": "seen_ids", "value": ["101", "102"], "ttl_secs": 3600 }),
        )
        .await
        .unwrap();
        assert_eq!(set_res["saved"], true);
        let get_res = handle_kv_get(&db, &json!({ "namespace": "x_reply", "key": "seen_ids" }))
            .await
            .unwrap();
        assert_eq!(get_res["found"], true);
        assert_eq!(get_res["value"], json!(["101", "102"]));
        let list_res = handle_kv_list(&db, &json!({ "namespace": "x_reply", "prefix": "seen" }))
            .await
            .unwrap();
        assert_eq!(list_res["count"], 1);
        let del_res = handle_kv_delete(&db, &json!({ "namespace": "x_reply", "key": "seen_ids" }))
            .await
            .unwrap();
        assert_eq!(del_res["deleted"], true);

        // Secrets: set, list (ZERO values!), resolve, delete
        let sec_set = handle_secrets_set(
            &db,
            &vault,
            &json!({ "name": "TELEGRAM_BOT_TOKEN", "value": "123456:ABC-DEF_secret" }),
        )
        .await
        .unwrap();
        assert_eq!(sec_set["saved"], true);
        let sec_list = handle_secrets_list(&db, &json!({})).await.unwrap();
        let list_str = sec_list.to_string();
        assert!(list_str.contains("TELEGRAM_BOT_TOKEN"));
        assert!(!list_str.contains("123456:ABC-DEF_secret"), "secret list must NEVER leak plaintext values!");
        let mut bindings = BTreeMap::new();
        bindings.insert("TG_TOKEN".to_string(), "TELEGRAM_BOT_TOKEN".to_string());
        let resolved = resolve_secret_env_bindings(&db, &vault, &bindings).await.unwrap();
        assert_eq!(resolved, vec![("TG_TOKEN".to_string(), "123456:ABC-DEF_secret".to_string())]);
        let sec_del = handle_secrets_delete(&db, &json!({ "name": "TELEGRAM_BOT_TOKEN" }))
            .await
            .unwrap();
        assert_eq!(sec_del["deleted"], true);

        // Connectors: upsert + list + allowlist sync + delete
        let conn = handle_connectors_upsert(
            &db,
            &vault,
            &json!({ "connector_id": "discord_alerts", "label": "Discord Alerts", "url": "https://discord.com/api/webhooks/123/abc" }),
        )
        .await
        .unwrap();
        assert_eq!(conn["saved"], true);
        let clist = handle_connectors_list(&db).await.unwrap();
        assert_eq!(clist["count"], 1);
        assert!(clist["webhookAllowlist"].to_string().contains("discord.com"));
        let cdel = handle_connectors_delete(&db, &json!({ "connector_id": "discord_alerts" }))
            .await
            .unwrap();
        assert_eq!(cdel["deleted"], true);

        // MCP upsert: url alias + auth_token + custom headers sealed into encrypted vault grant.
        let vault_arc = std::sync::Arc::new(DaemonVault::new_unlocked("test-node".to_string(), [7u8; 32]));
        let mcp = crate::mcp_supervisor::McpSupervisor::new(db.clone(), vault_arc.clone());
        let mcp_res = crate::server::handle_mcp_upsert_server(
            &db,
            &vault_arc,
            &mcp,
            &json!({
                "server_id": "t3code",
                "name": "T3 Code",
                "url": "https://t3.example.com/mcp",
                "auth_token": "tok_super_secret_999",
                "headers": { "X-Tenant": "kira-main" }
            }),
            false,
        )
        .await
        .unwrap();
        assert_eq!(mcp_res["saved"], true);
        assert_eq!(mcp_res["hasVaultEnv"], true);
        let row = db.get_mcp_server("t3code".to_string()).await.unwrap().unwrap();
        assert_eq!(row.transport, "http");
        assert_eq!(row.remote_url.as_deref(), Some("https://t3.example.com/mcp"));
        let grant_id = row.env_grant_id.expect("env_grant_id must be set");
        let grant = db.get_vault_grant(grant_id.clone()).await.unwrap().unwrap();
        let plain = vault_arc.open_grant(&grant.grant_id, &grant.scope, &grant.sealed()).unwrap();
        let env_map: HashMap<String, String> = serde_json::from_slice(&plain).unwrap();
        assert_eq!(env_map.get("AUTHORIZATION").map(String::as_str), Some("tok_super_secret_999"));
        assert_eq!(env_map.get("HTTP_HEADER:X-Tenant").map(String::as_str), Some("kira-main"));

        // Scripts save + patch: secret_env_bindings set, preserved on omit, updated on patch, cleared with {}.
        crate::server::handle_scripts_save(
            &db,
            &json!({
                "script_id": "demo_sec",
                "name": "Demo",
                "runtime": "sh",
                "source": "echo hello",
                "secret_env_bindings": { "API_KEY": "my_secret" }
            }),
        )
        .await
        .unwrap();
        crate::server::handle_scripts_patch(
            &db,
            &json!({
                "script_id": "demo_sec",
                "secret_env_bindings": { "API_KEY": "my_secret_v2" }
            }),
        )
        .await
        .unwrap();
        let inspected = crate::server::handle_scripts_inspect(&db, &json!({ "script_id": "demo_sec" }))
            .await
            .unwrap();
        assert_eq!(inspected["secretEnvBindings"]["API_KEY"], json!("my_secret_v2"));
        crate::server::handle_scripts_save(
            &db,
            &json!({
                "script_id": "demo_sec",
                "name": "Demo",
                "runtime": "sh",
                "source": "echo hello",
                "secret_env_bindings": {}
            }),
        )
        .await
        .unwrap();
        let cleared = crate::server::handle_scripts_inspect(&db, &json!({ "script_id": "demo_sec" }))
            .await
            .unwrap();
        assert_eq!(cleared["secretEnvBindings"], json!({}));

        // JSON-stringified secret_env_bindings (as emitted by Gemini schema sanitizer) on save, patch, update, and clear.
        let save_str_res = crate::server::handle_scripts_save(
            &db,
            &json!({
                "script_id": "demo_sec_str",
                "name": "Demo String Bindings",
                "description": "initial desc",
                "runtime": "sh",
                "source": "echo \"tok=$TEST_TOKEN\"",
                "secret_env_bindings": "{\"TEST_TOKEN\":\"tmp_bind_test_val\"}"
            }),
        )
        .await
        .unwrap();
        assert_eq!(save_str_res["secretEnvBindings"]["TEST_TOKEN"], json!("tmp_bind_test_val"));
        let insp_str = crate::server::handle_scripts_inspect(&db, &json!({ "script_id": "demo_sec_str" }))
            .await
            .unwrap();
        assert_eq!(insp_str["secretEnvBindings"]["TEST_TOKEN"], json!("tmp_bind_test_val"));

        // Bindings-only patch with JSON-stringified secret_env_bindings (no text edits).
        crate::server::handle_scripts_patch(
            &db,
            &json!({
                "script_id": "demo_sec_str",
                "secret_env_bindings": "{\"TEST_TOKEN\":\"tmp_bind_v2\"}"
            }),
        )
        .await
        .unwrap();
        let insp_patched = crate::server::handle_scripts_inspect(&db, &json!({ "script_id": "demo_sec_str" }))
            .await
            .unwrap();
        assert_eq!(insp_patched["secretEnvBindings"]["TEST_TOKEN"], json!("tmp_bind_v2"));
        assert_eq!(insp_patched["source"], json!("echo \"tok=$TEST_TOKEN\""));

        // kira_script_update (require_existing = true) omitting source preserves source/name/runtime while updating description & clearing bindings via "{}".
        crate::server::handle_scripts_save_with_mode(
            &db,
            &json!({
                "script_id": "demo_sec_str",
                "description": "updated desc without source",
                "secret_env_bindings": "{}"
            }),
            true,
        )
        .await
        .unwrap();
        let insp_updated = crate::server::handle_scripts_inspect(&db, &json!({ "script_id": "demo_sec_str" }))
            .await
            .unwrap();
        assert_eq!(insp_updated["name"], json!("Demo String Bindings"));
        assert_eq!(insp_updated["description"], json!("updated desc without source"));
        assert_eq!(insp_updated["runtime"], json!("sh"));
        assert_eq!(insp_updated["source"], json!("echo \"tok=$TEST_TOKEN\""));
        assert_eq!(insp_updated["secretEnvBindings"], json!({}));

        // kira_script_update on unknown script returns script_not_found.
        let missing_err = crate::server::handle_scripts_save_with_mode(
            &db,
            &json!({ "script_id": "does_not_exist", "description": "nope" }),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(missing_err.1, "script_not_found");

        // Malformed JSON string secret_env_bindings fails loudly with invalid_request (never silently ignored).
        let bad_json_err = crate::server::handle_scripts_patch(
            &db,
            &json!({
                "script_id": "demo_sec_str",
                "secret_env_bindings": "{not valid json"
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(bad_json_err.1, "invalid_request");

        // End-to-end script run with bound secret: verifies env injection AND stdout auto-redaction!
        handle_secrets_set(
            &db,
            &vault_arc,
            &json!({
                "secret_name": "tmp_bind_live_secret",
                "value": "ULTRA_SECRET_TOKEN_XYZ_999",
                "scope": "script_secret"
            }),
        )
        .await
        .unwrap();
        crate::server::handle_scripts_save_with_mode(
            &db,
            &json!({
                "script_id": "demo_sec_str",
                "source": "printf 'len=%s val=%s\\n' \"${#TEST_TOKEN}\" \"$TEST_TOKEN\"",
                "secret_env_bindings": "{\"TEST_TOKEN\":\"tmp_bind_live_secret\"}"
            }),
            true,
        )
        .await
        .unwrap();
        let run_res = crate::server::run_saved_script_with_context(
            &db,
            Some(&vault_arc),
            None,
            None,
            None,
            None,
            None,
            "demo_sec_str",
            &json!({}),
            15,
        )
        .await
        .unwrap();
        let stdout = run_res["stdout"].as_str().unwrap_or("");
        assert!(stdout.contains("len=26"), "expected injected secret length 26, got: {stdout}");
        assert!(
            !stdout.contains("ULTRA_SECRET_TOKEN_XYZ_999"),
            "secret value must be redacted from stdout, got: {stdout}"
        );
    }
}
