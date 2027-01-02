//! Synced 24/7 Kira App Domains & Thread Orchestration Store (`kira-daemon`).
//!
//! Mirrors Kira's core productivity domains (`threads`, `notes`, `checklists`, `reminders`,
//! `life_hub`, `memory`, `calendar`, and queued `calendar_mutations`) in `kira-daemon.sqlite`
//! with conflict-safe LWW cursor sync (`sync.domains_push` / `sync.domains_pull`), so headless
//! 24/7 daemon turns AND local `oblien` scripts (via `/v1/local/tool` / `kira-daemon tool`)
//! execute all core Kira tools even when the user's phone is completely offline.

use crate::crypto::{now_unix_millis, random_hex};
use crate::db::{ChatSyncEventRow, DaemonDb, SyncedDomainItemRow, SyncedThreadRow};
use serde_json::{json, Value};

pub const DOMAIN_NOTES: &str = "notes";
pub const DOMAIN_CHECKLISTS: &str = "checklists";
pub const DOMAIN_REMINDERS: &str = "reminders";
pub const DOMAIN_LIFE_HUB: &str = "life_hub";
pub const DOMAIN_MEMORY: &str = "memory";
pub const DOMAIN_CALENDAR: &str = "calendar";
pub const DOMAIN_CALENDAR_MUTATIONS: &str = "calendar_mutations";

pub const ALL_SYNCED_DOMAINS: &[&str] = &[
    DOMAIN_NOTES,
    DOMAIN_CHECKLISTS,
    DOMAIN_REMINDERS,
    DOMAIN_LIFE_HUB,
    DOMAIN_MEMORY,
    DOMAIN_CALENDAR,
    DOMAIN_CALENDAR_MUTATIONS,
];

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{:x}_{}", now_unix_millis(), random_hex(4))
}

fn str_arg<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn bool_arg(args: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(b) = args.get(*k).and_then(Value::as_bool) {
            return Some(b);
        }
    }
    None
}

fn i64_arg(args: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        if let Some(n) = args.get(*k).and_then(Value::as_i64) {
            return Some(n);
        }
    }
    None
}

fn f64_arg(args: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(n) = args.get(*k).and_then(Value::as_f64) {
            return Some(n);
        }
    }
    None
}

pub fn normalize_effort(raw: Option<&str>) -> Option<String> {
    let clean = raw?.trim().to_ascii_lowercase();
    match clean.as_str() {
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" => Some(clean),
        _ => None,
    }
}

/// Returns true if `tool_name` is handled by the in-daemon synced domain & thread toolset.
pub fn is_domain_or_thread_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "kira_thread_spawn"
            | "kira_thread_send"
            | "kira_thread_ask"
            | "kira_thread_list_or_search"
            | "kira_thread_inspect"
            | "kira_thread_get_main"
            | "kira_thread_update"
            | "kira_thread_delete"
            | "note_create"
            | "note_list"
            | "note_read"
            | "note_update"
            | "note_delete"
            | "checklist_create"
            | "checklist_list"
            | "checklist_toggle"
            | "checklist_add_item"
            | "checklist_delete"
            | "reminder_create"
            | "reminder_list"
            | "reminder_complete"
            | "reminder_delete"
            | "life_item_create"
            | "query_life_items"
            | "life_item_update"
            | "life_item_delete"
            | "memory_save"
            | "memory_search"
            | "memory_list"
            | "memory_delete"
            | "calendar_read"
            | "calendar_create"
            | "calendar_update"
            | "calendar_delete"
    )
}

/// Executes a synced domain or non-turn-spawning thread tool directly against `DaemonDb`.
/// Thread spawn/send/ask return structured metadata so callers (`TurnRunner` or `/v1/local/tool`)
/// can optionally trigger a real headless LLM turn when a prompt/message is supplied.
pub async fn execute_domain_tool(
    db: &DaemonDb,
    default_space_id: &str,
    caller_chat_id: Option<&str>,
    tool_name: &str,
    args: &Value,
) -> Result<Value, String> {
    // P1-10: Derive space ownership strictly from authenticated context; reject cross-space overrides.
    if let Some(requested_space) = str_arg(args, &["space_id", "spaceId"]) {
        if !default_space_id.is_empty() && requested_space != default_space_id {
            return Err(format!(
                "cross-space access denied: requested space '{requested_space}' does not match authenticated space '{default_space_id}'"
            ));
        }
    }
    let space_id = default_space_id;
    let now = now_unix_millis();

    match tool_name {
        // ==================== THREAD ORCHESTRATION ====================
        "kira_thread_get_main" => {
            // P0-2: Strictly read-only — never silently create or restore a main thread row on read!
            let threads = db.list_synced_threads(Some(space_id.to_string()), false).await.map_err(|e| e.to_string())?;
            let main = threads
                .into_iter()
                .find(|t| t.is_main && !t.deleted)
                .ok_or_else(|| format!("no main thread exists in space '{space_id}'"))?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "thread": thread_to_json(&main),
                "chatId": main.chat_id,
                "isMain": true,
                "kind": "main",
            }))
        }
        "kira_thread_list_or_search" => {
            let query = str_arg(args, &["query", "q", "search"]).map(|s| s.to_ascii_lowercase());
            let include_archived = bool_arg(args, &["include_archived", "includeArchived"]).unwrap_or(false);
            let limit = i64_arg(args, &["limit"]).unwrap_or(30).clamp(1, 100) as usize;
            let mut threads = db
                .list_synced_threads(Some(space_id.to_string()), include_archived)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(ref q) = query {
                threads.retain(|t| {
                    t.title.to_ascii_lowercase().contains(q)
                        || t.chat_id.to_ascii_lowercase().contains(q)
                        || t.system_prompt
                            .as_deref()
                            .map(|sp| sp.to_ascii_lowercase().contains(q))
                            .unwrap_or(false)
                });
            }
            threads.truncate(limit);
            let items: Vec<Value> = threads.iter().map(thread_to_json).collect();
            Ok(json!({
                "ok": true,
                "status": "ok",
                "count": items.len(),
                "threads": items,
            }))
        }
        "kira_thread_inspect" => {
            let target = str_arg(args, &["chat_id", "chatId", "thread_id", "threadId", "target", "id"])
                .ok_or_else(|| "kira_thread_inspect requires chat_id or target".to_string())?;
            let resolved_id = resolve_thread_target(db, space_id, target).await?;
            // P1-10: Verify target thread exists, belongs to authenticated `space_id`, and is not deleted!
            let target_thread = db
                .get_synced_thread(resolved_id.clone())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("thread '{resolved_id}' not found in space '{space_id}'"))?;
            if target_thread.space_id != space_id || target_thread.deleted {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            let thread = db.get_synced_thread(resolved_id.clone()).await.map_err(|e| e.to_string())?;
            if let Some(ref t) = thread {
                if t.space_id != space_id || t.deleted {
                    return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
                }
            } else {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            let limit = i64_arg(args, &["limit", "max_messages"]).unwrap_or(20).clamp(1, 100);
            let messages = db
                .list_chat_sync_events_for_chat(resolved_id.clone(), limit)
                .await
                .map_err(|e| e.to_string())?;
            let msg_json: Vec<Value> = messages
                .into_iter()
                .map(|m| {
                    json!({
                        "messageId": m.message_id,
                        "role": m.role,
                        "text": m.text,
                        "state": m.state,
                        "modelId": m.model_id,
                        "turnId": m.turn_id,
                        "createdAt": m.created_at,
                    })
                })
                .collect();
            Ok(json!({
                "ok": true,
                "status": "ok",
                "chatId": resolved_id,
                "thread": thread.as_ref().map(thread_to_json),
                "messageCount": msg_json.len(),
                "messages": msg_json,
            }))
        }
        "kira_thread_spawn" => {
            let title = str_arg(args, &["title", "name"]).unwrap_or("Autonomous Thread").to_string();
            // P1-10: Always mint chat_id server-side and never allow spawning a second `is_main` thread.
            let chat_id = new_id("chat");
            let parent_chat_id = str_arg(args, &["parent_chat_id", "parentChatId"])
                .map(ToString::to_string)
                .or_else(|| caller_chat_id.map(ToString::to_string));
            let model_id = str_arg(args, &["model", "model_id", "modelId", "model_query", "modelQuery"]).map(ToString::to_string);
            let provider = str_arg(args, &["provider", "provider_id", "providerId"]).map(ToString::to_string);
            let effort = normalize_effort(str_arg(args, &["effort", "thinking_effort", "thinkingEffort"]));
            let system_prompt = str_arg(args, &["system_prompt", "systemPrompt"]).map(ToString::to_string);
            let temperature = f64_arg(args, &["temperature", "temp"]);
            let row = SyncedThreadRow {
                chat_id: chat_id.clone(),
                space_id: space_id.to_string(),
                title: title.clone(),
                is_main: false,
                kind: "thread".to_string(),
                parent_chat_id,
                model_id,
                provider,
                effort,
                system_prompt,
                temperature,
                archived: false,
                pinned: bool_arg(args, &["pinned"]).unwrap_or(false),
                deleted: false,
                updated_at: now,
                sync_cursor: 0,
            };
            let saved = db.upsert_synced_thread(row).await.map_err(|e| e.to_string())?;
            let initial_prompt = str_arg(args, &["prompt", "message", "initial_prompt", "initialPrompt", "text"]).map(ToString::to_string);
            let mut prompt_msg_id = None;
            if let Some(ref text) = initial_prompt {
                let mid = new_id("msg");
                let _ = db
                    .upsert_chat_sync_event(ChatSyncEventRow {
                        cursor: 0,
                        space_id: space_id.to_string(),
                        chat_id: saved.chat_id.clone(),
                        message_id: mid.clone(),
                        client_msg_id: Some(format!("daemon-spawn:{mid}")),
                        role: "user".to_string(),
                        text: text.clone(),
                        state: "complete".to_string(),
                        parent_id: None,
                        model_id: saved.model_id.clone(),
                        provider_label: saved.provider.clone(),
                        turn_id: None,
                        created_at: now,
                        updated_at: now,
                        usage_json: None,
                        steps: None,
                        tool_events_json: None,
                        paused_reason: None,
                        can_continue: false,
                    })
                    .await;
                prompt_msg_id = Some(mid);
            }
            Ok(json!({
                "ok": true,
                "status": "ok",
                "chatId": saved.chat_id,
                "thread": thread_to_json(&saved),
                "promptMessageId": prompt_msg_id,
                "hasInitialPrompt": initial_prompt.is_some(),
            }))
        }
        "kira_thread_send" | "kira_thread_ask" => {
            let target = str_arg(args, &["target", "chat_id", "chatId", "thread_id", "threadId", "id"])
                .ok_or_else(|| format!("{tool_name} requires target or chat_id"))?;
            let text = str_arg(args, &["message", "prompt", "text", "question", "content"])
                .ok_or_else(|| format!("{tool_name} requires message/prompt/text"))?;
            let resolved_id = resolve_thread_target(db, space_id, target).await?;
            // P1-10: Verify target thread exists, belongs to authenticated `space_id`, and is not deleted!
            let target_thread = db
                .get_synced_thread(resolved_id.clone())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("thread '{resolved_id}' not found in space '{space_id}'"))?;
            if target_thread.space_id != space_id || target_thread.deleted {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            let effort = normalize_effort(str_arg(args, &["effort", "thinking_effort", "thinkingEffort"]));
            let model_override = str_arg(args, &["model_query", "modelQuery", "model", "model_id", "modelId"]).map(ToString::to_string);
            let mid = new_id("msg");
            let _ = db
                .upsert_chat_sync_event(ChatSyncEventRow {
                    cursor: 0,
                    space_id: space_id.to_string(),
                    chat_id: resolved_id.clone(),
                    message_id: mid.clone(),
                    client_msg_id: Some(format!("daemon-send:{mid}")),
                    role: "user".to_string(),
                    text: text.to_string(),
                    state: "complete".to_string(),
                    parent_id: None,
                    model_id: model_override.clone(),
                    provider_label: None,
                    turn_id: None,
                    created_at: now,
                    updated_at: now,
                    usage_json: None,
                    steps: None,
                    tool_events_json: None,
                    paused_reason: None,
                    can_continue: false,
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "chatId": resolved_id,
                "messageId": mid,
                "effort": effort,
                "modelOverride": model_override,
                "mode": if tool_name == "kira_thread_ask" { "ask" } else { "send" },
            }))
        }
        "kira_thread_update" => {
            let target = str_arg(args, &["chat_id", "chatId", "thread_id", "threadId", "target", "id"])
                .ok_or_else(|| "kira_thread_update requires chat_id".to_string())?;
            let resolved_id = resolve_thread_target(db, space_id, target).await?;
            // P1-10: Verify target thread exists, belongs to authenticated `space_id`, and is not deleted!
            let target_thread = db
                .get_synced_thread(resolved_id.clone())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("thread '{resolved_id}' not found in space '{space_id}'"))?;
            if target_thread.space_id != space_id || target_thread.deleted {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            let mut row = db
                .get_synced_thread(resolved_id.clone())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("thread '{resolved_id}' not found"))?;
            if row.space_id != space_id || row.deleted {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            if let Some(title) = str_arg(args, &["title", "name"]) {
                row.title = title.to_string();
            }
            if let Some(m) = str_arg(args, &["model", "model_id", "modelId", "model_query", "modelQuery"]) {
                row.model_id = Some(m.to_string());
            }
            if let Some(p) = str_arg(args, &["provider", "provider_id", "providerId"]) {
                row.provider = Some(p.to_string());
            }
            if let Some(eff) = normalize_effort(str_arg(args, &["effort", "thinking_effort", "thinkingEffort"])) {
                row.effort = Some(eff);
            }
            if let Some(sp) = args.get("system_prompt").or_else(|| args.get("systemPrompt")).and_then(Value::as_str) {
                row.system_prompt = if sp.trim().is_empty() { None } else { Some(sp.to_string()) };
            }
            if let Some(temp) = f64_arg(args, &["temperature", "temp"]) {
                row.temperature = Some(temp);
            }
            if let Some(arch) = bool_arg(args, &["archived", "archive"]) {
                row.archived = arch;
            }
            if let Some(pin) = bool_arg(args, &["pinned", "pin"]) {
                row.pinned = pin;
            }
            row.updated_at = now;
            let saved = db.upsert_synced_thread(row).await.map_err(|e| e.to_string())?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "updated": true,
                "thread": thread_to_json(&saved),
            }))
        }
        "kira_thread_delete" => {
            let target = str_arg(args, &["chat_id", "chatId", "thread_id", "threadId", "target", "id"])
                .ok_or_else(|| "kira_thread_delete requires chat_id".to_string())?;
            let resolved_id = resolve_thread_target(db, space_id, target).await?;
            // P1-10: Verify target thread exists, belongs to authenticated `space_id`, and is not deleted!
            let target_thread = db
                .get_synced_thread(resolved_id.clone())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("thread '{resolved_id}' not found in space '{space_id}'"))?;
            if target_thread.space_id != space_id || target_thread.deleted {
                return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
            }
            if let Some(mut row) = db.get_synced_thread(resolved_id.clone()).await.map_err(|e| e.to_string())? {
                if row.space_id != space_id || row.deleted {
                    return Err(format!("thread '{resolved_id}' not found in space '{space_id}'"));
                }
                if row.is_main {
                    return Err("cannot delete the main thread".to_string());
                }
                row.deleted = true;
                row.updated_at = now;
                let _ = db.upsert_synced_thread(row).await.map_err(|e| e.to_string())?;
                Ok(json!({ "ok": true, "status": "ok", "deleted": true, "chatId": resolved_id }))
            } else {
                Ok(json!({ "ok": true, "status": "ok", "deleted": false, "chatId": resolved_id }))
            }
        }

        // ==================== NOTES ====================
        "note_create" => {
            let id = str_arg(args, &["id", "note_id", "noteId"]).map(ToString::to_string).unwrap_or_else(|| new_id("note"));
            let title = str_arg(args, &["title"]).unwrap_or("Untitled Note");
            let body = args.get("body").or_else(|| args.get("content")).or_else(|| args.get("text")).and_then(Value::as_str).unwrap_or("");
            let tags = args.get("tags").cloned().unwrap_or_else(|| json!([]));
            let payload = json!({
                "id": id,
                "spaceId": space_id,
                "title": title,
                "body": body,
                "tags": tags,
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_NOTES, &id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "note": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "note_list" => {
            let q = str_arg(args, &["query", "q", "search"]).map(|s| s.to_ascii_lowercase());
            let limit = i64_arg(args, &["limit"]).unwrap_or(50).clamp(1, 200) as usize;
            let items = list_domain_items_filtered(db, DOMAIN_NOTES, space_id, q.as_deref(), limit).await?;
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "notes": items }))
        }
        "note_read" => {
            let id = str_arg(args, &["id", "note_id", "noteId"]).ok_or_else(|| "note_read requires id".to_string())?;
            let row = db.get_synced_domain_item(DOMAIN_NOTES.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("note '{id}' not found"))?;
            Ok(json!({ "ok": true, "status": "ok", "note": parse_payload(&row) }))
        }
        "note_update" => {
            let id = str_arg(args, &["id", "note_id", "noteId"]).ok_or_else(|| "note_update requires id".to_string())?;
            let existing = db.get_synced_domain_item(DOMAIN_NOTES.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("note '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            if let Some(obj) = payload.as_object_mut() {
                if let Some(t) = str_arg(args, &["title"]) { obj.insert("title".into(), json!(t)); }
                if let Some(b) = args.get("body").or_else(|| args.get("content")).or_else(|| args.get("text")).and_then(Value::as_str) {
                    obj.insert("body".into(), json!(b));
                }
                if let Some(tags) = args.get("tags") { obj.insert("tags".into(), tags.clone()); }
                obj.insert("updatedAt".into(), json!(now));
            }
            let saved = save_domain_item(db, DOMAIN_NOTES, id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "note": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "note_delete" => {
            let id = str_arg(args, &["id", "note_id", "noteId"]).ok_or_else(|| "note_delete requires id".to_string())?;
            let _existing = db.get_synced_domain_item(DOMAIN_NOTES.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("note '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_NOTES, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "deleted": true, "id": id, "syncCursor": saved.sync_cursor }))
        }

        // ==================== CHECKLISTS ====================
        "checklist_create" => {
            let id = str_arg(args, &["id", "checklist_id", "checklistId"]).map(ToString::to_string).unwrap_or_else(|| new_id("chk"));
            let title = str_arg(args, &["title", "name"]).unwrap_or("Checklist");
            let raw_items = args.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
            let norm_items: Vec<Value> = raw_items.into_iter().enumerate().map(|(i, it)| {
                if let Some(s) = it.as_str() {
                    json!({ "id": format!("{id}_i{i}"), "text": s, "checked": false })
                } else {
                    json!({
                        "id": it.get("id").and_then(Value::as_str).map(ToString::to_string).unwrap_or_else(|| format!("{id}_i{i}")),
                        "text": it.get("text").or_else(|| it.get("label")).and_then(Value::as_str).unwrap_or(""),
                        "checked": it.get("checked").or_else(|| it.get("done")).and_then(Value::as_bool).unwrap_or(false),
                    })
                }
            }).collect();
            let payload = json!({
                "id": id,
                "spaceId": space_id,
                "title": title,
                "items": norm_items,
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_CHECKLISTS, &id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "checklist": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "checklist_list" => {
            let q = str_arg(args, &["query", "q"]).map(|s| s.to_ascii_lowercase());
            let items = list_domain_items_filtered(db, DOMAIN_CHECKLISTS, space_id, q.as_deref(), 50).await?;
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "checklists": items }))
        }
        "checklist_add_item" => {
            let id = str_arg(args, &["checklist_id", "checklistId", "id"]).ok_or_else(|| "checklist_add_item requires checklist_id".to_string())?;
            let text = str_arg(args, &["text", "item", "label"]).ok_or_else(|| "checklist_add_item requires text".to_string())?;
            let existing = db.get_synced_domain_item(DOMAIN_CHECKLISTS.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("checklist '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            let item_id = new_id("chki");
            if let Some(arr) = payload.get_mut("items").and_then(Value::as_array_mut) {
                arr.push(json!({ "id": item_id, "text": text, "checked": false }));
            }
            payload["updatedAt"] = json!(now);
            let saved = save_domain_item(db, DOMAIN_CHECKLISTS, id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "itemId": item_id, "checklist": parse_payload(&saved) }))
        }
        "checklist_toggle" => {
            let id = str_arg(args, &["checklist_id", "checklistId", "id"]).ok_or_else(|| "checklist_toggle requires checklist_id".to_string())?;
            let item_id = str_arg(args, &["item_id", "itemId", "item"]);
            let checked_opt = bool_arg(args, &["checked", "done"]);
            let existing = db.get_synced_domain_item(DOMAIN_CHECKLISTS.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("checklist '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            if let Some(arr) = payload.get_mut("items").and_then(Value::as_array_mut) {
                for entry in arr.iter_mut() {
                    let matches = item_id.map(|want| {
                        entry.get("id").and_then(Value::as_str) == Some(want)
                            || entry.get("text").and_then(Value::as_str).map(|t| t.eq_ignore_ascii_case(want)).unwrap_or(false)
                    }).unwrap_or(false);
                    if matches {
                        let cur = entry.get("checked").and_then(Value::as_bool).unwrap_or(false);
                        entry["checked"] = json!(checked_opt.unwrap_or(!cur));
                    }
                }
            }
            payload["updatedAt"] = json!(now);
            let saved = save_domain_item(db, DOMAIN_CHECKLISTS, id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "checklist": parse_payload(&saved) }))
        }
        "checklist_delete" => {
            let id = str_arg(args, &["id", "checklist_id", "checklistId"]).ok_or_else(|| "checklist_delete requires id".to_string())?;
            let _existing = db.get_synced_domain_item(DOMAIN_CHECKLISTS.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("checklist '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_CHECKLISTS, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "deleted": true, "id": id, "syncCursor": saved.sync_cursor }))
        }

        // ==================== REMINDERS ====================
        "reminder_create" => {
            let id = str_arg(args, &["id", "reminder_id", "reminderId"]).map(ToString::to_string).unwrap_or_else(|| new_id("rem"));
            let title = str_arg(args, &["title", "text", "label"]).ok_or_else(|| "reminder_create requires title".to_string())?;
            let due_at = i64_arg(args, &["due_at_ms", "dueAtMs", "due_at", "dueAt", "trigger_at_ms"])
                .or_else(|| i64_arg(args, &["delay_minutes", "delayMinutes"]).map(|m| now + m.max(1) * 60_000))
                .unwrap_or(now + 3_600_000);
            let notes = str_arg(args, &["notes", "note", "body"]).unwrap_or("");
            let payload = json!({
                "id": id,
                "spaceId": space_id,
                "title": title,
                "notes": notes,
                "dueAtMs": due_at,
                "completed": false,
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_REMINDERS, &id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "reminder": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "reminder_list" => {
            let q = str_arg(args, &["query", "q"]).map(|s| s.to_ascii_lowercase());
            let include_completed = bool_arg(args, &["include_completed", "includeCompleted"]).unwrap_or(false);
            let mut items = list_domain_items_filtered(db, DOMAIN_REMINDERS, space_id, q.as_deref(), 100).await?;
            if !include_completed {
                items.retain(|v| !v.get("completed").and_then(Value::as_bool).unwrap_or(false));
            }
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "reminders": items }))
        }
        "reminder_complete" => {
            let id = str_arg(args, &["id", "reminder_id", "reminderId"]).ok_or_else(|| "reminder_complete requires id".to_string())?;
            let existing = db.get_synced_domain_item(DOMAIN_REMINDERS.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("reminder '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            payload["completed"] = json!(true);
            payload["completedAt"] = json!(now);
            payload["updatedAt"] = json!(now);
            let saved = save_domain_item(db, DOMAIN_REMINDERS, id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "reminder": parse_payload(&saved) }))
        }
        "reminder_delete" => {
            let id = str_arg(args, &["id", "reminder_id", "reminderId"]).ok_or_else(|| "reminder_delete requires id".to_string())?;
            let _existing = db.get_synced_domain_item(DOMAIN_REMINDERS.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("reminder '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_REMINDERS, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "deleted": true, "id": id, "syncCursor": saved.sync_cursor }))
        }

        // ==================== LIFE HUB ====================
        "life_item_create" => {
            let id = str_arg(args, &["id", "item_id", "itemId"]).map(ToString::to_string).unwrap_or_else(|| new_id("life"));
            let category = str_arg(args, &["category", "kind", "type"]).unwrap_or("general");
            let title = str_arg(args, &["title", "name", "summary"]).ok_or_else(|| "life_item_create requires title".to_string())?;
            let details = args.get("details").or_else(|| args.get("body")).or_else(|| args.get("data")).cloned().unwrap_or_else(|| json!({}));
            let payload = json!({
                "id": id,
                "spaceId": space_id,
                "category": category,
                "title": title,
                "details": details,
                "status": str_arg(args, &["status"]).unwrap_or("active"),
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_LIFE_HUB, &id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "item": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "query_life_items" => {
            let q = str_arg(args, &["query", "q", "category"]).map(|s| s.to_ascii_lowercase());
            let limit = i64_arg(args, &["limit"]).unwrap_or(50).clamp(1, 200) as usize;
            let items = list_domain_items_filtered(db, DOMAIN_LIFE_HUB, space_id, q.as_deref(), limit).await?;
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "items": items }))
        }
        "life_item_update" => {
            let id = str_arg(args, &["id", "item_id", "itemId"]).ok_or_else(|| "life_item_update requires id".to_string())?;
            let existing = db.get_synced_domain_item(DOMAIN_LIFE_HUB.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("life item '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            if let Some(obj) = payload.as_object_mut() {
                if let Some(t) = str_arg(args, &["title", "name"]) { obj.insert("title".into(), json!(t)); }
                if let Some(s) = str_arg(args, &["status"]) { obj.insert("status".into(), json!(s)); }
                if let Some(c) = str_arg(args, &["category"]) { obj.insert("category".into(), json!(c)); }
                if let Some(d) = args.get("details").or_else(|| args.get("body")) { obj.insert("details".into(), d.clone()); }
                obj.insert("updatedAt".into(), json!(now));
            }
            let saved = save_domain_item(db, DOMAIN_LIFE_HUB, id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "item": parse_payload(&saved) }))
        }
        "life_item_delete" => {
            let id = str_arg(args, &["id", "item_id", "itemId"]).ok_or_else(|| "life_item_delete requires id".to_string())?;
            let _existing = db.get_synced_domain_item(DOMAIN_LIFE_HUB.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("life item '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_LIFE_HUB, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "deleted": true, "id": id, "syncCursor": saved.sync_cursor }))
        }

        // ==================== MEMORY ====================
        "memory_save" => {
            let id = str_arg(args, &["id", "memory_id", "memoryId"]).map(ToString::to_string).unwrap_or_else(|| new_id("mem"));
            let content = str_arg(args, &["content", "text", "fact", "summary"]).ok_or_else(|| "memory_save requires content".to_string())?;
            let category = str_arg(args, &["category", "kind"]).unwrap_or("fact");
            let confidence = f64_arg(args, &["confidence"]).unwrap_or(0.9);
            let payload = json!({
                "id": id,
                "spaceId": space_id,
                "content": content,
                "category": category,
                "confidence": confidence,
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_MEMORY, &id, space_id, payload, false, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "memory": parse_payload(&saved), "syncCursor": saved.sync_cursor }))
        }
        "memory_search" | "memory_list" => {
            let q = str_arg(args, &["query", "q", "search"]).map(|s| s.to_ascii_lowercase());
            let limit = i64_arg(args, &["limit"]).unwrap_or(30).clamp(1, 200) as usize;
            let items = list_domain_items_filtered(db, DOMAIN_MEMORY, space_id, q.as_deref(), limit).await?;
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "memories": items }))
        }
        "memory_delete" => {
            let id = str_arg(args, &["id", "memory_id", "memoryId"]).ok_or_else(|| "memory_delete requires id".to_string())?;
            let _existing = db.get_synced_domain_item(DOMAIN_MEMORY.into(), id.into()).await.map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("memory '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_MEMORY, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            Ok(json!({ "ok": true, "status": "ok", "deleted": true, "id": id, "syncCursor": saved.sync_cursor }))
        }

        // ==================== CALENDAR (READ + HEADLESS WRITE QUEUE) ====================
        "calendar_read" => {
            let start_ms = i64_arg(args, &["start_ms", "startMs", "from_ms", "fromMs"]);
            let end_ms = i64_arg(args, &["end_ms", "endMs", "to_ms", "toMs"]);
            let q = str_arg(args, &["query", "q"]).map(|s| s.to_ascii_lowercase());
            let mut items = list_domain_items_filtered(db, DOMAIN_CALENDAR, space_id, q.as_deref(), 200).await?;
            if let Some(s) = start_ms {
                items.retain(|v| v.get("endMs").and_then(Value::as_i64).unwrap_or(i64::MAX) >= s);
            }
            if let Some(e) = end_ms {
                items.retain(|v| v.get("startMs").and_then(Value::as_i64).unwrap_or(0) <= e);
            }
            Ok(json!({ "ok": true, "status": "ok", "count": items.len(), "events": items }))
        }
        "calendar_create" => {
            let id = str_arg(args, &["id", "event_id", "eventId"]).map(ToString::to_string).unwrap_or_else(|| new_id("cal"));
            let title = str_arg(args, &["title", "summary"]).ok_or_else(|| "calendar_create requires title".to_string())?;
            let start_ms = i64_arg(args, &["start_ms", "startMs", "start_epoch_ms", "start"])
                .ok_or_else(|| "calendar_create requires start_ms (epoch millis)".to_string())?;
            let end_ms = i64_arg(args, &["end_ms", "endMs", "end_epoch_ms", "end"])
                .unwrap_or(start_ms + 3_600_000);
            let all_day = bool_arg(args, &["all_day", "allDay"]).unwrap_or(false);
            let location = str_arg(args, &["location"]).unwrap_or("");
            let notes = str_arg(args, &["notes", "description"]).unwrap_or("");
            let calendar_name = str_arg(args, &["calendar_name", "calendarName"]);
            let event_payload = json!({
                "id": id,
                "spaceId": space_id,
                "title": title,
                "startMs": start_ms,
                "endMs": end_ms,
                "allDay": all_day,
                "location": location,
                "notes": notes,
                "calendarName": calendar_name,
                "pendingOsSync": true,
                "createdAt": now,
                "updatedAt": now,
            });
            let saved = save_domain_item(db, DOMAIN_CALENDAR, &id, space_id, event_payload.clone(), false, "daemon").await?;
            let mut_id = new_id("calmut");
            let mutation_payload = json!({
                "mutationId": mut_id,
                "op": "create",
                "eventId": id,
                "event": event_payload,
                "queuedAt": now,
                "applied": false,
            });
            let _ = save_domain_item(db, DOMAIN_CALENDAR_MUTATIONS, &mut_id, space_id, mutation_payload, false, "daemon").await?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "event": parse_payload(&saved),
                "mutationId": mut_id,
                "queuedForDeviceCalendar": true,
                "syncCursor": saved.sync_cursor,
            }))
        }
        "calendar_update" => {
            let id = str_arg(args, &["id", "event_id", "eventId"]).ok_or_else(|| "calendar_update requires event_id".to_string())?;
            let existing = db
                .get_synced_domain_item(DOMAIN_CALENDAR.into(), id.into())
                .await
                .map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("calendar event '{id}' not found"))?;
            let mut payload = parse_payload(&existing);
            if let Some(obj) = payload.as_object_mut() {
                if let Some(t) = str_arg(args, &["title", "summary"]) { obj.insert("title".into(), json!(t)); }
                if let Some(s) = i64_arg(args, &["start_ms", "startMs", "start"]) { obj.insert("startMs".into(), json!(s)); }
                if let Some(e) = i64_arg(args, &["end_ms", "endMs", "end"]) { obj.insert("endMs".into(), json!(e)); }
                if let Some(a) = bool_arg(args, &["all_day", "allDay"]) { obj.insert("allDay".into(), json!(a)); }
                if let Some(l) = args.get("location").and_then(Value::as_str) { obj.insert("location".into(), json!(l)); }
                if let Some(n) = args.get("notes").or_else(|| args.get("description")).and_then(Value::as_str) {
                    obj.insert("notes".into(), json!(n));
                }
                obj.insert("pendingOsSync".into(), json!(true));
                obj.insert("updatedAt".into(), json!(now));
            }
            let saved = save_domain_item(db, DOMAIN_CALENDAR, id, space_id, payload.clone(), false, "daemon").await?;
            let mut_id = new_id("calmut");
            let _ = save_domain_item(
                db,
                DOMAIN_CALENDAR_MUTATIONS,
                &mut_id,
                space_id,
                json!({ "mutationId": mut_id, "op": "update", "eventId": id, "event": payload, "queuedAt": now, "applied": false }),
                false,
                "daemon",
            )
            .await?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "event": parse_payload(&saved),
                "mutationId": mut_id,
                "queuedForDeviceCalendar": true,
            }))
        }
        "calendar_delete" => {
            let id = str_arg(args, &["id", "event_id", "eventId"]).ok_or_else(|| "calendar_delete requires event_id".to_string())?;
            let _existing = db
                .get_synced_domain_item(DOMAIN_CALENDAR.into(), id.into())
                .await
                .map_err(|e| e.to_string())?
                .filter(|r| !r.deleted && r.space_id == space_id)
                .ok_or_else(|| format!("calendar event '{id}' not found"))?;
            let saved = save_domain_item(db, DOMAIN_CALENDAR, id, space_id, json!({ "id": id, "deletedAt": now }), true, "daemon").await?;
            let mut_id = new_id("calmut");
            let _ = save_domain_item(
                db,
                DOMAIN_CALENDAR_MUTATIONS,
                &mut_id,
                space_id,
                json!({ "mutationId": mut_id, "op": "delete", "eventId": id, "queuedAt": now, "applied": false }),
                false,
                "daemon",
            )
            .await?;
            Ok(json!({
                "ok": true,
                "status": "ok",
                "deleted": true,
                "eventId": id,
                "mutationId": mut_id,
                "queuedForDeviceCalendar": true,
                "syncCursor": saved.sync_cursor,
            }))
        }
        _ => Err(format!("unsupported domain tool '{tool_name}'")),
    }
}

pub async fn resolve_thread_target(db: &DaemonDb, space_id: &str, target: &str) -> Result<String, String> {
    if target.eq_ignore_ascii_case("main") {
        // P0-2: Strictly read-only — never create or mutate SQLite rows during target resolution!
        let threads = db.list_synced_threads(Some(space_id.to_string()), false).await.map_err(|e| e.to_string())?;
        return threads
            .into_iter()
            .find(|t| t.is_main && !t.deleted)
            .map(|m| m.chat_id)
            .ok_or_else(|| format!("no main thread exists in space '{space_id}'"));
    }
    Ok(target.to_string())
}

async fn save_domain_item(
    db: &DaemonDb,
    domain: &str,
    item_id: &str,
    space_id: &str,
    payload: Value,
    deleted: bool,
    source: &str,
) -> Result<SyncedDomainItemRow, String> {
    if let Some(existing) = db
        .get_synced_domain_item(domain.to_string(), item_id.to_string())
        .await
        .map_err(|e| e.to_string())?
    {
        if existing.space_id != space_id {
            return Err(format!("item '{item_id}' not found in space '{space_id}'"));
        }
    }
    let row = SyncedDomainItemRow {
        domain: domain.to_string(),
        item_id: item_id.to_string(),
        space_id: space_id.to_string(),
        payload_json: payload.to_string(),
        deleted,
        updated_at: now_unix_millis(),
        sync_cursor: 0,
        source: source.to_string(),
    };
    db.upsert_synced_domain_item(row).await.map_err(|e| e.to_string())
}

async fn list_domain_items_filtered(
    db: &DaemonDb,
    domain: &str,
    space_id: &str,
    query_lower: Option<&str>,
    limit: usize,
) -> Result<Vec<Value>, String> {
    let rows = db
        .list_synced_domain_items(Some(domain.to_string()), Some(space_id.to_string()), false)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(q) = query_lower {
            if !r.payload_json.to_ascii_lowercase().contains(q) && !r.item_id.to_ascii_lowercase().contains(q) {
                continue;
            }
        }
        out.push(parse_payload(&r));
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

fn parse_payload(row: &SyncedDomainItemRow) -> Value {
    serde_json::from_str(&row.payload_json).unwrap_or_else(|_| json!({ "id": row.item_id }))
}

pub fn thread_to_json(t: &SyncedThreadRow) -> Value {
    json!({
        "chatId": t.chat_id,
        "spaceId": t.space_id,
        "title": t.title,
        "isMain": t.is_main,
        "kind": if t.is_main { "main" } else { t.kind.as_str() },
        "parentChatId": t.parent_chat_id,
        "modelId": t.model_id,
        "provider": t.provider,
        "effort": t.effort,
        "systemPrompt": t.system_prompt,
        "temperature": t.temperature,
        "archived": t.archived,
        "pinned": t.pinned,
        "deleted": t.deleted,
        "updatedAt": t.updated_at,
        "syncCursor": t.sync_cursor,
    })
}

/// Generates tool schemas exposed to 24/7 headless daemon agent turns so the model knows
/// every in-daemon tool available without requiring a phone connection.
pub fn default_headless_tool_specs(allowed_tools: Option<&[String]>) -> Vec<crate::turn_runner::TurnToolSpec> {
    let all = vec![
        ("daemon_host_status", "Inspect daemon status, autonomy policies, uptime, and active turns.", json!({"type":"object","properties":{}})),
        ("daemon_workspace_exec", "Run shell command(s) on oblien workspace. Supports single 'command' or sequential 'commands' array.", json!({"type":"object","properties":{"command":{"type":"string"},"commands":{"type":"array","items":{"type":"string"}},"cwd":{"type":"string"},"timeout_secs":{"type":"integer"}}})),
        ("daemon_fs_list", "List files in daemon workspace.", json!({"type":"object","properties":{"path":{"type":"string"}}})),
        ("daemon_fs_read", "Read a file in daemon workspace.", json!({"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}}})),
        ("kira_script_list", "List saved scripts on daemon.", json!({"type":"object","properties":{}})),
        ("kira_script_inspect", "Inspect a saved script's metadata or source.", json!({"type":"object","properties":{"script_id":{"type":"string"},"part":{"type":"string"}}})),
        ("kira_script_patch", "Patch a saved script cleanly. Supports dry_run: true for zero-mutation validation.", json!({"type":"object","properties":{"script_id":{"type":"string"},"old_text":{"type":"string"},"new_text":{"type":"string"},"dry_run":{"type":"boolean"}}})),
        ("kira_script_run", "Run a saved script on daemon.", json!({"type":"object","properties":{"script_id":{"type":"string"},"args":{"type":"object"}}})),
        ("daemon_schedule_list", "List daemon scheduled routines.", json!({"type":"object","properties":{}})),
        ("daemon_routine_update", "Update a daemon routine's schedule, enabled flag, or headless agent settings.", json!({"type":"object","properties":{"routine_id":{"type":"string"},"enabled":{"type":"boolean"}}})),
        ("daemon_logs_read", "Read redacted daemon/routine/turn logs.", json!({"type":"object","properties":{"source":{"type":"string"},"limit":{"type":"integer"},"offset":{"type":"integer"}}})),
        ("daemon_mcp_list", "List hosted MCP servers and their available tools running 24/7 inside oblien.", json!({"type":"object","properties":{}})),
        ("webhook_call", "Send a pre-authorized webhook or connector message (Telegram/Discord/Slack/ntfy/HTTPS).", json!({"type":"object","properties":{"connector_id":{"type":"string"},"url":{"type":"string"},"text":{"type":"string"},"body":{"type":"object"}}})),
        ("kira_thread_spawn", "Spawn a new Kira thread with optional model, effort, provider, system_prompt, temperature, and initial prompt.", json!({"type":"object","properties":{"title":{"type":"string"},"effort":{"type":"string","enum":["minimal","low","medium","high"]},"model":{"type":"string"},"provider":{"type":"string"},"system_prompt":{"type":"string"},"temperature":{"type":"number"},"space_id":{"type":"string"},"parent_chat_id":{"type":"string"},"prompt":{"type":"string"}}})),
        ("kira_thread_send", "Send a message to a thread (supports target: 'main' or chat_id, plus effort/model_query overrides).", json!({"type":"object","properties":{"target":{"type":"string"},"message":{"type":"string"},"effort":{"type":"string"},"model_query":{"type":"string"}}})),
        ("kira_thread_ask", "Ask another thread and get its response.", json!({"type":"object","properties":{"target":{"type":"string"},"message":{"type":"string"},"effort":{"type":"string"},"model_query":{"type":"string"}}})),
        ("kira_thread_get_main", "Get the main chat thread for the active space.", json!({"type":"object","properties":{"space_id":{"type":"string"}}})),
        ("kira_thread_list_or_search", "List or search Kira threads (returns isMain and kind: 'main'|'thread').", json!({"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}}})),
        ("kira_thread_inspect", "Inspect messages in a Kira thread.", json!({"type":"object","properties":{"chat_id":{"type":"string"},"limit":{"type":"integer"}}})),
        ("kira_thread_update", "Update thread title, model, effort, system_prompt, archived, or pinned.", json!({"type":"object","properties":{"chat_id":{"type":"string"},"title":{"type":"string"},"model":{"type":"string"},"effort":{"type":"string"},"system_prompt":{"type":"string"},"archived":{"type":"boolean"},"pinned":{"type":"boolean"}}})),
        ("kira_thread_delete", "Delete a non-main thread.", json!({"type":"object","properties":{"chat_id":{"type":"string"}}})),
        ("note_create", "Create a synced Note.", json!({"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"},"tags":{"type":"array","items":{"type":"string"}}}})),
        ("note_list", "List or search synced Notes.", json!({"type":"object","properties":{"query":{"type":"string"}}})),
        ("checklist_create", "Create a synced Checklist.", json!({"type":"object","properties":{"title":{"type":"string"},"items":{"type":"array","items":{"type":"string"}}}})),
        ("checklist_list", "List synced Checklists.", json!({"type":"object","properties":{}})),
        ("checklist_toggle", "Toggle an item in a synced Checklist.", json!({"type":"object","properties":{"checklist_id":{"type":"string"},"item_id":{"type":"string"},"checked":{"type":"boolean"}}})),
        ("reminder_create", "Create a synced Reminder.", json!({"type":"object","properties":{"title":{"type":"string"},"due_at_ms":{"type":"integer"},"delay_minutes":{"type":"integer"},"notes":{"type":"string"}}})),
        ("reminder_list", "List synced Reminders.", json!({"type":"object","properties":{"include_completed":{"type":"boolean"}}})),
        ("reminder_complete", "Mark a synced Reminder completed.", json!({"type":"object","properties":{"id":{"type":"string"}}})),
        ("life_item_create", "Create a synced Life Hub item.", json!({"type":"object","properties":{"category":{"type":"string"},"title":{"type":"string"},"details":{"type":"object"}}})),
        ("query_life_items", "Query synced Life Hub items.", json!({"type":"object","properties":{"query":{"type":"string"}}})),
        ("memory_save", "Save a synced Memory fact.", json!({"type":"object","properties":{"content":{"type":"string"},"category":{"type":"string"}}})),
        ("memory_search", "Search synced Memories.", json!({"type":"object","properties":{"query":{"type":"string"}}})),
        ("calendar_read", "Read synced Calendar events.", json!({"type":"object","properties":{"start_ms":{"type":"integer"},"end_ms":{"type":"integer"},"query":{"type":"string"}}})),
        ("calendar_create", "Create a Calendar event (saved immediately in daemon state and queued for device OS Calendar sync).", json!({"type":"object","properties":{"title":{"type":"string"},"start_ms":{"type":"integer"},"end_ms":{"type":"integer"},"all_day":{"type":"boolean"},"location":{"type":"string"},"notes":{"type":"string"}}})),
        ("calendar_update", "Update a Calendar event and queue OS Calendar sync.", json!({"type":"object","properties":{"event_id":{"type":"string"},"title":{"type":"string"},"start_ms":{"type":"integer"},"end_ms":{"type":"integer"},"location":{"type":"string"},"notes":{"type":"string"}}})),
        ("calendar_delete", "Delete a Calendar event and queue OS Calendar sync.", json!({"type":"object","properties":{"event_id":{"type":"string"}}})),
        ("tool_batch", "Execute multiple read-only or sequential tools in one step.", json!({"type":"object","properties":{"calls":{"type":"array","items":{"type":"object"}},"mode":{"type":"string"}}})),
    ];
    // P0-2: Strict explicit read-only default headless allowlist! Every mutating tool (including
    // calendar/notes/reminders/checklists/life-hub/memory/thread writes, exec, scripts, webhooks,
    // routines) requires explicit `allowed_tools` authorization.
    const DEFAULT_READ_ONLY_HEADLESS_TOOLS: &[&str] = &[
        "daemon_host_status",
        "daemon_fs_list",
        "daemon_fs_read",
        "kira_script_list",
        "kira_script_inspect",
        "daemon_schedule_list",
        "daemon_logs_read",
        "daemon_mcp_list",
        "kira_thread_get_main",
        "kira_thread_list_or_search",
        "kira_thread_inspect",
        "note_list",
        "checklist_list",
        "reminder_list",
        "query_life_items",
        "memory_search",
        "calendar_read",
        "tool_batch",
    ];
    all.into_iter()
        .filter(|(name, _, _)| match allowed_tools {
            None => DEFAULT_READ_ONLY_HEADLESS_TOOLS.contains(name),
            Some(list) if list.is_empty() => DEFAULT_READ_ONLY_HEADLESS_TOOLS.contains(name),
            Some(list) => list.iter().any(|a| a.eq_ignore_ascii_case(name) || a == "*"),
        })
        .map(|(name, desc, schema)| crate::turn_runner::TurnToolSpec {
            name: name.to_string(),
            description: desc.to_string(),
            input_schema: schema,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn headless_domains_threads_and_calendar_writes_work_offline() {
        let db = DaemonDb::open_in_memory().unwrap();
        // Seed synced main thread (kira_thread_get_main is strictly read-only, P0-2).
        let now = now_unix_millis();
        db.upsert_synced_thread(SyncedThreadRow {
            chat_id: "main_sp1".to_string(),
            space_id: "sp1".to_string(),
            title: "Main".to_string(),
            is_main: true,
            kind: "main".to_string(),
            parent_chat_id: None,
            model_id: None,
            provider: None,
            effort: None,
            system_prompt: None,
            temperature: None,
            archived: false,
            pinned: true,
            deleted: false,
            updated_at: now,
            sync_cursor: 0,
        })
        .await
        .unwrap();
        // 1. Main thread + spawn with effort/provider/system_prompt + update + list
        let main = execute_domain_tool(&db, "sp1", None, "kira_thread_get_main", &json!({}))
            .await
            .unwrap();
        assert_eq!(main["isMain"], json!(true));

        let spawned = execute_domain_tool(
            &db,
            "sp1",
            main["chatId"].as_str(),
            "kira_thread_spawn",
            &json!({
                "title": "X Monitor Worker",
                "effort": "high",
                "provider": "gemini",
                "system_prompt": "Be concise",
                "temperature": 0.2,
                "prompt": "Check replies"
            }),
        )
        .await
        .unwrap();
        let cid = spawned["chatId"].as_str().unwrap().to_string();
        assert_eq!(spawned["thread"]["effort"], json!("high"));
        assert_eq!(spawned["thread"]["provider"], json!("gemini"));

        let updated = execute_domain_tool(
            &db,
            "sp1",
            None,
            "kira_thread_update",
            &json!({ "chat_id": cid, "title": "X Monitor v2", "pinned": true }),
        )
        .await
        .unwrap();
        assert_eq!(updated["thread"]["title"], json!("X Monitor v2"));
        assert_eq!(updated["thread"]["pinned"], json!(true));

        // 2. Notes, Checklists, Reminders, Memory
        let note = execute_domain_tool(&db, "sp1", None, "note_create", &json!({ "title": "Brief", "body": "All clear" })).await.unwrap();
        assert_eq!(note["note"]["title"], json!("Brief"));
        let rem = execute_domain_tool(&db, "sp1", None, "reminder_create", &json!({ "title": "Follow up", "delay_minutes": 15 })).await.unwrap();
        assert_eq!(rem["reminder"]["title"], json!("Follow up"));
        let chk = execute_domain_tool(&db, "sp1", None, "checklist_create", &json!({ "title": "Ship", "items": ["Tests", "Deploy"] })).await.unwrap();
        assert_eq!(chk["checklist"]["items"].as_array().unwrap().len(), 2);

        // 3. Calendar create/update/delete queues OS Calendar sync mutations
        let cal = execute_domain_tool(
            &db,
            "sp1",
            None,
            "calendar_create",
            &json!({ "title": "Launch Review", "start_ms": 1800000000000i64, "end_ms": 1800003600000i64 }),
        )
        .await
        .unwrap();
        assert_eq!(cal["queuedForDeviceCalendar"], json!(true));
        let muts = db
            .list_synced_domain_items(Some(DOMAIN_CALENDAR_MUTATIONS.into()), Some("sp1".into()), false)
            .await
            .unwrap();
        assert_eq!(muts.len(), 1);
    }

    #[tokio::test]
    async fn cross_space_idor_blocked_for_domain_reads_updates_and_deletes() {
        let db = DaemonDb::open_in_memory().unwrap();
        let created = execute_domain_tool(
            &db,
            "space_a",
            None,
            "note_create",
            &json!({ "id": "note_secret_1", "title": "Private A", "body": "Secret content" }),
        )
        .await
        .unwrap();
        assert_eq!(created["note"]["id"], json!("note_secret_1"));

        // space_b must NOT be able to read, update, delete, or overwrite space_a's note!
        assert!(execute_domain_tool(&db, "space_b", None, "note_read", &json!({ "id": "note_secret_1" })).await.is_err());
        assert!(execute_domain_tool(&db, "space_b", None, "note_update", &json!({ "id": "note_secret_1", "title": "Hijacked" })).await.is_err());
        assert!(execute_domain_tool(&db, "space_b", None, "note_delete", &json!({ "id": "note_secret_1" })).await.is_err());
        assert!(execute_domain_tool(&db, "space_b", None, "note_create", &json!({ "id": "note_secret_1", "title": "Overwrite" })).await.is_err());

        // space_a still owns and reads its untouched note.
        let still_a = execute_domain_tool(&db, "space_a", None, "note_read", &json!({ "id": "note_secret_1" }))
            .await
            .unwrap();
        assert_eq!(still_a["note"]["title"], json!("Private A"));
    }
}
