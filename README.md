# Kira Daemon (`kira-bots/kira-daemon`)

24/7 companion server, Android/JNI SSH bridge, and zero-knowledge Cloudflare Workers relays for the **Kira Bot** ecosystem.

---

## 1. Role in the 9-Repository Ecosystem

| Repo | Relationship to `kira-daemon` |
| :--- | :--- |
| **`kira-bots/kira-daemon`** (this repo) | Owns the Rust `kira-daemon` binary, `kira-ssh-bridge` FFI/JNI crate, `relay/daemon-relay`, and `relay/push-worker`. |
| **`kira-bots/kira-cdp`** | Consumed as a Git tag dependency (`v0.1.0`) for Tier 2 headless Chrome automation (`browser.*` RPCs & screencast). |
| **`kira-bots/kirabot`** | Primary mobile/desktop client pairing with `kira-daemon` over SPKI-pinned TLS + Ed25519 or Kira Link Relay, and bundling `libkira_ssh_bridge.so`. |

Other sibling kits: `kira-browser-kit`, `kira-llm-kit`, `kira-security-kit`, `kira-mcp-kit`, `kira-agent-core`, `kira-ui-kit`.

---

## 2. Repository & File Map

```text
kira-daemon/
├── Cargo.toml                 # Workspace root (version = 0.2.3, zero-OpenSSL rustls)
├── Cargo.lock                 # Locked workspace deps (must match Cargo.toml for --locked CI builds)
├── kira-daemon/src/
│   ├── main.rs / cli.rs       # CLI (`init`, `serve`, `--self-check`, `ota`)
│   ├── server.rs              # Axum HTTPS + WS server, `/v1/host`, `/v1/rpc`, `/v1/events`, Ed25519 auth
│   ├── db.rs                  # SQLite WAL actor: routines, scheduled_occurrence (paged + retention pruning), vault, turns, chat_sync_events
│   ├── scheduler.rs           # 24/7 cron & `once:<epoch_ms>` engine, HITL taint gate, priority-aware `kira-push-v1` E2EE push dispatch
│   ├── turn_runner.rs         # Hybrid offloaded LLM turns (OpenAI-compat w/ OpenCode `x-opencode-session`, Anthropic, Gemini) + tool loop
│   ├── browser_hook.rs        # `DaemonBrowserHandler` seam wiring `kira-cdp` (`browser.*`)
│   ├── mcp_supervisor.rs      # Hosted stdio & remote HTTP/SSE MCP server supervisor
│   ├── relay.rs               # Outbound Kira Link WebSocket tunnel client
│   ├── crypto.rs              # XChaCha20-Poly1305 vault, Ed25519 request signing, SPKI pinning
│   └── ota.rs                 # Signed atomic self-update & exec restart
├── kira-ssh-bridge/src/       # Pure-Rust `russh` SSH client exported via JNI (`libkira_ssh_bridge.so`) for 1-tap VPS setup
└── relay/
    ├── daemon-relay/          # Stateless E2EE Kira Link tunnel relay (Cloudflare Worker)
    └── push-worker/           # Stateless zero-knowledge APNs (HTTP/2 ES256) + FCM v1 push relay (Cloudflare Worker)
```

---

## 3. Core Contracts & Invariants

- **Zero-OpenSSL Pure Rustls:** CI audits `Cargo.lock` and binaries to guarantee zero OpenSSL linkage (`rustls` + `ring` only), enabling static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binaries.
- **OpenCode Go Compatibility (`turn_runner.rs` & `scheduler.rs`):** Every OpenAI-compatible request targeting `opencode.ai` automatically attaches `User-Agent: Kira/1.0` and a deterministic `x-opencode-session` header (`kira-chat-<chat_id>`, `kira-daemon-<turn_id>`, or `kira-schedule-<routine_id>`).
- **24/7 Schedules, Retention Pruning & Paginated History (`db.rs`, `scheduler.rs`, `server.rs`):**
  - `routines` stores `priority` (`high` | `medium` | `low`, default `medium`) and `max_stored_runs` (clamped `1..=1000`, default `50`).
  - Every run records `summary` & `raw_output` on `scheduled_occurrence` and automatically prunes oldest rows beyond `max_stored_runs`.
  - `routines.occurrences` accepts `{ routine_id, limit (default 20, max 100), offset (default 0) }` and returns `{ occurrences, total, offset, limit, hasMore, nextOffset }`.
  - `routines.update_settings` updates `priority`, `notify_policy`, and/or `max_stored_runs` atomically (and immediately prunes excess rows when lowered).
- **Per-Schedule Notification Priority (`scheduler.rs` + `relay/push-worker`):**
  - `high` → `sound: "kira_chime.caf"`, `interruption_level: "time-sensitive"`, `apns-priority: 10`, FCM `HIGH`.
  - `medium` → `sound: "default"`, `interruption_level: "active"`, `apns-priority: 10`, FCM `HIGH`.
  - `low` → `sound: null` (silent), `interruption_level: "passive"`, `apns-priority: 5`, FCM `NORMAL`.
  - Nonce high-water counter `(kid, epoch)` is persisted to SQLite *before* sealing any `kira-push-v1` ChaCha20-Poly1305 envelope (fail-closed, zero nonce reuse).
- **SSRF & Taint Safety:** All `http_fetch`, `relay_url`, and LLM `base_url` calls resolve DNS and enforce public-IP pinning (`kira_cdp::ssrf_proxy::classify_ip`); tainted routine outputs pause consequential `mcp_write`/`webhook`/`script` steps for Ed25519-signed HITL approval.

---

## 4. Zero-macOS Linux CI, Release & Upgrade Workflow

All jobs run on **`ubuntu-24.04`** (`.github/workflows/ci.yml`):
1. **Rust Workspace Tests & Zero-OpenSSL Audit:** `cargo test --workspace --locked` + `push-worker` & `daemon-relay` Node tests.
2. **Static Musl Binaries:** `cargo zigbuild --release --locked --bin kira-daemon` for `x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl` + `SHA256SUMS` + `--self-check`.
3. **Android SSH Bridge:** `cargo ndk -t arm64-v8a -t x86_64 build --release --locked -p kira-ssh-bridge`.
4. **Release Publishing:** Pushing a `vX.Y.Z` tag automatically publishes a GitHub Release with musl binaries, `SHA256SUMS`, and Android `libkira_ssh_bridge.so` archive.
5. **Upgrading Live Daemons & Relays:**
   - Remember to keep `Cargo.toml` and `Cargo.lock` workspace versions synchronized before tagging (CI uses `--locked`).
   - Live daemons upgrade in-place via `daemon.self_update` RPC (or downloading the `vX.Y.Z` musl binary from GitHub Releases and restarting).
   - `relay/push-worker` deploys via `wrangler deploy` inside `relay/push-worker/`.
