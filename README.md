# kira-daemon

Standalone companion server, SSH FFI bridge, and zero-knowledge Cloudflare Worker relays extracted from [`kira-bots/kirabot`](https://github.com/kira-bots/kirabot).

## Components

- **`kira-daemon/`** — 24/7 companion server (persistent routines, universal stdio/SSE MCP host, SPKI-pinned TLS + Ed25519 RPC, VPS turn offload, and `kira-cdp` Tier 2 authenticated server browser consumed from [`kira-bots/kira-cdp`](https://github.com/kira-bots/kira-cdp)).
- **`kira-ssh-bridge/`** — Pure-Rust SSH FFI bridge (`kira_ssh.h`) compiled to Android JNI `.so` (`arm64-v8a`, `x86_64`), iOS static `.a`, and Desktop JNA.
- **`relay/daemon-relay/`** — Zero-knowledge opaque ciphertext relay worker (`Kira Link Relay`).
- **`relay/push-worker/`** — Stateless encrypted push notification relay worker (APNs / FCM).
- **`scripts/install.sh`** — One-line SHA-256 verified installer for Linux (`x86_64`/`aarch64` static `musl`).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/kira-bots/kira-daemon/main/scripts/install.sh | sh
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
