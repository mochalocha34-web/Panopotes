<p align="center">
  <img src="docs/assets/panoptes-banner.png" alt="Panoptes — Universal Human-Supervised AI Desktop Bridge" width="100%" />
</p>

# Panoptes

**Give any AI — website chats or local agents — eyes on your Windows desktop and controlled hands on your files, without paying for proprietary subscriptions.**

Named after *Argus Panoptes*, the hundred-eyed watchman of Greek mythology, **Panoptes** is an open-source, model-independent bridge between AI assistants (Arena.ai, ChatGPT web, Claude.ai, Gemini, local LLMs, Cursor, VS Code) and your Windows PC. Every state-changing action is gated by a local human approval prompt and recorded in a tamper-evident, hash-chained audit log.

---

## Why Panoptes?

Most computer-use tools lock you into one vendor's paid desktop app. Panoptes is built around three principles:

1. **Works with Website AIs & Local Agents:** Connect via a zero-dependency **Web-AI HTTP Bridge** (`prototype/http_bridge.py` + Cloudflare Quick Tunnel / Tailscale), a **Zero-Plugin Web-Chat Packager** (`prototype/web_chat_pack.py` for any free web chat), or **Local MCP** (`prototype/server.py`).
2. **Eyes vs. Hands Separation:** Read-only perception (`screen_look`, `window_list`, `ui_tree`, `fs_read`) is strictly separated from state-changing actuation (`click`, `type_text`, `fs_write`, `run_command`).
3. **Human-in-the-Loop by Construction:**
   - **Phase-0 Python Prototype:** Every Hands action spawns a native, topmost Windows `MessageBoxW` defaulting to **No** and refuses to target Panoptes' own process.
   - **Rust Workspace:** Models approval at the type level (`Approved<T>`), with `HandsMode { AskEach, ApprovedPlan, TimedTrust }` and **no `Auto` variant**.

---

## Quick Start (5 Minutes on Windows)

### Option A: Zero-Plugin Web-Chat Packager (Works with ANY Website AI)
No plugins, no tunnels, no paid plans.
```powershell
cd prototype
# 1. Pack your jailed workspace into a clean Markdown snapshot and paste into any web AI
python web_chat_pack.py pack

# 2. Save the web AI's JSON file changes to changes.json and apply with per-file Windows approval
python web_chat_pack.py apply changes.json
```

### Option B: Live Web-AI HTTP Bridge (For Web AIs with URL / Action Support)
```powershell
cd prototype
python http_bridge.py
# In another terminal, expose securely via Cloudflare Quick Tunnel:
# cloudflared tunnel --url http://127.0.0.1:8787
```
Endpoints: `GET /health`, `GET /v1/fs/list?path=...`, `GET /v1/fs/read?path=...`, `POST /v1/fs/write` (requires `Authorization: Bearer <token>` and local `MessageBoxW` approval).

### Option C: Local MCP Server (Claude Desktop, Cursor, VS Code)
```powershell
cd prototype
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py
```
Add `prototype/claude_desktop_config.json` to your MCP client configuration.

---

## Security Architecture

| Layer | Protection | Implementation |
| :--- | :--- | :--- |
| **Filesystem Jail** | Blocks `..`, drive letters, UNC paths, symlinks, NTFS ADS (`:`), null bytes, trailing dots/spaces, and Windows reserved names (`CON`, `NUL`, etc.) | `prototype/jail.py`, `crates/files` |
| **Audit Chain** | Append-only SHA-256 hash-chained JSONL log written *before* and *after* every act | `prototype/audit.py`, `crates/core` |
| **Type-Level Gate** | `Approved<T>` constructible only by the trusted UI module; no `Auto` mode | `crates/hands`, `crates/ui` |
| **Protocol Auth** | Canonical Ed25519 request signing (`PANOPTES-V1`), 30s clock window, nonce replay cache | `crates/protocol`, `crates/core` |

---

## Repository Structure

```
Panopotes/
├── prototype/
│   ├── server.py                  # Phase-0 FastMCP stdio server (Eyes, Hands, Jailed Files)
│   ├── http_bridge.py             # Zero-dependency HTTP/Bearer bridge for Web AIs
│   ├── web_chat_pack.py           # Copy-paste workspace packager & approved patch applier
│   ├── jail.py                    # Two-layer filesystem jail
│   ├── audit.py                   # SHA-256 hash-chained JSONL audit log + verifier
│   └── claude_desktop_config.json # MCP client config snippet
├── crates/                        # 10-crate Rust workspace (protocol, core, eyes, hands, files, exec, link, bridge, ui, cli)
├── tests/                         # Python security & tamper-detection tests
└── .github/workflows/ci.yml       # GitHub Actions CI
```

## Testing
```bash
# Python prototype security tests (jail + audit chain)
python3 -m unittest tests/test_prototype_security.py -v

# Rust workspace (requires Rust toolchain)
cargo test --workspace
```
