<p align="center">
  <img src="docs/assets/panoptes-banner.png" alt="Panoptes — Universal Human-Supervised AI Desktop Bridge" width="100%" />
</p>

# Panoptes

**Turn any website AI — Arena.ai, ChatGPT, Claude.ai, Gemini, or local LLMs — into a supervised desktop & file-system agent on Windows, without paying for proprietary subscriptions.**

Named after *Argus Panoptes*, the hundred-eyed watchman of Greek mythology, **Panoptes** gives any AI eyes on your workspace and controlled hands on your PC. Every state-changing action is gated by a local Windows approval dialog and recorded in a tamper-evident, SHA-256 hash-chained audit log.

---

## How It Works (One Straight Path)

<p align="center">
  <img src="docs/assets/panoptes-console-flow.png" alt="Panoptes Console Flow" width="90%" />
</p>

1. **Install once** on your Windows PC (`.\install.ps1`).
2. **Run `panopotes`** in your terminal (`python prototype/panopotes.py`).
3. **Connect your Website AI** using the printed Cloudflare Tunnel URL + Bearer token.
4. **Stay in control:** The AI can read your jailed workspace, and any write or desktop action pops up a native Windows `MessageBoxW` defaulting to **No**.

*(Backup for free web chats with no URL/Actions support: run `python prototype/panopotes.py pack`, paste into your web chat, then run `python prototype/panopotes.py apply changes.json`.)*

---

## Install & Run in 2 Minutes (Windows)

```powershell
git clone https://github.com/mochalocha34-web/Panopotes.git
cd Panopotes
.\install.ps1
```

Then launch the console:
```powershell
.\prototype\.venv\Scripts\python.exe prototype\panopotes.py
```

### Verify Your Audit Log Anytime
```powershell
.\prototype\.venv\Scripts\python.exe prototype\panopotes.py verify
```

---

## Security Architecture

<p align="center">
  <img src="docs/assets/panoptes-security-layers.png" alt="Panoptes Four Security Layers" width="85%" />
</p>

| Layer | Protection | Implementation |
| :--- | :--- | :--- |
| **1. Filesystem Jail** | Blocks `..`, drive letters, UNC paths, symlinks, NTFS ADS (`:`), null bytes, trailing dots/spaces, and Windows reserved names (`CON`, `NUL`, etc.) | `prototype/jail.py`, `crates/files` |
| **2. Human Approval Gate** | Native topmost `MessageBoxW` defaulting to **No**; refuses to target Panoptes' own PID; Rust `Approved<T>` type-level gate with no `Auto` mode | `prototype/server.py`, `crates/hands`, `crates/ui` |
| **3. Hash-Chained Audit** | Append-only SHA-256 hash-chained JSONL log written *before* and *after* every act | `prototype/audit.py`, `crates/core` |
| **4. Protocol & Policy** | Bearer token auth + Ed25519 request signing (`PANOPTES-V1`), 30s clock window, nonce replay cache, process denylist | `prototype/http_bridge.py`, `crates/protocol`, `crates/core` |

---

## Repository Structure

```
Panopotes/
├── install.ps1                    # One-step Windows PowerShell installer
├── prototype/
│   ├── panopotes.py               # Unified console launcher (start, pack, apply, verify)
│   ├── http_bridge.py             # Zero-dependency HTTP/Bearer bridge for Website AIs
│   ├── web_chat_pack.py           # Backup: copy-paste workspace packager & approved patch applier
│   ├── server.py                  # Optional local MCP stdio server (Claude Desktop, Cursor, VS Code)
│   ├── jail.py                    # Two-layer filesystem jail
│   └── audit.py                   # SHA-256 hash-chained JSONL audit log + verifier
├── crates/                        # 10-crate Rust workspace (protocol, core, eyes, hands, files, exec, link, bridge, ui, cli)
├── docs/assets/                   # Architecture & security illustrations
├── tests/                         # Python security & tamper-detection tests
└── .github/workflows/ci.yml       # GitHub Actions CI
```

## Testing
```bash
python3 -m unittest tests/test_prototype_security.py -v
```
