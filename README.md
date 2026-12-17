# Panoptes

**Panoptes** (named after Argus Panoptes, the hundred-eyed watchman) is an open-source, model-independent, human-supervised desktop-control bridge for AI agents on Windows.

It lets any AI or agent (Claude, ChatGPT, Gemini, local LLMs, Cursor, VS Code, or custom scripts) inspect your screen/UI and, with your explicit on-screen approval, click, type, and manage files in a jailed workspace.

## Architecture
- **Eyes vs. Hands separation:** Read-only perception (`screen_look`, `window_list`, `ui_tree`) is separated from state-changing actuation (`click`, `type_text`, `fs_write`, `run_command`).
- **Human-in-the-loop gate:** Every "Hands" action requires explicit local approval (native topmost `MessageBoxW` defaulting to **No** in Phase 0; `Approved<Act>` type-level gate in Rust).
- **Tamper-evident audit log:** Hash-chained JSONL log written *before* and *after* every act.
- **Two-layer filesystem jail:** Blocks `..`, drive letters, UNC paths, symlinks, alternate data streams (`:`), and Windows reserved device names.

## Run Phase-0 Prototype in 5 Minutes (Windows)
```powershell
cd prototype
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py
```
Add `prototype/claude_desktop_config.json` to your MCP client (Claude Desktop, Cursor, or VS Code).

## Build Rust Workspace (Windows / Linux)
```bash
cargo test --workspace
cargo run -p panoptes-cli -- doctor
```
*(Note: The Python prototype tests were executed and verified in Linux; the Rust workspace requires `rustc`/`cargo` on your machine to compile and run.)*
