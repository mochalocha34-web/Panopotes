"""
Panopotes Console Launcher
--------------------------
Single-path CLI for connecting any Website AI to your Windows PC:
  python panopotes.py          -> Starts the Web-AI bridge & prints connection steps
  python panopotes.py pack     -> Backup: pack workspace for any free web chat
  python panopotes.py apply f  -> Backup: apply changes.json with Windows approval
  python panopotes.py verify   -> Verify the SHA-256 hash-chained audit log
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from audit import verify_chain
from http_bridge import BEARER_TOKEN, WORKSPACE_ROOT, main as run_http_bridge
from web_chat_pack import apply_changes, pack_workspace


def print_banner() -> None:
    port = os.environ.get("PANOPTES_PORT", "8787")
    print("=" * 64)
    print("  PANOPTES — Universal Human-Supervised AI Desktop Bridge")
    print("=" * 64)
    print(f"  Workspace Jail : {WORKSPACE_ROOT}")
    print(f"  Local Endpoint : http://127.0.0.1:{port}")
    print(f"  Bearer Token   : {BEARER_TOKEN}")
    print("-" * 64)
    print("  HOW TO CONNECT YOUR WEBSITE AI:")
    print("  1. Expose this port securely (in another terminal):")
    print(f"     cloudflared tunnel --url http://127.0.0.1:{port}")
    print("  2. Paste the https://*.trycloudflare.com URL + Bearer token")
    print("     into your Website AI (ChatGPT Actions / Arena.ai / etc.).")
    print("  3. Every file write or desktop action will prompt you locally.")
    print("=" * 64)


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "start"
    if cmd == "start":
        print_banner()
        run_http_bridge()
    elif cmd == "pack":
        print(pack_workspace(sys.argv[2] if len(sys.argv) > 2 else ""))
    elif cmd == "apply" and len(sys.argv) > 2:
        apply_changes(Path(sys.argv[2]))
    elif cmd == "verify":
        ok, count, msg = verify_chain(WORKSPACE_ROOT / ".panoptes_audit.jsonl")
        print(msg)
        sys.exit(0 if ok else 1)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
