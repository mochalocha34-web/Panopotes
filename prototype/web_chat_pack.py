"""
Panoptes Web-Chat Packager (Works with ANY website AI: Arena.ai, ChatGPT, Claude, Gemini)
----------------------------------------------------------------------------------------
1. `python web_chat_pack.py pack` -> outputs a Markdown snapshot of your jailed workspace
   that you can paste into any web AI chat.
2. Ask the web AI to return a JSON array of `[{"path": "...", "content": "..."}]`.
3. `python web_chat_pack.py apply changes.json` -> prompts you per-file via Windows
   MessageBoxW before writing anything inside the jail.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from audit import AuditLog
from jail import JailError, resolve_jailed_path

WORKSPACE_ROOT = Path(os.environ.get("PANOPTES_WORKSPACE", Path.home() / "PanoptesWorkspace"))
WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
AUDIT_LOG = AuditLog(WORKSPACE_ROOT / ".panoptes_audit.jsonl")


def pack_workspace(rel_dir: str = "", max_total_bytes: int = 120_000) -> str:
    root = resolve_jailed_path(WORKSPACE_ROOT, rel_dir, must_exist=True)
    out = [f"# Panoptes Workspace Snapshot (`{rel_dir or '.'}`)\n"]
    total = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink() or p.name.startswith(".panoptes_"):
            continue
        rel = p.relative_to(WORKSPACE_ROOT.resolve()).as_posix()
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if total + len(text) > max_total_bytes:
            out.append(f"\n*(Truncated at {max_total_bytes} bytes)*\n")
            break
        total += len(text)
        out.append(f"## `{rel}`\n```\n{text}\n```\n")
    return "\n".join(out)


def apply_changes(changes_path: Path) -> None:
    items = json.loads(changes_path.read_text(encoding="utf-8-sig"))
    if not isinstance(items, list):
        raise ValueError("Expected a JSON list of {path, content} objects.")
    for item in items:
        rel = str(item["path"])
        content = str(item["content"])
        target = resolve_jailed_path(WORKSPACE_ROOT, rel, must_exist=False)
        aid = AUDIT_LOG.append(
            phase="pre_act",
            tool="web_chat_apply",
            params={"rel_path": rel, "bytes": len(content.encode("utf-8"))},
            decision="pending",
            target=str(target),
        )
        if sys.platform == "win32":
            import ctypes
            res = ctypes.windll.user32.MessageBoxW(
                0,
                f"Apply change to `{rel}` ({len(content)} chars)?",
                "Panoptes — Web Chat Apply",
                0x00000004 | 0x00000030 | 0x00000100 | 0x00040000,
            )
            if res != 6:
                AUDIT_LOG.append(phase="post_act", tool="web_chat_apply", params={"rel_path": rel}, decision="denied", audit_id=aid)
                print(f"Denied: {rel}")
                continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        AUDIT_LOG.append(phase="post_act", tool="web_chat_apply", params={"rel_path": rel}, decision="approved", audit_id=aid)
        print(f"Applied: {rel} (audit_id={aid})")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "pack"
    if cmd == "pack":
        print(pack_workspace(sys.argv[2] if len(sys.argv) > 2 else ""))
    elif cmd == "apply" and len(sys.argv) > 2:
        apply_changes(Path(sys.argv[2]))
    else:
        print("Usage: python web_chat_pack.py <pack [dir] | apply changes.json>")
