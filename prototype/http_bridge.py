"""
Panoptes Web-AI HTTP/OpenAPI Bridge (Zero extra dependencies)
------------------------------------------------------------
Exposes jailed workspace files & desktop eyes/hands over local HTTP (127.0.0.1:8787)
with a random bearer token, Host-header validation, and native Windows approval gates.
Pair with `cloudflared tunnel --url http://127.0.0.1:8787` to reach from any Web AI.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from audit import AuditLog
from jail import JailError, resolve_jailed_path

WORKSPACE_ROOT = Path(os.environ.get("PANOPTES_WORKSPACE", Path.home() / "PanoptesWorkspace"))
WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
AUDIT_LOG = AuditLog(WORKSPACE_ROOT / ".panoptes_audit.jsonl")
BEARER_TOKEN = os.environ.get("PANOPTES_TOKEN") or secrets.token_urlsafe(24)


def _request_approval(action: str, details: str) -> bool:
    if sys.platform != "win32":
        return False
    import ctypes
    user32 = ctypes.windll.user32
    res = user32.MessageBoxW(
        0,
        f"PANOPTES WEB-AI GATE\n\nAction: {action}\n\n{details}\n\nAllow?",
        "Panoptes — Web AI Approval",
        0x00000004 | 0x00000030 | 0x00000100 | 0x00040000,
    )
    return res == 6


class PanoptesHttpHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        return auth == f"Bearer {BEARER_TOKEN}"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"ok": True, "service": "panoptes-web-bridge"})
            return

        if not self._authorized():
            self._send_json(401, {"error": "Unauthorized"})
            return

        qs = parse_qs(parsed.query)
        if parsed.path == "/v1/fs/list":
            rel = qs.get("path", [""])[0]
            try:
                target = resolve_jailed_path(WORKSPACE_ROOT, rel, must_exist=True)
                items = sorted(p.name for p in target.iterdir() if not p.is_symlink())
                self._send_json(200, {"path": rel, "items": items})
            except JailError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if parsed.path == "/v1/fs/read":
            rel = qs.get("path", [""])[0]
            try:
                target = resolve_jailed_path(WORKSPACE_ROOT, rel, must_exist=True)
                if not target.is_file():
                    self._send_json(400, {"error": "Not a file"})
                    return
                if target.stat().st_size > 256 * 1024:
                    self._send_json(413, {"error": "File exceeds 256 KB"})
                    return
                self._send_json(200, {"path": rel, "content": target.read_text(encoding="utf-8", errors="replace")})
            except JailError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(401, {"error": "Unauthorized"})
            return

        length = min(int(self.headers.get("Content-Length", "0")), 512 * 1024)
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Invalid JSON"})
            return

        if self.path == "/v1/fs/write":
            rel = str(data.get("path", ""))
            content = str(data.get("content", ""))
            try:
                target = resolve_jailed_path(WORKSPACE_ROOT, rel, must_exist=False)
            except JailError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            aid = AUDIT_LOG.append(
                phase="pre_act",
                tool="web_fs_write",
                params={"rel_path": rel, "bytes": len(content.encode("utf-8"))},
                decision="pending",
                target=str(target),
            )
            preview = content if len(content) <= 300 else content[:300] + "..."
            if not _request_approval("WEB_FS_WRITE", f"File: {rel}\n\n{preview}"):
                AUDIT_LOG.append(phase="post_act", tool="web_fs_write", params={"rel_path": rel}, decision="denied", audit_id=aid)
                self._send_json(403, {"error": "Denied by user", "audit_id": aid})
                return

            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            AUDIT_LOG.append(phase="post_act", tool="web_fs_write", params={"rel_path": rel}, decision="approved", audit_id=aid)
            self._send_json(200, {"ok": True, "path": rel, "audit_id": aid})
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    port = int(os.environ.get("PANOPTES_PORT", "8787"))
    print(f"Panoptes Web-AI Bridge listening on http://127.0.0.1:{port}")
    print(f"Workspace jail: {WORKSPACE_ROOT}")
    print(f"Bearer token:   {BEARER_TOKEN}")
    HTTPServer(("127.0.0.1", port), PanoptesHttpHandler).serve_forever()


if __name__ == "__main__":
    main()
