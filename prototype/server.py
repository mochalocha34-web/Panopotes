"""
Panoptes Phase-0 MCP Prototype (Windows)
--------------------------------------
Run:
  py -m venv .venv
  .\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
  .\\.venv\\Scripts\\python.exe server.py
"""

from __future__ import annotations

import base64
import ctypes
import io
import os
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from audit import AuditLog
from jail import JailError, resolve_jailed_path

# Workspace jail root (defaults to ~/PanoptesWorkspace)
WORKSPACE_ROOT = Path(os.environ.get("PANOPTES_WORKSPACE", Path.home() / "PanoptesWorkspace"))
WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)

AUDIT_LOG = AuditLog(WORKSPACE_ROOT / ".panoptes_audit.jsonl")
OWN_PID = os.getpid()
MAX_TEXT_LEN = 2000

app = FastMCP("Panoptes-Phase0")

# --- Win32 bindings (Windows only) ---
IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    user32 = ctypes.windll.user32
    MB_YESNO = 0x00000004
    MB_ICONWARNING = 0x00000030
    MB_DEFBUTTON2 = 0x00000100
    MB_TOPMOST = 0x00040000
    IDYES = 6

    INPUT_MOUSE = 0
    INPUT_KEYBOARD = 1
    MOUSEEVENTF_MOVE = 0x0001
    MOUSEEVENTF_LEFTDOWN = 0x0002
    MOUSEEVENTF_LEFTUP = 0x0004
    MOUSEEVENTF_RIGHTDOWN = 0x0008
    MOUSEEVENTF_RIGHTUP = 0x0010
    MOUSEEVENTF_ABSOLUTE = 0x8000
    MOUSEEVENTF_VIRTUALDESK = 0x4000
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_UNICODE = 0x0004

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", wintypes.LONG),
            ("dy", wintypes.LONG),
            ("mouseData", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)),
        ]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD),
            ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)),
        ]

    class HARDWAREINPUT(ctypes.Structure):
        _fields_ = [
            ("uMsg", wintypes.DWORD),
            ("wParamL", wintypes.WORD),
            ("wParamH", wintypes.WORD),
        ]

    class INPUT_UNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", INPUT_UNION)]


def _foreground_info() -> tuple[int, int, str]:
    """Return (hwnd, pid, title) of the foreground window."""
    if not IS_WINDOWS:
        return (0, 0, "")
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return (0, 0, "")
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    length = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return (int(hwnd), int(pid.value), buf.value)


def _request_approval(action: str, details: str) -> bool:
    """Show a native topmost MessageBoxW defaulting to No."""
    if not IS_WINDOWS:
        return False
    prompt = (
        "PANOPTES SECURITY GATE\n"
        "----------------------\n"
        f"Action: {action}\n\n"
        f"{details}\n\n"
        "Allow this action?"
    )
    res = user32.MessageBoxW(
        0,
        prompt,
        "Panoptes — Approval Required",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST,
    )
    return res == IDYES


# --- EYES (Read-Only Perception) ---

@app.tool()
def screen_look(monitor: int = 1, max_edge: int = 1568) -> dict[str, Any]:
    """Capture a monitor screenshot, downscaled to max_edge, returning base64 PNG + scale."""
    import mss
    from PIL import Image

    with mss.mss() as sct:
        if monitor < 1 or monitor >= len(sct.monitors):
            return {"error": f"Monitor {monitor} not found (available: 1..{len(sct.monitors) - 1})"}
        mon = sct.monitors[monitor]
        raw = sct.grab(mon)
        img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")

    orig_w, orig_h = img.size
    scale = 1.0
    if max(orig_w, orig_h) > max_edge:
        scale = max_edge / float(max(orig_w, orig_h))
        new_size = (max(1, int(orig_w * scale)), max(1, int(orig_h * scale)))
        img = img.resize(new_size, Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return {
        "monitor": monitor,
        "origin": {"x": mon["left"], "y": mon["top"]},
        "original_size": {"width": orig_w, "height": orig_h},
        "scale": scale,
        "png_base64": b64,
    }


@app.tool()
def window_list() -> list[dict[str, Any]]:
    """List visible top-level windows with hwnd, title, pid, rect, and minimized state."""
    if not IS_WINDOWS:
        return [{"error": "window_list requires Windows"}]

    results: list[dict[str, Any]] = []
    fg_hwnd = user32.GetForegroundWindow()

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def enum_cb(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length == 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        results.append({
            "hwnd": int(hwnd),
            "title": buf.value,
            "pid": int(pid.value),
            "focused": int(hwnd) == int(fg_hwnd),
            "minimized": bool(user32.IsIconic(hwnd)),
            "rect": {
                "left": rect.left,
                "top": rect.top,
                "right": rect.right,
                "bottom": rect.bottom,
            },
        })
        return True

    user32.EnumWindows(WNDENUMPROC(enum_cb), 0)
    return results


@app.tool()
def ui_tree(depth: int = 5, max_nodes: int = 400) -> list[dict[str, Any]]:
    """Read the UI Automation tree of the foreground window (password values redacted)."""
    if not IS_WINDOWS:
        return [{"error": "ui_tree requires Windows"}]
    try:
        import uiautomation as auto
    except ImportError:
        return [{"error": "uiautomation package not installed"}]

    root = auto.GetForegroundControl()
    if root is None:
        return []

    nodes: list[dict[str, Any]] = []

    def walk(ctrl: Any, d: int) -> None:
        if d > depth or len(nodes) >= max_nodes:
            return
        rect = ctrl.BoundingRectangle
        is_pw = bool(getattr(ctrl, "IsPassword", False))
        nodes.append({
            "id": f"n{len(nodes)}",
            "role": ctrl.ControlTypeName,
            "name": "<REDACTED_PASSWORD>" if is_pw else (ctrl.Name or ""),
            "automation_id": ctrl.AutomationId or "",
            "is_password": is_pw,
            "enabled": bool(ctrl.IsEnabled),
            "offscreen": bool(ctrl.IsOffscreen),
            "rect": {
                "left": rect.left,
                "top": rect.top,
                "right": rect.right,
                "bottom": rect.bottom,
            },
        })
        for child in ctrl.GetChildren():
            if len(nodes) >= max_nodes:
                break
            walk(child, d + 1)

    walk(root, 0)
    return nodes


# --- HANDS (Per-Act Approval + Audit Before Act) ---

@app.tool()
def click(x: int, y: int, button: str = "left") -> dict[str, Any]:
    """Click at absolute virtual-screen coordinates (x, y). Requires per-act approval."""
    if not IS_WINDOWS:
        return {"ok": False, "error": "click requires Windows"}
    if button not in ("left", "right"):
        return {"ok": False, "error": "button must be 'left' or 'right'"}

    hwnd, pid, title = _foreground_info()
    if pid == OWN_PID:
        return {"ok": False, "error": "Refused: cannot inject input into Panoptes' own process."}

    aid = AUDIT_LOG.append(
        phase="pre_act",
        tool="click",
        params={"x": x, "y": y, "button": button},
        decision="pending",
        target=f"{title} (pid={pid})",
    )

    if not _request_approval("MOUSE_CLICK", f"Target: ({x}, {y}) [{button}]\nWindow: {title}"):
        AUDIT_LOG.append(phase="post_act", tool="click", params={"x": x, "y": y}, decision="denied", audit_id=aid)
        return {"ok": False, "error": "Denied by user.", "audit_id": aid}

    # Virtual desktop normalization
    vx = user32.GetSystemMetrics(76)  # SM_XVIRTUALSCREEN
    vy = user32.GetSystemMetrics(77)  # SM_YVIRTUALSCREEN
    vw = max(1, user32.GetSystemMetrics(78))  # SM_CXVIRTUALSCREEN
    vh = max(1, user32.GetSystemMetrics(79))  # SM_CYVIRTUALSCREEN

    norm_x = int((x - vx) * 65535 / vw)
    norm_y = int((y - vy) * 65535 / vh)

    down_flag = MOUSEEVENTF_LEFTDOWN if button == "left" else MOUSEEVENTF_RIGHTDOWN
    up_flag = MOUSEEVENTF_LEFTUP if button == "left" else MOUSEEVENTF_RIGHTUP

    inputs = (INPUT * 3)(
        INPUT(type=INPUT_MOUSE, u=INPUT_UNION(mi=MOUSEINPUT(norm_x, norm_y, 0, MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE, 0, None))),
        INPUT(type=INPUT_MOUSE, u=INPUT_UNION(mi=MOUSEINPUT(0, 0, 0, down_flag, 0, None))),
        INPUT(type=INPUT_MOUSE, u=INPUT_UNION(mi=MOUSEINPUT(0, 0, 0, up_flag, 0, None))),
    )
    sent = user32.SendInput(3, ctypes.byref(inputs), ctypes.sizeof(INPUT))
    AUDIT_LOG.append(
        phase="post_act",
        tool="click",
        params={"x": x, "y": y, "button": button},
        decision="approved",
        audit_id=aid,
        result_summary=f"sent={sent}",
    )
    return {"ok": sent == 3, "audit_id": aid}


@app.tool()
def type_text(text: str) -> dict[str, Any]:
    """Type Unicode text into the foreground window. Bounded to 2000 chars; requires approval."""
    if not IS_WINDOWS:
        return {"ok": False, "error": "type_text requires Windows"}
    if not text or len(text) > MAX_TEXT_LEN or "\x00" in text:
        return {"ok": False, "error": f"Text must be 1..{MAX_TEXT_LEN} chars with no null bytes."}

    _, pid, title = _foreground_info()
    if pid == OWN_PID:
        return {"ok": False, "error": "Refused: cannot inject input into Panoptes' own process."}

    aid = AUDIT_LOG.append(
        phase="pre_act",
        tool="type_text",
        params={"length": len(text)},
        decision="pending",
        target=f"{title} (pid={pid})",
    )

    preview = text if len(text) <= 200 else text[:200] + "..."
    if not _request_approval("TYPE_TEXT", f"Window: {title}\nText ({len(text)} chars):\n{preview}"):
        AUDIT_LOG.append(phase="post_act", tool="type_text", params={"length": len(text)}, decision="denied", audit_id=aid)
        return {"ok": False, "error": "Denied by user.", "audit_id": aid}

    seq: list[INPUT] = []
    for ch in text:
        code = ord(ch)
        seq.append(INPUT(type=INPUT_KEYBOARD, u=INPUT_UNION(ki=KEYBDINPUT(0, code, KEYEVENTF_UNICODE, 0, None))))
        seq.append(INPUT(type=INPUT_KEYBOARD, u=INPUT_UNION(ki=KEYBDINPUT(0, code, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, 0, None))))

    arr = (INPUT * len(seq))(*seq)
    sent = user32.SendInput(len(seq), ctypes.byref(arr), ctypes.sizeof(INPUT))
    AUDIT_LOG.append(
        phase="post_act",
        tool="type_text",
        params={"length": len(text)},
        decision="approved",
        audit_id=aid,
        result_summary=f"sent={sent}",
    )
    return {"ok": sent == len(seq), "audit_id": aid}


# --- FILES (Jailed to WORKSPACE_ROOT) ---

@app.tool()
def fs_list(rel_path: str = "") -> list[str]:
    """List files/directories inside the jailed workspace."""
    try:
        target = resolve_jailed_path(WORKSPACE_ROOT, rel_path, must_exist=True)
    except JailError as exc:
        return [f"JAIL_ERROR: {exc}"]
    if not target.is_dir():
        return ["JAIL_ERROR: Not a directory."]
    return sorted(p.name for p in target.iterdir() if not p.is_symlink())


@app.tool()
def fs_read(rel_path: str) -> str:
    """Read a UTF-8 text file inside the jailed workspace (max 256 KB)."""
    try:
        target = resolve_jailed_path(WORKSPACE_ROOT, rel_path, must_exist=True)
    except JailError as exc:
        return f"JAIL_ERROR: {exc}"
    if not target.is_file():
        return "JAIL_ERROR: Not a file."
    if target.stat().st_size > 256 * 1024:
        return "ERROR: File exceeds 256 KB limit."
    return target.read_text(encoding="utf-8", errors="replace")


@app.tool()
def fs_write(rel_path: str, content: str) -> dict[str, Any]:
    """Write a UTF-8 text file inside the jailed workspace. Requires per-act approval."""
    if len(content.encode("utf-8")) > 256 * 1024:
        return {"ok": False, "error": "Content exceeds 256 KB limit."}
    try:
        target = resolve_jailed_path(WORKSPACE_ROOT, rel_path, must_exist=False)
    except JailError as exc:
        return {"ok": False, "error": f"JAIL_ERROR: {exc}"}

    aid = AUDIT_LOG.append(
        phase="pre_act",
        tool="fs_write",
        params={"rel_path": rel_path, "bytes": len(content.encode("utf-8"))},
        decision="pending",
        target=str(target),
    )

    preview = content if len(content) <= 300 else content[:300] + "..."
    if not _request_approval("FS_WRITE", f"File: {rel_path}\n\nPreview:\n{preview}"):
        AUDIT_LOG.append(phase="post_act", tool="fs_write", params={"rel_path": rel_path}, decision="denied", audit_id=aid)
        return {"ok": False, "error": "Denied by user.", "audit_id": aid}

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    AUDIT_LOG.append(
        phase="post_act",
        tool="fs_write",
        params={"rel_path": rel_path},
        decision="approved",
        audit_id=aid,
        result_summary="written",
    )
    return {"ok": True, "path": rel_path, "audit_id": aid}


if __name__ == "__main__":
    app.run(transport="stdio")
