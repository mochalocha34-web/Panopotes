"""
Two-layer filesystem jail for Panoptes Phase-0 prototype.
Blocks path traversal (..), drive letters, UNC paths, symlinks/junctions,
NTFS alternate data streams (:), null bytes, and Windows reserved names.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class JailError(ValueError):
    """Raised when a path violates the workspace jail."""


def resolve_jailed_path(root: Path, user_path: str, *, must_exist: bool = False) -> Path:
    """
    Resolve `user_path` strictly inside `root`.
    Raises JailError on any traversal, symlink escape, or forbidden syntax.
    """
    if not isinstance(user_path, str):
        raise JailError("Path must be a string.")
    if "\x00" in user_path:
        raise JailError("Null byte in path.")

    if not user_path:
        return root.resolve()

    cleaned = user_path

    # Layer 1: Lexical checks
    if cleaned.startswith(("/", "\\")):
        raise JailError("Absolute paths are not allowed.")
    if DRIVE_PREFIX_RE.match(cleaned):
        raise JailError("Drive-letter paths are not allowed.")
    if ":" in cleaned:
        raise JailError("Colon / alternate data streams are not allowed.")

    parts = re.split(r"[/\\]+", cleaned)
    for part in parts:
        if not part or part == ".":
            continue
        if part == "..":
            raise JailError("Parent traversal ('..') is not allowed.")
        if part.endswith((" ", ".")):
            raise JailError("Trailing spaces or dots are not allowed.")
        stem = part.split(".")[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise JailError(f"Reserved Windows device name '{stem}' is not allowed.")

    # Layer 2: Canonical containment & symlink check
    canonical_root = root.resolve()
    candidate = canonical_root.joinpath(*[p for p in parts if p and p != "."])

    # Walk each existing ancestor to ensure no symlinks/junctions
    current = canonical_root
    for part in [p for p in parts if p and p != "."]:
        current = current / part
        if current.exists() and current.is_symlink():
            raise JailError(f"Symlinks are not allowed inside the jail: {part}")

    resolved = candidate.resolve()
    try:
        resolved.relative_to(canonical_root)
    except ValueError as exc:
        raise JailError("Path escapes workspace root.") from exc

    if must_exist and not resolved.exists():
        raise JailError(f"Path does not exist: {user_path}")

    return resolved
