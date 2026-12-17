"""
Hash-chained, append-only JSONL audit log for Panoptes.
Every entry includes `prev_hash` and `entry_hash` (SHA-256 over canonical JSON).
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any


GENESIS_HASH = "0" * 64


def _canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditLog:
    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH
        last = GENESIS_HASH
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                last = record["entry_hash"]
        return last

    def append(
        self,
        *,
        phase: str,
        tool: str,
        params: dict[str, Any],
        decision: str,
        target: str = "",
        audit_id: str | None = None,
        result_summary: str = "",
    ) -> str:
        aid = audit_id or str(uuid.uuid4())
        payload = {
            "audit_id": aid,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "phase": phase,
            "tool": tool,
            "params": params,
            "decision": decision,
            "target": target,
            "result_summary": result_summary,
            "prev_hash": self._last_hash,
        }
        entry_hash = hashlib.sha256(_canonical_json(payload)).hexdigest()
        payload["entry_hash"] = entry_hash
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self._last_hash = entry_hash
        return aid


def verify_chain(log_path: Path) -> tuple[bool, int, str]:
    """
    Verify the entire hash chain of `log_path`.
    Returns (ok, count, message).
    """
    if not log_path.exists():
        return True, 0, "No audit log yet."

    expected_prev = GENESIS_HASH
    count = 0
    with log_path.open("r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {idx}: invalid JSON ({exc})"

            if record.get("prev_hash") != expected_prev:
                return False, count, f"Line {idx}: prev_hash mismatch"

            claimed_hash = record.pop("entry_hash", None)
            computed_hash = hashlib.sha256(_canonical_json(record)).hexdigest()
            if claimed_hash != computed_hash:
                return False, count, f"Line {idx}: entry_hash mismatch (tampered)"

            expected_prev = claimed_hash
            count += 1

    return True, count, f"Verified {count} audit entries."
