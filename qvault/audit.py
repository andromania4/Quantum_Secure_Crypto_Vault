"""Tamper-evident audit log.

Every vault event (store, release, denial) is appended as one JSON line, and
each line carries the SHA-256 of the line before it. Changing or deleting an
earlier line breaks the chain from that point on. Lines cut off the end are
not detected; anchoring the latest hash somewhere else would close that gap.

The log never contains key material.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path):
        self.path = path

    def append(self, event: str, **fields) -> None:
        lines = self._lines()
        record = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            **fields,
            "prev": _hash(lines[-1]) if lines else GENESIS,
        }
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

    def records(self) -> list[dict]:
        return [json.loads(line) for line in self._lines()]

    def verify(self) -> int | None:
        """Return the first line number whose link to the line before it is broken, or None."""
        expected = GENESIS
        for number, line in enumerate(self._lines(), start=1):
            try:
                prev = json.loads(line).get("prev")
            except (ValueError, AttributeError):
                return number
            if prev != expected:
                return number
            expected = _hash(line)
        return None

    def _lines(self) -> list[str]:
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as f:
            return [line.rstrip("\n") for line in f if line.strip()]


def _hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()
