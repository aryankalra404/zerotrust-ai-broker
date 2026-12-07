"""Append-only, signed, hash-chained JSONL audit writer (sandbox/docs/audit-contract.md, docs/audit-trail.md).

Every record carries `prev` (the previous record's hash), its own `hash` and an Ed25519 `sig`. After each append
the signed head sidecar (`<log>.head`) is replaced atomically, so removing records from the end is detectable.
Seq 0 is a `log_start` record holding the public key; each later broker start appends `broker_start`.

A log that this key cannot continue (another key, or an unsigned older log) is moved aside, never appended to:
mixing keys would make the whole file unverifiable.

`record()` runs on the broker kit's event loop, so an append is one buffered write plus a small head rename under
a lock (decide() and inspect() run in worker threads and may log system events concurrently).
"""

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ztbroker import __version__
from ztbroker.audit.integrity import (
    GENESIS,
    RECORD_DOMAIN,
    b64,
    head_message,
    key_id,
    public_bytes,
    record_hash,
)

OUTPUT_PREVIEW = 2000
SYSTEM_AGENT = "ztbroker"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def head_path(log: Path) -> Path:
    return log.with_name(log.name + ".head")


def _first_line(path: Path) -> dict | None:
    with path.open("rb") as f:
        line = f.readline()
    try:
        return json.loads(line)
    except ValueError:
        return None


def _last_line(path: Path) -> dict | None:
    with path.open("rb") as f:
        f.seek(0, 2)
        end = f.tell()
        block = min(end, 1 << 16)
        while True:
            f.seek(end - block)
            lines = [ln for ln in f.read(block).splitlines() if ln.strip()]
            if len(lines) >= 2 or block == end:
                break
            block = min(end, block * 2)
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except ValueError:
        return None


class AuditWriter:
    def __init__(self, path: Path, key: Ed25519PrivateKey) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = key
        self._public = b64(public_bytes(key.public_key()))
        self.key_id = key_id(public_bytes(key.public_key()))
        self._lock = threading.Lock()
        archived = None
        resume = self._resumable()
        if resume is None and self.path.exists() and self.path.stat().st_size > 0:
            archived = self._archive()
        if resume is None:
            self._seq, self._prev = 0, GENESIS
        else:
            self._seq, self._prev = resume
        self._file = self.path.open("a", encoding="utf-8")
        if resume is None:
            fields = {"public_key": self._public, "key_id": self.key_id, "broker_version": __version__}
            self.system_event("log_start", f"audit log started; signing key {self.key_id}", **fields)
            if archived:
                self.system_event("log_archived", f"previous log could not be continued; moved to {archived}")
        else:
            self.system_event("broker_start", f"broker started; signing key {self.key_id}", key_id=self.key_id)
        print(f"ztbroker audit log {self.path} signing key {self.key_id}", flush=True)

    def _resumable(self) -> tuple[int, str] | None:
        """(next seq, last hash) if this log was started with our key and ends in a complete signed record."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return None
        first, last = _first_line(self.path), _last_line(self.path)
        if not first or not last or first.get("event") != "log_start" or first.get("public_key") != self._public:
            return None
        if not isinstance(last.get("seq"), int) or not isinstance(last.get("hash"), str):
            return None
        return last["seq"] + 1, last["hash"]

    def _archive(self) -> str:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        target = self.path.with_name(f"{self.path.stem}-archived-{stamp}{self.path.suffix}")
        os.replace(self.path, target)
        head = head_path(self.path)
        if head.exists():
            os.replace(head, target.with_name(target.name + "-head"))
        return target.name

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            entry = {"seq": self._seq, "ts": _now(), **record, "prev": self._prev}
            # Normalise to plain JSON first so the hash covers exactly what a verifier will parse.
            entry = json.loads(json.dumps(entry, ensure_ascii=False, default=str))
            digest = record_hash(self._prev, entry)
            entry["hash"] = digest
            entry["sig"] = b64(self._key.sign(RECORD_DOMAIN + bytes.fromhex(digest)))
            self._file.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
            self._file.flush()
            self._write_head(entry["seq"], digest, entry["ts"])
            self._seq, self._prev = self._seq + 1, digest
            return entry

    def _write_head(self, seq: int, digest: str, ts: str) -> None:
        head = {
            "seq": seq,
            "hash": digest,
            "count": seq + 1,
            "ts": ts,
            "key_id": self.key_id,
            "public_key": self._public,
            "sig": b64(self._key.sign(head_message(seq, digest))),
        }
        path = head_path(self.path)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(head, separators=(",", ":")) + "\n", encoding="utf-8")
        os.replace(tmp, path)  # atomic: a reader sees the old head or the new one, never half of either

    def system_event(self, event: str, reason: str, **fields: Any) -> dict[str, Any]:
        """Broker events carry the same required fields as tool calls, so every record verifies alike."""
        base = {"run_id": "", "agent": SYSTEM_AGENT, "tool": f"__broker__.{event}", "decision": "ALLOW"}
        return self.append(base | {"reason": reason, "event": event, **fields})

    def close(self) -> None:
        with self._lock:
            if not self._file.closed:
                self._file.flush()
                os.fsync(self._file.fileno())
                self._file.close()


def output_fields(output: Any) -> dict[str, Any]:
    text = "" if output is None else str(output)
    return {
        "output": text[:OUTPUT_PREVIEW],
        "output_truncated": len(text) > OUTPUT_PREVIEW,
        "output_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
    }
