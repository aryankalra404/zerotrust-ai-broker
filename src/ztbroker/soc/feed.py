"""Tail the broker's signed audit log and verify it as it grows (docs/audit-trail.md §3, ADR 0017).

`LogFeed.poll()` reads only complete new lines, checks each one exactly as `ztbroker-audit verify` does (seq,
prev, hash, Ed25519 signature) and then checks the signed head sidecar. It also acts as a witness:

* the bytes it has already verified are re-hashed when the file changes, so an edit to an old line is caught even
  though the tail only reads new bytes; the feed then re-verifies from the start to name the first bad record;
* the highest signed head it has seen is remembered, so a log cut back to an older, genuinely signed state
  (truncation plus an old head) is reported as a rollback.

The feed is read-only: it opens the log and the head for reading and never touches the broker, its keys
(except an optional public key) or the network.
"""

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ztbroker.audit.integrity import (
    GENESIS,
    RECORD_DOMAIN,
    b64,
    head_message,
    key_id,
    load_public,
    public_bytes,
    record_hash,
    verify_sig,
)
from ztbroker.audit.writer import head_path
from ztbroker.soc.threats import map_record

ARG_PREVIEW = 240
PREFIX_RECHECK_S = 1.0
TRUST_CHANGE_KEYS = ("event", "run", "from", "to", "delta", "why")


def _clip(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= ARG_PREVIEW else value[: ARG_PREVIEW - 1] + "…"
    if isinstance(value, dict):
        return {k: _clip(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clip(v) for v in value[:20]]
    return value


def compact(record: dict[str, Any]) -> dict[str, Any]:
    """The fields the dashboard shows. Tool output is left out (only its hash is kept); long arguments are cut."""
    event = record.get("event") or "tool_call"
    out = {
        "seq": record.get("seq"),
        "ts": record.get("ts"),
        "event": event,
        "run": record.get("run_id") or "",
        "agent": record.get("agent"),
        "tool": record.get("tool"),
        "decision": record.get("decision"),
        "reason": record.get("reason", ""),
        "hash": str(record.get("hash", ""))[:16],
    }
    if event != "tool_call":
        out["policy_version"] = record.get("policy_version")
        return out
    inspection = record.get("inspection") or {}
    adaptive = record.get("adaptive_trust") or {}
    if adaptive:  # ADR 0020: the agent's trust carried across runs, and every change this call caused
        out["agent_trust"] = adaptive.get("after")
        out["trust_at"] = adaptive.get("at_decision")
        out["trust_band"] = adaptive.get("band")
        if adaptive.get("effect"):
            out["trust_effect"] = adaptive["effect"]
        if adaptive.get("changes"):
            out["trust_changes"] = [
                {k: c.get(k) for k in TRUST_CHANGE_KEYS if k in c}
                for c in adaptive["changes"][:8]
                if isinstance(c, dict)
            ]
    out |= {
        "claimed": record.get("claimed_agent"),
        "action": record.get("action"),
        "resource": record.get("resource"),
        "cls": record.get("classification"),
        "executed": record.get("executed"),
        "approved": record.get("approved"),
        "rule": record.get("rule_id"),
        "policies": record.get("policy_ids") or [],
        "signals": record.get("signals") or {},
        "risk": record.get("risk_score"),
        "trust": record.get("trust_score"),
        "score": record.get("decision_score"),
        "remediation": record.get("remediation") or "",
        "latency": record.get("latency_ms"),
        "flag": record.get("flag"),
        "findings": [
            {k: f.get(k) for k in ("field", "action", "score", "label") if k in f}
            for f in (inspection.get("findings") or [])[:10]
            if isinstance(f, dict)
        ],
        "output_modified": bool(inspection.get("modified")),
        "args": _clip(record.get("args") or {}),
        "policy_version": record.get("policy_version"),
        "taxonomy": map_record(record) if record.get("decision") != "ALLOW" else None,
    }
    return out


DETAIL_ONLY = ("args", "findings", "policies", "policy_version", "claimed", "flag", "hash")
INJECTED_SIGNAL = "run.instruction_seen"  # set on every later call of a run whose tool output carried instructions


def lite(item: dict[str, Any]) -> dict[str, Any]:
    """What the stream needs: the full item minus fields only the detail drawer shows (fetched on demand), and
    minus the explanation text of ALLOW calls. Keeps the SSE snapshot small for logs with tens of thousands of calls.
    The evidence the incident view groups runs by is kept: which output fields were sanitised, and whether the run
    had already read injected instructions."""
    out = {k: v for k, v in item.items() if k not in DETAIL_ONLY}
    if item.get("findings"):
        out["findings"] = [{k: f.get(k) for k in ("field", "action") if k in f} for f in item["findings"]]
    if item.get("event") == "tool_call" and item.get("decision") == "ALLOW":
        out.pop("reason", None)
        out.pop("remediation", None)
        signals = item.get("signals") or {}
        out["signals"] = {INJECTED_SIGNAL: True} if signals.get(INJECTED_SIGNAL) else {}
    if item.get("agent") == "unverified":
        out["claimed"] = item.get("claimed")
    return out


@dataclass
class Integrity:
    state: str = "waiting"  # waiting | verified | broken
    message: str = "waiting for the audit log"
    records: int = 0
    verified: int = 0
    bad_seq: int | None = None
    bad_line: int | None = None
    key_id: str | None = None
    key_source: str = "log_start (not pinned)"
    head_seq: int | None = None
    witness_seq: int | None = None
    checked_at: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class _Chain:
    """Incremental verifier state for one log file."""

    public: Ed25519PublicKey | None
    kid: str | None
    prev: str = GENESIS
    hashes: list[str] = field(default_factory=list)
    broken: tuple[int, int, str] | None = None  # (seq or index, line, message)


class LogFeed:
    def __init__(
        self,
        path: Path,
        pinned: Ed25519PublicKey | None = None,
        fingerprint: str | None = None,
        key_source: str = "",
        max_records: int = 50_000,
    ) -> None:
        self.path = Path(path)
        self.head_file = head_path(self.path)
        self.pinned = pinned
        self.fingerprint = fingerprint
        self.key_source = key_source or ("pinned key" if pinned else "log_start (not pinned)")
        self.max_records = max_records
        self.records: list[dict[str, Any]] = []  # full compact items, oldest first
        self.integrity = Integrity(key_source=self.key_source)
        self.generation = 0  # bumps on every reset, so clients know to drop what they hold
        self._witness: tuple[str, int, str] | None = None  # (log identity, seq, hash) of the highest head seen
        self._reset_file_state()

    # -- state -------------------------------------------------------------------------------------------------

    def _reset_file_state(self) -> None:
        kid = key_id(public_bytes(self.pinned)) if self.pinned else None
        self._chain = _Chain(self.pinned, kid)
        self._offset = 0
        self._lines = 0
        self._prefix = hashlib.sha256()
        self._stat: tuple[int, int, int] | None = None
        self._last_prefix_check = 0.0
        self._head_missing = 0
        self.records = []
        self.generation += 1
        witness = self._witness[1] if self._witness else None
        self.integrity = Integrity(key_source=self.key_source, witness_seq=witness)

    def find(self, seq: int) -> dict[str, Any] | None:
        lo, hi = 0, len(self.records)
        while lo < hi:  # records are in seq order
            mid = (lo + hi) // 2
            if (self.records[mid].get("seq") or 0) < seq:
                lo = mid + 1
            else:
                hi = mid
        return self.records[lo] if lo < len(self.records) and self.records[lo].get("seq") == seq else None

    # -- polling -----------------------------------------------------------------------------------------------

    def poll(self, now: float) -> tuple[list[dict[str, Any]], bool, bool]:
        """Read and verify what is new. Returns (new compact records, integrity changed, feed was reset)."""
        before = self.integrity.as_dict()
        before.pop("checked_at", None)
        reset = False
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            if self._offset:
                self._reset_file_state()
                reset = True
            self._set(state="waiting", message=f"waiting for {self.path}", records=0, verified=0)
            return [], self._changed(before), reset
        stat = (st.st_ino, st.st_size, st.st_mtime_ns)
        if self._stat is not None and (st.st_ino != self._stat[0] or st.st_size < self._offset):
            self._reset_file_state()  # replaced, archived or cut back: start over (the witness survives)
            reset = True
        elif self._stat is not None and stat != self._stat and now - self._last_prefix_check >= PREFIX_RECHECK_S:
            if not self._prefix_intact():
                self._reset_file_state()  # an old line changed: re-verify from the start to name it
                reset = True
        if self._stat is None:
            self._last_prefix_check = now
        head = self._read_head()  # head before log: every record the head names is already on disk
        new = self._read_new()
        self._stat = stat
        self._check_head(head)
        self.integrity.checked_at = now
        return new, self._changed(before), reset

    def _changed(self, before: dict[str, Any]) -> bool:
        after = self.integrity.as_dict()
        after.pop("checked_at", None)
        return after != before

    def _prefix_intact(self) -> bool:
        h = hashlib.sha256()
        remaining = self._offset
        with self.path.open("rb") as f:
            while remaining:
                chunk = f.read(min(remaining, 1 << 20))
                if not chunk:
                    return False
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest() == self._prefix.hexdigest()

    def recheck(self, now: float) -> None:
        """Force the prefix re-hash on the next poll (used after a long idle, and by tests)."""
        self._last_prefix_check = now - PREFIX_RECHECK_S

    def _read_head(self) -> dict[str, Any] | None:
        try:
            return json.loads(self.head_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            return {"_unreadable": True}

    def _read_new(self) -> list[dict[str, Any]]:
        with self.path.open("rb") as f:
            f.seek(self._offset)
            data = f.read()
        end = data.rfind(b"\n")
        if end < 0:
            return []
        data = data[: end + 1]
        self._offset += len(data)
        self._prefix.update(data)
        out = []
        for raw in data.split(b"\n")[:-1]:
            index = self._lines
            self._lines += 1
            self.integrity.records = self._lines
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
            except ValueError as e:
                self._verify_bad(index, f"line {index + 1}: not valid JSON ({e.msg})")
                continue
            if not isinstance(record, dict):
                self._verify_bad(index, f"line {index + 1}: not a JSON object")
                continue
            self._verify(index, record)
            item = compact(record)
            item["ok"] = self._chain.broken is None
            out.append(item)
        self.records.extend(out)
        if len(self.records) > self.max_records:
            del self.records[: len(self.records) - self.max_records]
        return out

    # -- verification (mirrors ztbroker.audit.verify.verify_log) ----------------------------------------------

    def _verify_bad(self, index: int, message: str, seq: int | None = None) -> None:
        if self._chain.broken is None:
            self._chain.broken = (index if seq is None else seq, index + 1, message)
            self._set(state="broken", message=message, bad_seq=index if seq is None else seq, bad_line=index + 1)

    def _verify(self, index: int, record: dict[str, Any]) -> None:
        chain = self._chain
        if chain.broken is not None:
            return
        seq = record.get("seq")
        where = f"seq {seq} (line {index + 1})"
        if seq != index:
            return self._verify_bad(index, f"{where}: expected seq {index}; a record was deleted, inserted or moved")
        if index == 0:
            if record.get("event") != "log_start" or "public_key" not in record:
                return self._verify_bad(0, f"{where}: the log does not start with a signed log_start record", 0)
            try:
                logged = load_public(record["public_key"])
            except ValueError:
                return self._verify_bad(0, f"{where}: log_start carries an invalid public key", 0)
            if chain.public is None:
                chain.public, chain.kid = logged, key_id(public_bytes(logged))
            elif b64(public_bytes(chain.public)) != record["public_key"]:
                return self._verify_bad(
                    0, f"{where}: log was signed with {record.get('key_id')}, not the pinned key {chain.kid}", 0
                )
            if self.fingerprint and chain.kid != self.fingerprint:
                return self._verify_bad(
                    0, f"{where}: signing key {chain.kid} does not match the expected fingerprint {self.fingerprint}"
                )
            self.integrity.key_id = chain.kid
        if record.get("prev") != chain.prev:
            return self._verify_bad(index, f"{where}: prev does not match the previous record's hash (chain broken)")
        digest = record_hash(chain.prev, record)
        if record.get("hash") != digest:
            return self._verify_bad(index, f"{where}: hash mismatch; the record's content was modified")
        if not verify_sig(chain.public, str(record.get("sig", "")), RECORD_DOMAIN + bytes.fromhex(digest)):
            return self._verify_bad(index, f"{where}: invalid signature; the record was forged or re-hashed")
        chain.prev = digest
        chain.hashes.append(digest)
        self.integrity.verified = len(chain.hashes)

    def _check_head(self, head: dict[str, Any] | None) -> None:
        chain = self._chain
        n = len(chain.hashes)
        if chain.broken is not None or n == 0:
            if chain.broken is None:
                self._set(state="waiting", message="log is empty")
            return
        name = self.head_file.name
        if head is None:
            self._head_missing += 1  # the writer replaces the head right after each append: allow one poll
            if self._head_missing >= 2:
                self._set(state="broken", message=f"head file {name} missing: truncation cannot be ruled out")
            return
        self._head_missing = 0
        try:
            head_seq, head_digest = int(head["seq"]), str(head["hash"])
        except (KeyError, TypeError, ValueError):
            self._set(state="broken", message=f"head file {name} is unreadable")
            return
        if not verify_sig(chain.public, str(head.get("sig", "")), head_message(head_seq, head_digest)):
            self._set(state="broken", message=f"head file {name}: invalid signature (replaced or forged head)")
            return
        if head_seq > n - 1:
            self._set(
                state="broken",
                message=f"truncated: the signed head names seq {head_seq} but the log ends at seq {n - 1}",
                bad_seq=n,
            )
            return
        if chain.hashes[head_seq] != head_digest:
            self._set(state="broken", message=f"head names seq {head_seq} with a different hash than the log's record")
            return
        identity = chain.hashes[0]
        if self._witness and self._witness[0] == identity:
            w_seq, w_hash = self._witness[1], self._witness[2]
            if w_seq > n - 1:
                self._set(
                    state="broken",
                    message=f"rollback: this dashboard witnessed a signed head at seq {w_seq}, "
                    f"but the log now ends at seq {n - 1}",
                    bad_seq=n,
                )
                return
            if chain.hashes[w_seq] != w_hash:
                self._set(state="broken", message=f"seq {w_seq} differs from the signed head witnessed earlier")
                return
        if not self._witness or self._witness[0] != identity or head_seq >= self._witness[1]:
            self._witness = (identity, head_seq, head_digest)
        self._set(
            state="verified",
            message=f"{n} records: chain, signatures and signed head valid",
            head_seq=head_seq,
            witness_seq=self._witness[1],
            bad_seq=None,
            bad_line=None,
        )

    def _set(self, **fields: Any) -> None:
        for k, v in fields.items():
            setattr(self.integrity, k, v)
        self.integrity.key_id = self._chain.kid or self.integrity.key_id
