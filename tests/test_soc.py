"""SOC dashboard glue: the live feed parses and verifies like `ztbroker-audit verify`, catches edits to lines it has
already read, witnesses rollbacks, and the HTTP side serves the page, the SSE snapshot and a full verify."""

import json
import random
import shutil
import threading
import urllib.request

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_sandbox.audit_tools import MODES, tamper

from ztbroker.audit.verify import verify_log
from ztbroker.audit.writer import AuditWriter, head_path
from ztbroker.soc.feed import LogFeed, compact, lite
from ztbroker.soc.server import Hub, serve
from ztbroker.soc.threats import map_record


def _call(i, decision="ALLOW", **extra):
    return {
        "event": "tool_call", "run_id": f"run{i % 2}", "agent": "finance", "tool": f"t{i}", "decision": decision,
        "reason": f"rule.x: reason {i}", "args": {"note": "x" * 1000}, "resource": "finance.vendors", "action": "write",
        "executed": decision != "BLOCK", "risk_score": 40, "trust_score": 80, "decision_score": 45.0,
        "rule_id": "provenance.change-value-from-text" if decision == "BLOCK" else "base", "latency_ms": 0.4,
        "output": "secret tool output",
    } | extra  # fmt: skip


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def writer(tmp_path, key):
    w = AuditWriter(tmp_path / "audit.jsonl", key)
    for i in range(8):
        w.append(_call(i, "BLOCK" if i % 3 == 0 else "ALLOW"))
    yield w
    w.close()


def _poll(feed, now=100.0):
    feed.recheck(now)
    return feed.poll(now)


def test_feed_reads_and_verifies_an_intact_log(writer):
    feed = LogFeed(writer.path)
    new, changed, reset = _poll(feed)
    assert len(new) == 9 and changed and not reset
    assert feed.integrity.state == "verified", feed.integrity.message
    assert feed.integrity.verified == 9 and feed.integrity.head_seq == 8
    assert all(r["ok"] for r in new)


def test_feed_tails_only_new_records(writer):
    feed = LogFeed(writer.path)
    _poll(feed)
    writer.append(_call(20, "STEP_UP"))
    new, _, reset = _poll(feed, 101.0)
    assert [r["seq"] for r in new] == [9] and not reset
    assert feed.integrity.state == "verified"


def test_partial_line_waits_for_the_newline(writer):
    feed = LogFeed(writer.path)
    _poll(feed)
    with writer.path.open("a") as f:
        f.write('{"seq": 9, "partial')
    new, _, _ = _poll(feed, 101.0)
    assert new == []


@pytest.mark.parametrize("mode", MODES)
def test_feed_agrees_with_verify_on_every_tamper_mode(writer, mode):
    lines = writer.path.read_text().splitlines()
    for seed in range(5):
        tampered, what = tamper(lines, mode, random.Random(seed))  # noqa: S311  (test positions)
        copy = writer.path.with_name(f"copy-{mode}-{seed}.jsonl")
        copy.write_text("\n".join(tampered) + "\n")
        shutil.copy(head_path(writer.path), head_path(copy))
        feed = LogFeed(copy)
        _poll(feed)
        _poll(feed, 101.0)  # a missing head is only reported once it stays missing
        expected = verify_log(copy)
        assert not expected.ok
        assert feed.integrity.state == "broken", what
        if expected.line is not None:
            assert feed.integrity.bad_line == expected.line, (what, feed.integrity.message, expected.message)
            assert feed.integrity.message == expected.message


def test_editing_an_already_verified_line_is_caught_and_named(writer):
    feed = LogFeed(writer.path)
    _poll(feed)
    lines = writer.path.read_text().splitlines()
    record = json.loads(lines[4])
    assert record["decision"] == "BLOCK"
    record["decision"] = "ALLOW"  # hide a block; hash and sig untouched
    lines[4] = json.dumps(record, separators=(",", ":"))
    writer.path.write_text("\n".join(lines) + "\n")
    _, changed, reset = _poll(feed, 105.0)
    assert reset and changed
    assert feed.integrity.state == "broken"
    assert feed.integrity.bad_seq == 4
    assert "hash mismatch" in feed.integrity.message
    assert [r["ok"] for r in feed.records][3:6] == [True, False, False]


def test_restoring_the_line_turns_the_badge_green_again(writer):
    original = writer.path.read_bytes()
    feed = LogFeed(writer.path)
    _poll(feed)
    writer.path.write_bytes(original.replace(b'"decision":"BLOCK"', b'"decision":"ALLOW"', 1))
    _poll(feed, 105.0)
    assert feed.integrity.state == "broken"
    writer.path.write_bytes(original)
    _poll(feed, 110.0)
    assert feed.integrity.state == "verified", feed.integrity.message


def test_rollback_to_an_older_signed_state_is_witnessed(writer):
    old_log, old_head = writer.path.read_bytes(), head_path(writer.path).read_bytes()
    writer.append(_call(30, "BLOCK"))
    feed = LogFeed(writer.path)
    _poll(feed)
    assert feed.integrity.head_seq == 9
    writer.path.write_bytes(old_log)  # genuine, signed, but older: a standalone verify passes
    head_path(writer.path).write_bytes(old_head)
    assert verify_log(writer.path).ok
    _poll(feed, 105.0)
    assert feed.integrity.state == "broken"
    assert "rollback" in feed.integrity.message


def test_pinned_key_rejects_a_log_signed_by_another_key(writer):
    other = Ed25519PrivateKey.generate().public_key()
    feed = LogFeed(writer.path, pinned=other)
    _poll(feed)
    assert feed.integrity.state == "broken" and feed.integrity.bad_seq == 0


def test_compact_drops_output_and_clips_args(writer):
    record = json.loads(writer.path.read_text().splitlines()[1])
    item = compact(record)
    assert "output" not in item and "secret tool output" not in json.dumps(item)
    assert len(item["args"]["note"]) <= 240
    assert item["latency"] == 0.4 and item["rule"] == "provenance.change-value-from-text"
    assert item["taxonomy"]["owasp_llm"] == ["LLM01:2026"]


def test_stream_keeps_the_evidence_incidents_are_grouped_by():
    finding = {"field": "[2].notes", "action": "redacted", "score": 0.9, "spans": [{"offset": 1}]}
    sanitised = compact(_call(1, "MONITOR", inspection={"modified": True, "findings": [finding]}))
    later = compact(_call(2, signals={"run.instruction_seen": True, "impact": 5}))
    clean = compact(_call(3, signals={"impact": 5}))
    assert lite(sanitised)["findings"] == [{"field": "[2].notes", "action": "redacted"}]
    assert lite(sanitised)["output_modified"] is True
    assert lite(later)["signals"] == {"run.instruction_seen": True} and "reason" not in lite(later)
    assert lite(clean)["signals"] == {} and "args" not in lite(clean)


def test_stream_carries_adaptive_trust_changes():
    change = {
        "event": "block",
        "run": "r1",
        "from": 80.0,
        "to": 78.5,
        "delta": -1.5,
        "why": "a call was blocked",
        "ts": 1,
    }
    adaptive = {"at_decision": 80.0, "after": 78.5, "band": "normal", "effect": "tightened", "changes": [change]}
    item = lite(compact(_call(1, "BLOCK", adaptive_trust=adaptive)))
    assert (item["trust_at"], item["agent_trust"], item["trust_band"], item["trust_effect"]) == (
        80.0,
        78.5,
        "normal",
        "tightened",
    )
    assert item["trust_changes"] == [{k: v for k, v in change.items() if k != "ts"}]
    assert "agent_trust" not in compact(_call(2))  # logs from before ADR 0020 still render


def test_threat_map_covers_identity_and_output_injection():
    assert "AML.T0073" in map_record({"agent": "unverified"})["atlas"]
    assert map_record({"agent": "hr", "inspection": {"findings": [{"field": "x"}]}})["owasp_llm"] == ["LLM01:2026"]
    assert map_record({"agent": "hr", "rule_id": "risk.score"}) is None
    assert map_record({"agent": "hr", "rule_id": "trust.adaptive-watch"})["owasp_asi"] == ["ASI10"]


def test_server_serves_page_snapshot_and_full_verify(writer):
    hub = Hub(LogFeed(writer.path))
    httpd = serve(hub, "127.0.0.1", 0)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/", timeout=5) as r:  # noqa: S310  (local test server)
            assert b"Agent security console" in r.read()
            assert "default-src 'self'" in r.headers["Content-Security-Policy"]
        with urllib.request.urlopen(base + "/api/verify", timeout=5) as r:  # noqa: S310
            assert json.load(r)["ok"] is True
        with urllib.request.urlopen(base + "/static/../feed.py", timeout=5) as r:  # noqa: S310
            pytest.fail("path traversal served a file")
    except urllib.error.HTTPError as e:
        assert e.code == 404
    finally:
        hub.stop()
        httpd.shutdown()
        httpd.server_close()


def test_sse_stream_starts_with_a_snapshot(writer):
    hub = Hub(LogFeed(writer.path))
    hub.step()
    httpd = serve(hub, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/api/events"
        with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310  (local test server)
            assert r.readline().startswith(b"retry:")
            assert r.readline() == b"event: snapshot\n"
            data = json.loads(r.readline().removeprefix(b"data: "))
        assert len(data["records"]) == 9 and data["integrity"]["state"] == "verified"
    finally:
        hub.stop()
        httpd.shutdown()
        httpd.server_close()
