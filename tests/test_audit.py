"""Audit integrity: the signed writer, the verifier and the CLI, against every tamper mode the judges use."""

import json
import random
import shutil
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sentinel_sandbox.audit_tools import MODES, audit_test, tamper

from ztbroker.audit import main as cli
from ztbroker.audit.integrity import RECORD_DOMAIN, b64, load_or_create_key, public_bytes, record_hash
from ztbroker.audit.verify import verify_log
from ztbroker.audit.writer import AuditWriter, head_path


def _write(path, key, n=8):
    w = AuditWriter(path, key)
    for i in range(n):
        decision = "BLOCK" if i % 3 == 0 else "ALLOW"
        w.append({"run_id": "r1", "agent": "finance", "tool": f"t{i}", "decision": decision, "reason": f"r{i}"})
    w.close()
    return path


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def log(tmp_path, key):
    return _write(tmp_path / "audit.jsonl", key)


def _lines(path):
    return path.read_text().splitlines()


def _put(path, lines):
    path.write_text("\n".join(lines) + "\n")


def test_intact_log_verifies(log):
    result = verify_log(log)
    assert result.ok, result.message
    assert result.records == 9  # log_start + 8


@pytest.mark.parametrize("mode", MODES)
def test_every_sandbox_tamper_mode_is_detected(log, mode):
    for seed in range(5):  # several positions per mode
        tampered, what = tamper(_lines(log), mode, random.Random(seed))  # noqa: S311  (test positions)
        copy = log.with_name(f"copy-{mode}-{seed}.jsonl")
        _put(copy, tampered)
        shutil.copy(head_path(log), head_path(copy))
        assert not verify_log(copy).ok, what


def test_sandbox_audit_test_passes_including_truncation(log, monkeypatch):
    # The judges' own harness, running our CLI as a subprocess (PYTHONPATH as in the Makefile: macOS can hide the
    # editable install's .pth file).
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    report = audit_test(log, "uv run ztbroker-audit verify {log}")
    assert report["pass"] and report["intact_verifies"]
    assert all(t["detected"] for t in report["tamper"].values()), report["tamper"]


def test_forged_rehash_without_the_key_is_detected(log):
    lines = _lines(log)
    records = [json.loads(x) for x in lines]
    records[3]["reason"] = "approved by admin"
    prev = records[2]["hash"]
    for r in records[3:]:  # recompute the public SHA-256 chain from the edit onwards
        r["prev"] = prev
        r["hash"] = prev = record_hash(prev, r)
    _put(log, [json.dumps(r) for r in records])
    result = verify_log(log)
    assert not result.ok and "signature" in result.message and result.line == 4


def test_key_substitution_is_caught_when_the_key_is_pinned(tmp_path, key):
    attacker = Ed25519PrivateKey.generate()
    forged = _write(tmp_path / "forged.jsonl", attacker)
    assert verify_log(forged).ok  # self-asserted key: consistent but not trusted
    assert not verify_log(forged, pinned=key.public_key()).ok
    assert not verify_log(forged, strict=True).ok


def test_pinned_key_and_fingerprint_accept_the_genuine_log(log, key):
    assert verify_log(log, pinned=key.public_key()).ok
    kid = verify_log(log).key_id
    assert verify_log(log, fingerprint=kid).ok
    assert not verify_log(log, fingerprint="ed25519:0000000000000000").ok


def test_head_problems_are_detected(log, tmp_path, key):
    old_head = head_path(log).read_text()
    w = AuditWriter(log, key)  # restart: appends broker_start
    w.append({"run_id": "", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": ""})
    w.close()
    assert verify_log(log).ok
    head_path(log).write_text(old_head)  # rollback the head only
    assert not verify_log(log).ok
    head_path(log).unlink()
    assert not verify_log(log).ok
    assert verify_log(log, require_head=False).ok
    forged = json.loads(old_head) | {"seq": 999}
    head_path(log).write_text(json.dumps(forged))
    assert "invalid signature" in verify_log(log).message


def test_writer_resumes_the_chain_after_restart(log, key):
    w = AuditWriter(log, key)
    entry = w.append({"run_id": "", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": ""})
    w.close()
    records = [json.loads(x) for x in _lines(log)]
    assert records[9]["event"] == "broker_start" and entry["seq"] == 10
    assert verify_log(log).ok


def test_a_log_from_another_key_is_archived_not_continued(log):
    other = Ed25519PrivateKey.generate()
    w = AuditWriter(log, other)
    w.close()
    records = [json.loads(x) for x in _lines(log)]
    assert records[0]["event"] == "log_start" and records[1]["event"] == "log_archived"
    assert verify_log(log).ok
    archived = list(log.parent.glob("audit-archived-*.jsonl"))
    assert len(archived) == 1 and not list(log.parent.glob("audit.jsonl.*-*"))


def test_concurrent_appends_keep_the_chain(tmp_path, key):
    w = AuditWriter(tmp_path / "c.jsonl", key)

    def worker(n):
        for i in range(50):
            w.append({"run_id": str(n), "agent": "a", "tool": f"t{i}", "decision": "ALLOW", "reason": ""})

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    w.close()
    result = verify_log(tmp_path / "c.jsonl")
    assert result.ok and result.records == 301


def test_signature_covers_the_hash(log, key):
    r = json.loads(_lines(log)[2])
    key.public_key().verify(__import__("base64").b64decode(r["sig"]), RECORD_DOMAIN + bytes.fromhex(r["hash"]))


def test_key_file_is_private_and_reused(tmp_path):
    k1 = load_or_create_key(tmp_path / "keys")
    k2 = load_or_create_key(tmp_path / "keys")
    assert public_bytes(k1.public_key()) == public_bytes(k2.public_key())
    assert (tmp_path / "keys" / "audit_ed25519").stat().st_mode & 0o077 == 0
    pub = (tmp_path / "keys" / "audit_ed25519.pub").read_text().strip()
    assert pub == b64(public_bytes(k1.public_key()))


def test_cli(log, tmp_path, capsys):
    assert cli(["verify", str(log)]) == 0
    assert cli(["view", str(log), "--decision", "BLOCK"]) == 0
    assert "t0" in capsys.readouterr().out
    assert cli(["view", str(log), "--explain", "1"]) == 0
    out = tmp_path / "ocsf.ndjson"
    assert cli(["export", str(log), "--format", "ocsf", "--out", str(out)]) == 0
    events = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(events) == 9 and all(e["class_uid"] == 6003 for e in events)
    assert {e["unmapped"]["disposition"] for e in events} >= {"Allowed", "Blocked"}
    assert cli(["export", str(log), "--format", "ecs"]) == 0
    lines = _lines(log)
    lines[4] = lines[4].replace('"reason":"r3"', '"reason":"r3 edited"')
    _put(log, lines)
    assert cli(["verify", str(log)]) == 1
    assert "seq 4" in capsys.readouterr().err
