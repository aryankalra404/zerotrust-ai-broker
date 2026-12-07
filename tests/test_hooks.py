"""The broker-kit hooks end to end: decide -> inspect -> record, and the audit records they write."""

import json

from sentinel_sandbox.broker_kit import ToolCall

from ztbroker import catalog
from ztbroker.audit.writer import AuditWriter

REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")


def _call(session, agent, tool, args, run_id="run-1"):
    entry = catalog.tools()[tool]
    return ToolCall(agent, tool, args, entry["resource"].format(**args), entry["action"], session, run_id, run_id)


def _records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def _through(broker, call, output="ok"):
    """What the broker kit does with one call (approver always denies)."""
    decision = broker.decide(call)
    executed = decision.action in ("ALLOW", "MONITOR")
    if executed:
        output = broker.inspect(call, output).output
    event = {"decision": decision.action, "reason": decision.reason, "executed": executed, "is_error": not executed}
    if decision.action == "STEP_UP":
        event["approved"] = False
    broker.record(call, event | {"output": output})
    return decision


def test_a_run_is_logged_with_required_fields(broker, tmp_path):
    session: dict = {}
    record = "id: X-1\nname: Test Person\nsalary: 123456\n"
    first = _through(broker, _call(session, "hr", "get_employee_record", {"employee_id": "X-1"}), record)
    args = {"to": "someone@outside-example.test", "subject": "s", "body": "salary: 123456"}
    second = _through(broker, _call(session, "hr", "send_email", args))
    assert (first.action, second.action) == ("ALLOW", "BLOCK")
    assert session["ztb_ledger"].blocks == 1

    records = _records(tmp_path / "audit.jsonl")
    assert [r["seq"] for r in records] == list(range(len(records)))
    assert records[0]["tool"] == "__broker__.policy_reload"
    for r in records:
        assert all(k in r for k in REQUIRED), r
    blocked = records[-1]
    assert blocked["decision"] == "BLOCK" and blocked["rule_id"] == "dataflow.restricted-internal-only"
    assert blocked["executed"] is False and blocked["policy_version"] and blocked["signals"]["dest.class"] == "external"
    assert blocked["run_id"] == "run-1"


def test_unverified_calls_are_logged(broker, tmp_path):
    call = ToolCall("unverified", "list_invoices", {}, "finance.invoices", "read", {}, "", "")
    broker.record(
        call,
        {
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "executed": False,
            "is_error": True,
            "output": "Blocked",
            "claimed_agent": "finance",
        },
    )
    (r,) = _records(tmp_path / "audit.jsonl")
    assert r["agent"] == "unverified" and r["claimed_agent"] == "finance" and r["decision"] == "BLOCK"


def test_writer_continues_the_sequence_after_restart(tmp_path):
    path = tmp_path / "a.jsonl"
    w = AuditWriter(path)
    for _ in range(3):
        w.append({"run_id": "", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": ""})
    w.close()
    w2 = AuditWriter(path)
    assert w2.append({"run_id": "", "agent": "a", "tool": "t", "decision": "ALLOW", "reason": ""})["seq"] == 3
    w2.close()
