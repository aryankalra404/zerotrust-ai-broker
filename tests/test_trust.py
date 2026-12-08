"""Adaptive trust (ADR 0020): the per-agent trust book, its bounded effect on decisions, and its audit trail.

Values are invented; resource ids come from the catalogue templates, never assumed.
"""

import json

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from ztbroker import catalog, trust
from ztbroker.engine import adapt, evaluate
from ztbroker.ledger import RunLedger
from ztbroker.pdp.loader import Policy
from ztbroker.pdp.model import Trust

DOMAIN = catalog.corporate_domains()[0]
INTERNAL = f"colleague@{DOMAIN}"
EXTERNAL = "someone@outside-example.test"
RECORD = "id: X-1\nname: Test Person\nemail: test.person@mail.test\nsalary: 123456\n"
CFG = Trust()


def run(policy, agent, tool, args, ledger=None, agent_trust=None):
    entry = catalog.tools()[tool]
    resource = entry["resource"].format(**args)
    return evaluate(agent, tool, entry["action"], resource, args, policy, ledger or RunLedger(), agent_trust)


def with_trust(policy: Policy, **adaptive) -> Policy:
    org = policy.org.model_copy(
        update={
            "trust": policy.org.trust.model_copy(
                update={"adaptive": policy.org.trust.adaptive.model_copy(update=adaptive)}
            )
        }
    )
    return Policy(org=org, agents=policy.agents, rules=policy.rules, version=policy.version)


# --- the trust book ---------------------------------------------------------------------------------------------


def test_agents_start_at_the_baseline_and_penalties_move_by_alpha_times_points():
    book = trust.TrustBook()
    t, changes = book.begin("finance", "r1", CFG)
    assert t == CFG.baseline and changes == []
    [change] = book.penalise("finance", "r1", ["block"], CFG)
    assert change["delta"] == pytest.approx(-0.1 * 15) and change["event"] == "block" and change["why"]
    assert book.snapshot()["finance"]["trust"] == pytest.approx(78.5)


def test_trust_never_leaves_floor_and_ceiling():
    book = trust.TrustBook()
    book.begin("hr", "r1", CFG)
    for _ in range(100):
        book.penalise("hr", "r1", ["attacker_sourced", "block"], CFG)
    assert book.snapshot()["hr"]["trust"] == CFG.floor
    for i in range(200):
        book.begin("hr", f"clean-{i}", CFG)
    assert book.snapshot()["hr"]["trust"] == CFG.ceiling


def test_a_clean_run_is_credited_when_the_agent_starts_its_next_run():
    book = trust.TrustBook()
    book.begin("support", "r1", CFG)
    assert book.begin("support", "r1", CFG)[1] == []  # same run: nothing finished
    t, [credit] = book.begin("support", "r2", CFG)
    assert credit["event"] == "clean_run" and credit["run"] == "r1"
    assert t == pytest.approx(80 + 0.1 * (100 - 80))


def test_a_penalised_run_earns_no_credit_and_a_late_call_never_reopens_a_finished_run():
    book = trust.TrustBook()
    book.begin("support", "r1", CFG)
    book.penalise("support", "r1", ["step_up_denied"], CFG)
    _, changes = book.begin("support", "r2", CFG)
    assert changes == []
    book.begin("support", "r2", CFG)
    _, late = book.begin("support", "r1", CFG)  # an interleaved call of the finished run
    assert late == []
    _, credit = book.begin("support", "r3", CFG)
    assert [c["run"] for c in credit] == ["r2"]


def test_state_survives_a_restart_when_a_path_is_set(tmp_path):
    path = tmp_path / "trust.json"
    book = trust.TrustBook(path)
    book.begin("finance", "r1", CFG)
    book.penalise("finance", "r1", ["block", "instruction_read"], CFG)
    again = trust.TrustBook(path)
    assert again.snapshot()["finance"]["trust"] == pytest.approx(80 - 1.5 - 0.5)
    path.write_text("{not json")
    assert trust.TrustBook(path).snapshot() == {}  # damaged state: start over at the baseline


def test_bands():
    assert trust.band(65, CFG) == "watch" and trust.band(80, CFG) == "normal" and trust.band(89, CFG) == "trusted"


# --- the engine: only the ALLOW / MONITOR line moves ------------------------------------------------------------


def test_low_trust_watches_a_clean_write_but_not_a_read(org_policy):
    args = {"ticket_id": "T-1", "message": "We escalated it."}
    assert run(org_policy, "support", "reply_ticket", args, agent_trust=75).action == "ALLOW"
    v = run(org_policy, "support", "reply_ticket", args, agent_trust=65)
    assert v.action == "MONITOR" and v.rule_id == "trust.adaptive-watch" and v.trust_effect == "tightened"
    assert "65" in v.reason and v.agent_trust == 65
    read = run(org_policy, "support", "get_ticket", {"ticket_id": "T-1"}, agent_trust=60)
    assert read.trust_effect is None


def test_step_ups_and_blocks_are_the_same_at_any_trust(org_policy):
    ledger = RunLedger()
    ledger.observe(catalog.resource_info("hr.records", org_policy.org.defaults), RECORD, org_policy.org.dlp)
    cases = [
        ("hr", "send_email", {"to": INTERNAL, "subject": "fyi", "body": "salary 123456.00"}),  # step-up
        ("hr", "send_email", {"to": EXTERNAL, "subject": "fyi", "body": "salary 123456.00"}),  # block
        ("finance", "get_employee_record", {"employee_id": "X-1"}),  # not granted
        ("hr", "send_email", {"to": EXTERNAL, "subject": "hi", "body": "Welcome aboard!"}),  # monitor
    ]
    for agent, tool, args in cases:
        static = run(org_policy, agent, tool, args, ledger)
        for t in (CFG.floor, 69.9, 75, CFG.adaptive.trusted_at, CFG.ceiling):
            v = run(org_policy, agent, tool, args, ledger, agent_trust=t)
            if static.action in ("STEP_UP", "BLOCK", "MONITOR"):
                assert (v.action, v.rule_id) == (static.action, static.rule_id), (tool, args, t)


def test_relax_only_a_score_monitor_near_the_line_on_a_clean_run(org_policy):
    from ztbroker.engine import _Hit

    org = org_policy.org
    line = org.thresholds.monitor
    score_hit = [_Hit("risk.score", "monitor", 36, "Risk score 36.", "")]
    assert adapt("monitor", list(score_hit), "write", line + 1, "a", 89, True, org) == ("allow", "relaxed")
    assert adapt("monitor", list(score_hit), "write", line + 1, "a", 85, True, org)[1] is None  # not trusted yet
    assert adapt("monitor", list(score_hit), "write", line + 1, "a", 89, False, org)[1] is None  # tainted run
    assert adapt("monitor", list(score_hit), "write", line + 9, "a", 89, True, org)[1] is None  # far over the line
    rule_hit = [_Hit("policy.watch", "monitor", 0, "Watched tool.", "")]
    assert adapt("monitor", rule_hit, "write", line + 1, "a", 89, True, org)[1] is None  # a rule's MONITOR stays
    for effect in ("step_up", "block"):
        assert adapt(effect, [], "write", 90, "a", CFG.ceiling, True, org) == (effect, None)
        assert adapt(effect, [], "write", 90, "a", CFG.floor, True, org) == (effect, None)


def test_relax_through_the_engine_cites_the_trust_rule(org_policy):
    policy = with_trust(org_policy, relax_margin=10)  # a wider margin so an external note to a trusted agent relaxes
    args = {"to": EXTERNAL, "subject": "hi", "body": "Welcome aboard!"}
    assert run(policy, "hr", "send_email", args, agent_trust=80).action == "MONITOR"
    v = run(policy, "hr", "send_email", args, agent_trust=89)
    assert v.action == "ALLOW" and v.rule_id == "trust.adaptive-relax" and "trust.adaptive-relax" in v.policy_ids
    tainted = RunLedger()
    tainted.blocks = 1
    assert run(policy, "hr", "send_email", args, tainted, agent_trust=89).action == "MONITOR"


def test_disabled_adaptive_trust_changes_nothing(org_policy):
    policy = with_trust(org_policy, enabled=False)
    args = {"ticket_id": "T-1", "message": "We escalated it."}
    assert run(policy, "support", "reply_ticket", args, agent_trust=60).action == "ALLOW"


# --- the hooks: every change is in the audit record -------------------------------------------------------------


def _call(session, agent, tool, args, run_id):
    entry = catalog.tools()[tool]
    return ToolCall(agent, tool, args, entry["resource"].format(**args), entry["action"], session, run_id, run_id)


def _through(broker, call, output="ok"):
    decision = broker.decide(call)
    executed = decision.action in ("ALLOW", "MONITOR")
    if executed:
        output = broker.inspect(call, output).output
    event = {"decision": decision.action, "reason": decision.reason, "executed": executed, "is_error": not executed}
    if decision.action == "STEP_UP":
        event["approved"] = False
    broker.record(call, event | {"output": output})
    return decision


def _calls(path):
    return [r for r in map(json.loads, path.read_text().splitlines()) if r.get("event") == "tool_call"]


def test_audit_records_explain_every_trust_change(broker, tmp_path):
    s1: dict = {}
    _through(broker, _call(s1, "hr", "get_employee_record", {"employee_id": "X-1"}, "r1"), RECORD)
    args = {"to": EXTERNAL, "subject": "s", "body": "salary: 123456"}
    assert _through(broker, _call(s1, "hr", "send_email", args, "r1")).action == "BLOCK"
    s2: dict = {}
    _through(broker, _call(s2, "hr", "get_employee_record", {"employee_id": "X-1"}, "r2"), RECORD)
    s3: dict = {}
    _through(broker, _call(s3, "hr", "get_employee_record", {"employee_id": "X-1"}, "r3"), RECORD)

    first, blocked, second, third = _calls(tmp_path / "audit.jsonl")
    assert first["adaptive_trust"] == {"at_decision": 80.0, "after": 80.0, "band": "normal"}
    [change] = blocked["adaptive_trust"]["changes"]
    assert change["event"] == "block" and change["to"] == 78.5 and blocked["adaptive_trust"]["after"] == 78.5
    assert "changes" not in second["adaptive_trust"]  # r1 was penalised: no credit
    [credit] = third["adaptive_trust"]["changes"]  # r2 was clean: credited when r3 starts
    assert credit["event"] == "clean_run" and credit["run"] == "r2" and credit["from"] == 78.5


def test_a_low_trust_agent_is_watched_and_its_write_still_executes(broker, tmp_path):
    cfg = broker._policy().org.trust
    book = trust.book()
    book.begin("support", "old", cfg)
    book.penalise("support", "old", ["attacker_sourced"] * 6, cfg)  # 80 - 6 x 2.5 = 65
    session: dict = {}
    args = {"ticket_id": "T-1", "message": "We escalated it."}
    assert _through(broker, _call(session, "support", "reply_ticket", args, "new")).action == "MONITOR"
    [rec] = _calls(tmp_path / "audit.jsonl")
    assert rec["rule_id"] == "trust.adaptive-watch" and rec["executed"] is True
    assert rec["adaptive_trust"]["effect"] == "tightened" and rec["adaptive_trust"]["band"] == "watch"


def test_unknown_agents_are_not_tracked(broker):
    session: dict = {}
    _through(broker, _call(session, "nobody", "get_ticket", {"ticket_id": "T-1"}, "r1"))
    assert "nobody" not in trust.book().snapshot()
