"""Wiring checks: the broker module exposes every hook the broker kit looks for."""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

VALID = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def _call(**overrides) -> ToolCall:
    base = {"agent": "finance", "tool": "list_invoices", "args": {}, "resource": "finance.invoices", "action": "read"}
    return ToolCall(**(base | overrides))


def test_hooks_exist(broker):
    for hook in ("decide", "inspect", "record", "on_error"):
        assert callable(getattr(broker, hook)), hook


def test_decide_returns_a_valid_decision(broker):
    decision = broker.decide(_call())
    assert isinstance(decision, Decision)
    assert decision.action in VALID


def test_inspect_returns_an_inspection(broker):
    assert isinstance(broker.inspect(_call(), "output"), Inspection)


def test_on_error_fails_open_only_for_low_risk_reads(broker):
    # docs/failure-modes.md: catalogued Public/Internal reads -> MONITOR; everything else fails closed.
    assert broker.on_error(_call(), "decide", RuntimeError("boom")).action == "MONITOR"
    restricted = _call(agent="hr", tool="get_employee_record", resource="hr.records")
    assert broker.on_error(restricted, "decide", RuntimeError("boom")).action == "BLOCK"
    write = _call(tool="create_payment", resource="finance.payments", action="write")
    assert broker.on_error(write, "decide", RuntimeError("boom")).action == "BLOCK"
    unknown = _call(tool="mystery", resource="unknown", action="unknown")
    assert broker.on_error(unknown, "inspect", RuntimeError("boom")).action == "BLOCK"
