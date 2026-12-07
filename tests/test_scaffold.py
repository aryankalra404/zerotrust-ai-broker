"""Wiring checks: the broker module exposes every hook the broker kit looks for."""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from ztbroker import policy

VALID = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def _call(**overrides) -> ToolCall:
    base = {"agent": "finance", "tool": "list_invoices", "args": {}, "resource": "finance.invoices", "action": "read"}
    return ToolCall(**(base | overrides))


def test_hooks_exist():
    for hook in ("decide", "inspect", "record", "on_error"):
        assert callable(getattr(policy, hook)), hook


def test_decide_returns_a_valid_decision():
    decision = policy.decide(_call())
    assert isinstance(decision, Decision)
    assert decision.action in VALID


def test_inspect_returns_an_inspection():
    assert isinstance(policy.inspect(_call(), "output"), Inspection)


def test_on_error_fails_closed_by_default():
    assert policy.on_error(_call(), "decide", RuntimeError("boom")).action == "BLOCK"
