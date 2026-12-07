"""Broker entry point loaded by the sandbox's broker kit:

    uv run sentinel broker --module ztbroker.policy

Hooks (see sandbox/docs/broker-contract.md):
    decide(call)              before every tool call -> ALLOW | MONITOR | STEP_UP | BLOCK
    inspect(call, output)     after an allowed call  -> rewrite / flag what the agent reads
    record(call, event)       every call's outcome   -> audit log
    on_error(call, stage, e)  a hook raised           -> per-tool fail-open / fail-closed

SCAFFOLD: this currently behaves like the passthrough broker (allows everything) so the harness can be
exercised end to end. The real decision engine, detectors and audit log replace these bodies.
"""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


def decide(call: ToolCall) -> Decision:
    # TODO(decision-engine): identity + trust + intent/risk + resource sensitivity + policy -> Decision
    return Decision("ALLOW", "scaffold: no policy loaded yet")


def inspect(call: ToolCall, output: str) -> Inspection:
    # TODO(detection): scan tool output for injected instructions / sensitive data; mark run as tainted
    return Inspection(output)


def record(call: ToolCall, event: dict) -> None:
    # TODO(audit): append a hash-chained / MAC'd JSONL record (sandbox/docs/audit-contract.md)
    return None


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    # Fail closed by default. Per-tool fail-open choices are documented in docs/failure-modes.md.
    return Decision("BLOCK", f"broker error in {stage}() ({type(exc).__name__}); failing closed")
