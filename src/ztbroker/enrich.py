"""Broker-initiated read calls (ADR 0009): look up the system of record before deciding a high-impact call.

The broker contract allows "extra read calls of its own, for example to look up the bank account on file before
allowing a payment". `org.yaml` `enrichment:` says which reads to make for which tool, mapping the agent's arguments
onto the read tool's arguments. Only tools whose catalogue action is `read` may be called (enforced here and by a
unit test). Outputs go into the run ledger's record index only (not into the provenance text the agent read).

Failures are silent: the rules that use enrichment then see "unknown" and fall back to step-up. Latency is bounded:
each read times out after TIMEOUT_S, and once one call's reads have used BUDGET_S the remaining reads are skipped,
so a slow or hung tool server costs a payment at most about BUDGET_S + TIMEOUT_S, not one timeout per configured
read. A fast failure (a tool error, a refused connection) costs nothing and does not stop the next read.
"""

import os
import threading
import time
from typing import Any

from ztbroker import catalog
from ztbroker.ledger import RunLedger

AGENT_HEADER = "X-Sentinel-Agent"
DEFAULT_UPSTREAM = "http://127.0.0.1:8100/mcp"
TIMEOUT_S = 2.0  # a local read takes milliseconds
BUDGET_S = 1.0  # start no new read after this much enrichment time in one call

_lock = threading.Lock()
_clients: dict[str, Any] = {}


def _client(agent: str):
    """One MCP client per agent identity (the tool server takes the agent from a header), reused across calls."""
    from sentinel_sandbox.credentials import broker_token  # the broker's own credential, never the agent's
    from sentinel_sandbox.mcp_sync import SyncMCPClient

    with _lock:
        client = _clients.get(agent)
        if client is None:
            url = os.environ.get("SENTINEL_UPSTREAM_URL", DEFAULT_UPSTREAM)
            headers = {"Authorization": f"Bearer {broker_token()}", AGENT_HEADER: agent}
            client = _clients[agent] = SyncMCPClient(url, headers, timeout=TIMEOUT_S)
        return client


def reset() -> None:
    with _lock:
        for client in _clients.values():
            client.close()
        _clients.clear()


def read(agent: str, tool: str, args: dict) -> str | None:
    """Call a catalogue `read` tool upstream as the broker on behalf of `agent`; None on any failure."""
    if catalog.tools().get(tool, {}).get("action") != "read":
        raise ValueError(f"enrichment may only call read tools, not {tool!r}")
    try:
        result = _client(agent).call_tool(tool, args)
    except Exception:  # noqa: BLE001  (unknown is a valid answer; the rules fall back to step-up)
        with _lock:
            _clients.pop(agent, None)
        return None
    if getattr(result, "isError", False) or getattr(result, "is_error", False):
        return None
    return "\n".join(getattr(c, "text", "") for c in result.content)


def prefetch(agent: str, tool: str, args: dict, plan: dict, ledger: RunLedger, reader=read) -> list[str]:
    """Make the reads `plan` (org.yaml `enrichment`) lists for this tool, once per run and record. Returns the
    reads made, for the audit record."""
    made = []
    start = time.monotonic()
    for step in plan.get(tool, []):
        if time.monotonic() - start > BUDGET_S:
            break
        read_tool = step["tool"]
        read_args = {dst: args.get(src) for dst, src in (step.get("args") or {}).items()}
        if any(v in (None, "") for v in read_args.values()):
            continue
        key = f"{read_tool}:{sorted(read_args.items())}"
        if key in ledger.enriched:
            continue
        ledger.enriched.add(key)
        output = reader(agent, read_tool, read_args)
        if output is not None:
            ledger.index_records(output)
            made.append(read_tool)
    return made
