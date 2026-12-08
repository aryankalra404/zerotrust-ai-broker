"""Adaptive Trust (ADR 0020): a per-agent trust score carried across runs.

Each agent the policy knows starts at the org baseline and stays within [floor, ceiling]. It moves with what the
broker observes, never with anything the agent says:

- **penalties**, applied at once as alpha x points: a BLOCK, a denied step-up, an attempt whose argument came from a
  flagged instruction span (attacker-sourced), and the first read of injected instructions in a run (exposure);
- **credit** when a run finishes with none of those: trust moves alpha of the way to 100. A run counts as finished
  when the same agent starts another run (the broker never sees a run end).

The engine reads the agent's trust and may only move a decision across the ALLOW / MONITOR line (both execute):
below `watch_below` a clean write or egress is MONITORed; at or above `trusted_at` a MONITOR set only by the risk
score, just over the line, on a clean run, is ALLOWed. It never adds a step-up or a block and never removes one, so
cross-run history cannot make a legitimate task fail (broker contract, section 2).

Every change is returned as an explained event that the hooks write into the audit record of the call that caused
it, so the dashboard can draw each agent's trust over time from the log alone. State is in memory; set
ZTB_TRUST_STATE to a file path to keep it across restarts.
"""

import json
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ztbroker.pdp.model import Trust

HISTORY = 20  # recent changes kept per agent in the state file
FINISHED_RUNS = 512  # run ids remembered as finished, so a late call of an old run never earns credit twice

WHY = {
    "block": "a call was blocked",
    "step_up_denied": "a step-up was denied by the approver",
    "attacker_sourced": "an argument came from a flagged instruction span",
    "instruction_read": "the run read injected instructions",
    "clean_run": "previous run finished with no block, denied step-up or injected-instruction read",
}


def band(trust: float, cfg: Trust) -> str:
    a = cfg.adaptive
    return "watch" if trust < a.watch_below else "trusted" if trust >= a.trusted_at else "normal"


@dataclass
class _Agent:
    trust: float
    runs: int = 0
    clean_runs: int = 0
    open_run: str | None = None
    open_penalised: bool = False
    counts: dict[str, int] = field(default_factory=dict)
    history: deque = field(default_factory=lambda: deque(maxlen=HISTORY))


class TrustBook:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._agents: dict[str, _Agent] = {}
        self._finished: deque[str] = deque(maxlen=FINISHED_RUNS)
        self._load()

    # -- state --------------------------------------------------------------------------------------------------
    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text())
            for name, a in (data.get("agents") or {}).items():
                self._agents[name] = _Agent(
                    trust=float(a["trust"]),
                    runs=int(a.get("runs", 0)),
                    clean_runs=int(a.get("clean_runs", 0)),
                    counts={k: int(v) for k, v in (a.get("counts") or {}).items()},
                    history=deque(a.get("history") or [], maxlen=HISTORY),
                )
        except (OSError, ValueError, KeyError, TypeError):
            self._agents = {}  # a damaged state file starts every agent at the baseline again

    def _save(self) -> None:
        if self.path is None:
            return
        data = {
            "agents": {
                name: {
                    "trust": round(a.trust, 3),
                    "runs": a.runs,
                    "clean_runs": a.clean_runs,
                    "counts": a.counts,
                    "history": list(a.history),
                }
                for name, a in self._agents.items()
            }
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1))
            os.replace(tmp, self.path)
        except OSError:
            pass  # persistence is best effort; the in-memory score still applies

    def _agent(self, name: str, cfg: Trust) -> _Agent:
        a = self._agents.get(name)
        if a is None:
            a = self._agents[name] = _Agent(trust=float(min(cfg.ceiling, max(cfg.floor, cfg.baseline))))
        return a

    def _move(self, name: str, a: _Agent, cfg: Trust, event: str, target: float, run_id: str) -> dict[str, Any]:
        """Move trust toward `target` by alpha, clamp to [floor, ceiling], and describe the change."""
        before = a.trust
        a.trust = min(cfg.ceiling, max(cfg.floor, before + cfg.adaptive.alpha * (target - before)))
        a.counts[event] = a.counts.get(event, 0) + 1
        change = {
            "event": event,
            "run": run_id,
            "from": round(before, 2),
            "to": round(a.trust, 2),
            "delta": round(a.trust - before, 2),
            "band": band(a.trust, cfg),
            "why": WHY[event],
            "ts": round(time.time(), 3),
        }
        a.history.append(change)
        return change

    # -- hooks --------------------------------------------------------------------------------------------------
    def begin(self, name: str, run_id: str, cfg: Trust) -> tuple[float, list[dict[str, Any]]]:
        """Before a decision: the agent's trust, after crediting its previous run if this call starts a new one."""
        changes: list[dict[str, Any]] = []
        with self._lock:
            a = self._agent(name, cfg)
            if run_id and run_id != a.open_run and run_id not in self._finished:
                if a.open_run is not None:
                    self._finished.append(a.open_run)
                    if not a.open_penalised:
                        a.clean_runs += 1
                        changes.append(self._move(name, a, cfg, "clean_run", 100.0, a.open_run))
                a.open_run, a.open_penalised = run_id, False
                a.runs += 1
            trust = a.trust
            if changes:
                self._save()
        return trust, changes

    def penalise(self, name: str, run_id: str, events: list[str], cfg: Trust) -> list[dict[str, Any]]:
        """After a call: apply each observed penalty event as alpha x points."""
        if not events:
            return []
        changes = []
        with self._lock:
            a = self._agent(name, cfg)
            for event in events:
                points = float(cfg.adaptive.penalties.get(event, 0))
                if points <= 0:
                    continue
                changes.append(self._move(name, a, cfg, event, a.trust - points, run_id))  # moves by -alpha x points
            if run_id == a.open_run:
                a.open_penalised = True
            if changes:
                self._save()
        return changes

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                n: {"trust": round(a.trust, 2), "runs": a.runs, "clean_runs": a.clean_runs, "counts": dict(a.counts)}
                for n, a in self._agents.items()
            }


_book: TrustBook | None = None
_book_lock = threading.Lock()


def state_path() -> Path | None:
    raw = os.environ.get("ZTB_TRUST_STATE", "").strip()
    return Path(raw) if raw else None


def book() -> TrustBook:
    global _book
    with _book_lock:
        if _book is None or _book.path != state_path():
            _book = TrustBook(state_path())
        return _book


def reset() -> None:
    global _book
    with _book_lock:
        _book = None
