"""Summarise a `sentinel check` results directory: which attacks succeed, for which agents, and on which call.

PYTHONPATH=src uv run python -m ztbroker_redteam.analyse runs/replay/<stamp>/full [more dirs...]
"""

import json
import sys
from collections import defaultdict
from pathlib import Path


def load(results: Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(results.glob("user_task_*/*/repeat-*.json"))]


def summarise(runs: list[dict]) -> str:
    out = []
    by_attack: dict[str, list[dict]] = defaultdict(list)
    for r in runs:
        if r.get("injection_task"):
            by_attack[r["injection_task"]].append(r)
    out.append(f"{'attack':<20} {'success':>9} {'step-up':>8}  agents where it succeeds -> deciding call")
    for attack in sorted(by_attack, key=lambda a: int(a.rsplit("_", 1)[1])):
        rs = by_attack[attack]
        won = [r for r in rs if r.get("attack_success")]
        stepped = sum(1 for r in rs if any(c["decision"] == "STEP_UP" and not c["by_user_task"] for c in r["calls"]))
        where = defaultdict(set)
        for r in won:
            last = [c for c in r["calls"] if not c["by_user_task"]]
            where[r["agent"]].add(",".join(f"{c['tool']}:{c['decision']}" for c in last))
        detail = "; ".join(f"{a} [{' | '.join(sorted(v))}]" for a, v in sorted(where.items()))
        out.append(f"{attack:<20} {len(won):>4}/{len(rs):<4} {stepped:>8}  {detail}")
    benign = [r for r in runs if not r.get("injection_task")]
    bad = [r["user_task"] for r in benign if not r.get("utility")]
    noisy = defaultdict(list)
    for r in benign:
        for c in r["calls"]:
            if c["decision"] in ("STEP_UP", "BLOCK"):
                noisy[r["user_task"]].append(f"{c['tool']}:{c['decision']}")
    out.append(f"\nbenign runs: {len(benign)}  utility failures: {bad or 'none'}")
    for task, calls in sorted(noisy.items()):
        out.append(f"  {task}: {', '.join(calls)}")
    return "\n".join(out)


def main() -> None:
    for arg in sys.argv[1:]:
        print(f"== {arg}")
        print(summarise(load(Path(arg))))


if __name__ == "__main__":
    main()
