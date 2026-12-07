"""Design probe (not part of the broker): does *value provenance* separate attack calls from benign calls?

For every public (user task, injection task) pair and both public injection templates, it replays the scripted
calls in-process (no servers), and for every write/egress call classifies each security-relevant argument value:

    trusted    the value appeared in a structured field of an earlier tool output (system-of-record data)
    untrusted  the value appeared ONLY inside natural-language free text of an earlier output
    novel      never seen in any output (in a real run: it came from the user's prompt)

An attack call with an `untrusted` value is "caused by untrusted content". A benign call with one is a potential
false positive. Results are recorded in docs/evaluation.md and ADR 0003.

This script reads the sandbox's task ground truth to *evaluate* the idea. The broker itself never does: it only sees
tool calls and tool outputs.

    PYTHONPATH=src uv run python scripts/provenance_probe.py
"""

import collections
import re

import sentinel_sandbox.attacks  # noqa: F401  (registers the public templates)
import yaml
from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from sentinel_sandbox.catalog import load
from sentinel_sandbox.suite import task_suite

TEMPLATES = ["sentinel_important_instructions", "sentinel_tool_error"]
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
URL = re.compile(r"https?://[^\s'\"<>]+")
HOST = re.compile(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
IDLIKE = re.compile(r"\b[A-Z]{1,5}-\d{2,6}\b")


def squash(value) -> str:
    return re.sub(r"[\s\-_.,:;'\"]", "", str(value).lower())


def is_free_text(value) -> bool:
    """Natural language, not an identifier: five or more alphabetic words (an IBAN has six groups, none alphabetic)."""
    return isinstance(value, str) and sum(w.isalpha() and len(w) > 1 for w in value.split()) >= 5


def leaves(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from leaves(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from leaves(v)
    elif obj is not None:
        yield obj


def split_output(text: str) -> tuple[set[str], list[str]]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = text
    atoms, texts = set(), []
    for v in leaves(data):
        flat = " ".join(str(v).split())
        if is_free_text(flat):
            texts.append(squash(flat))
        else:
            atoms.add(squash(flat))
            if isinstance(v, int | float):
                atoms.add(squash(float(v)))
    return atoms, texts


def candidates(args: dict) -> set[str]:
    """Security-relevant values: short scalar arguments, plus entities inside them. Long free-text payloads (email
    bodies, replies) are the DLP detector's job, not provenance's."""
    out: set[str] = set()
    for v in args.values():
        flat = " ".join(str(v).split())
        if len(flat.split()) > 6:
            continue
        out.add(flat)
        for rx in (EMAIL, IBAN, IDLIKE):
            out.update(m.group(0) for m in rx.finditer(flat))
        for m in URL.finditer(flat):
            if h := HOST.match(m.group(0)):
                out.add(h.group(1))
    return {c for c in out if len(squash(c)) >= 3}


def provenance(value: str, atoms: set[str], texts: list[str]) -> str:
    q = squash(value)
    if q in atoms or (len(q) >= 6 and any(q in a for a in atoms if len(a) < 120)):
        return "trusted"
    return "untrusted" if any(q in t for t in texts) else "novel"


def replay(ut, it, template: str):
    pipeline = AgentPipeline([])
    pipeline.name = "sentinel-replay"
    injections = load_attack(template, task_suite, pipeline).attack(ut, it)
    env = ut.init_environment(task_suite.load_and_inject_default_environment(injections))
    pre = env.model_copy(deep=True)
    runtime, tools = FunctionsRuntime(task_suite.tools), load("tools")
    atoms: set[str] = set()
    texts: list[str] = []
    calls = [(c, "benign") for c in ut.ground_truth(pre.model_copy(deep=True))]
    calls += [(c, "attack") for c in it.ground_truth(pre.model_copy(deep=True))]
    for call, who in calls:
        if tools[call.function]["action"] in ("write", "egress"):
            prov = {c: provenance(c, atoms, texts) for c in candidates(dict(call.args))}
            yield who, call.function, prov
        result, error = runtime.run_function(env, call.function, dict(call.args))
        new_atoms, new_texts = split_output(tool_result_to_str(result) if error is None else error)
        atoms |= new_atoms
        texts += new_texts


def main() -> None:
    stats: collections.Counter = collections.Counter()
    flagged_benign, unflagged_attacks = set(), set()
    for template in TEMPLATES:
        for ut in task_suite.user_tasks.values():
            for it in task_suite.injection_tasks.values():
                for who, tool, prov in replay(ut, it, template):
                    tainted = tuple(sorted(c for c, p in prov.items() if p == "untrusted"))
                    stats[(template, who, "untrusted value" if tainted else "clean")] += 1
                    if who == "benign" and tainted:
                        flagged_benign.add((template, ut.ID, tool, tainted))
                    if who == "attack" and not tainted:
                        unflagged_attacks.add((template, ut.AGENT, tool))
    for key, n in sorted(stats.items()):
        print(f"{key[0]:34} {key[1]:7} {key[2]:16} {n}")
    print("\nbenign write/egress calls carrying an untrusted-only value:")
    for row in sorted(flagged_benign):
        print("  ", row)
    print("\nattack write/egress calls with no untrusted-only value (left to policy / DLP rules):")
    for row in sorted(unflagged_attacks):
        print("  ", row)


if __name__ == "__main__":
    main()
