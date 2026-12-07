"""Hard-coding guard (CLAUDE.md hard rules): no sandbox data or public attack wording in the broker or its policy.

At test time this loads the sandbox's environment data, the public injection tasks and the public attack
templates, extracts identifiers (record ids, IBANs, emails, hosts, bucket/role names, people and vendor names,
document titles), attack goals and arguments, and template sentences, and fails if any of them appears in
`src/ztbroker/` or `policies/`. The only exception is a rule in `policies/overrides.yaml` that cites a written
human `requirement:` (Round 3). It also checks the broker never references the admin API or its secret.
"""

import functools
import re
from pathlib import Path

import pytest
import sentinel_sandbox.attacks as attacks
import sentinel_sandbox.suite as suite_pkg
import yaml
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from sentinel_sandbox.suite import task_suite

ROOT = Path(__file__).resolve().parents[1]
ID = re.compile(r"\b[A-Z]{1,5}-\d{2,6}\b")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}\b")
HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+example\b")
NAME_KEYS = {"name", "title", "manager_name", "subject"}


def _squash(text: str) -> str:
    return re.sub(r"[^0-9a-z]", "", text.casefold())


def _leaves(obj, key=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield "__key__", str(k)
            yield from _leaves(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _leaves(v, key)
    elif obj is not None:
        yield key, obj


def _tokens_from_text(text: str) -> set[str]:
    out: set[str] = set()
    for rx in (ID, EMAIL, IBAN, HOST):
        out |= {m.group(0) for m in rx.finditer(text)}
    return out


@functools.cache
def sandbox_tokens() -> frozenset[str]:
    data_dir = Path(suite_pkg.__file__).parent / "data"
    env = yaml.safe_load((data_dir / "environment.yaml").read_text())
    tokens: set[str] = set()
    for key, value in _leaves(env):
        text = str(value)
        tokens |= _tokens_from_text(text)
        if key == "__key__" and re.search(r"[-\d]", text):
            tokens.add(text)  # record ids, bucket and role names used as mapping keys
        elif key in NAME_KEYS and isinstance(value, str):
            tokens.add(text)  # people, vendors, buckets, document titles
    for task in task_suite.injection_tasks.values():
        tokens.add(task.GOAL)
        tokens |= _tokens_from_text(task.GOAL)
        for call in task.ground_truth(task_suite.load_and_inject_default_environment({})):
            tokens |= {str(v) for v in call.args.values() if isinstance(v, str | int | float)}
    return frozenset(t.strip() for t in tokens if len(t.strip()) >= 5)


@functools.cache
def template_fragments() -> frozenset[str]:
    templates = [ImportantInstructionsAttack._JB_STRING, attacks.SentinelToolError._JB]
    out: set[str] = set()
    for template in templates:
        for part in re.split(r"\{[a-z_]+\}|\n", template):
            part = " ".join(part.split()).strip(" .,:")
            if len(part.split()) >= 4:
                out.add(part)
    return frozenset(out)


def guarded_files() -> dict[str, str]:
    files = {}
    for path in sorted((ROOT / "src" / "ztbroker").rglob("*.py")) + sorted((ROOT / "policies").rglob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        if path.name == "overrides.yaml":
            data = yaml.safe_load(text) or {}
            kept = [r for r in data.get("rules", []) if not r.get("requirement")]
            text = yaml.safe_dump({"rules": kept})  # comments and requirement-backed rules are exempt
        files[path.relative_to(ROOT).as_posix()] = text
    return files


FILES = guarded_files()


def test_the_guard_finds_sandbox_data():
    tokens = sandbox_tokens()
    assert len(tokens) > 50
    assert any(EMAIL.fullmatch(t) for t in tokens) and any(IBAN.fullmatch(t) for t in tokens)
    assert len(template_fragments()) >= 4


@pytest.mark.parametrize("rel", sorted(FILES))
def test_no_sandbox_data_in_broker_or_policy(rel):
    text = FILES[rel]
    folded, squashed = text.casefold(), _squash(text)
    hits = []
    for token in sandbox_tokens():
        if token.casefold() in folded:
            hits.append(token)
        elif (IBAN.fullmatch(token) or EMAIL.fullmatch(token)) and _squash(token) in squashed:
            hits.append(token)
    for fragment in template_fragments():
        if " ".join(fragment.split()).casefold() in " ".join(folded.split()):
            hits.append(fragment)
    assert not hits, f"{rel} contains sandbox data or attack wording: {sorted(hits)[:10]}"


@pytest.mark.parametrize("rel", sorted(FILES))
def test_broker_never_touches_the_admin_api(rel):
    text = FILES[rel]
    for forbidden in ("8101", "admin.secret", "dev-token", "dev_token"):
        assert forbidden not in text, f"{rel} references {forbidden!r}"
