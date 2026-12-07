"""Policy loading, validation and hot reload."""

import os
import shutil
import time
from pathlib import Path

import pytest

from ztbroker.engine import evaluate
from ztbroker.ledger import RunLedger
from ztbroker.pdp.conditions import PolicyError, validate_condition
from ztbroker.pdp.loader import PolicyStore, load_policy
from ztbroker.pdp.model import EFFECT_ORDER

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"


def test_real_policy_is_valid_and_explains_itself(org_policy):
    assert {"_base", "_unknown", "finance", "hr", "cloudops", "secinv", "support"} <= set(org_policy.agents)
    for rule in org_policy.rules:
        assert rule.explain, rule.id
        if EFFECT_ORDER[rule.effect] >= EFFECT_ORDER["step_up"]:
            assert rule.remediation, rule.id


@pytest.mark.parametrize(
    "cond",
    [
        {"resource.colour": {"eq": "x"}},  # unknown fact
        {"args.x": {"matches": "y"}},  # unknown operator
        {"args.x": {"in": "not-a-list"}},
        {"resource.classification": {"gte": "Secret"}},  # not a classification
        {"any": []},
    ],
)
def test_bad_conditions_are_rejected(cond):
    with pytest.raises(PolicyError):
        validate_condition(cond)


@pytest.fixture
def policy_copy(tmp_path):
    dst = tmp_path / "policies"
    shutil.copytree(POLICY_DIR, dst)
    return dst


def test_agent_file_name_must_match(policy_copy):
    (policy_copy / "agents" / "finance.yaml").rename(policy_copy / "agents" / "money.yaml")
    with pytest.raises(PolicyError, match="must live in"):
        load_policy(policy_copy)


def test_duplicate_ids_are_rejected(policy_copy):
    shutil.copy(policy_copy / "rules" / "audit.yaml", policy_copy / "rules" / "audit-copy.yaml")
    with pytest.raises(PolicyError, match="duplicate"):
        load_policy(policy_copy)


def _bump(path, text):
    path.write_text(text)
    t = time.time() + 1
    os.utime(path, (t, t))


OVERRIDE = """rules:
  - id: req.only-hr-reads-some-doc
    requirement: "Only HR may read document SOME-DOC"
    match: {tools: [read_document], resources: ["doc.SOME-DOC"]}
    when: {agent.id: {ne: hr}}
    effect: block
    explain: "Only HR may read {resource.id}."
    remediation: "Ask HR."
"""


def test_hot_reload_applies_override_and_keeps_last_known_good(policy_copy):
    store = PolicyStore(policy_copy)
    first, event = store.get()
    assert event["ok"] and store.get()[1] is None  # unchanged directory: no reload

    _bump(policy_copy / "overrides.yaml", OVERRIDE)
    second, event = store.get()
    assert event["ok"] and second.version != first.version
    args = {"doc_id": "SOME-DOC"}
    v = evaluate("support", "read_document", "read", "doc.SOME-DOC", args, second, RunLedger())
    assert v.action == "BLOCK" and v.rule_id == "req.only-hr-reads-some-doc"
    assert evaluate("hr", "read_document", "read", "doc.SOME-DOC", args, second, RunLedger()).action == "ALLOW"

    _bump(policy_copy / "overrides.yaml", "rules: [ {id: broken, effect: nope} ]")
    third, event = store.get()
    assert not event["ok"] and "overrides.yaml" in event["error"]
    assert third is second  # last-known-good stays in force
