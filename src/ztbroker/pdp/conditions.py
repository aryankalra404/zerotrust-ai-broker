"""The condition vocabulary: a closed set of facts and operators, validated when policy loads.

A condition is a mapping `{fact: {operator: operand}}` (all must hold), with two combinators:
`any: [cond, ...]` (at least one holds) and `not: cond`. No user code, no loops.
"""

import fnmatch
from typing import Any

from ztbroker.catalog import level

FACTS = {
    "agent.id",
    "agent.known",
    "tool",
    "action",
    "resource.id",
    "resource.classification",
    "resource.owner",
    "resource.known",
    "resource.unclassified",
    "resource.external_content",
    "resource.owned_by_agent",
    "dest.class",
    "flow.max_label",
    "ledger.payee_seen",
    "run.blocks",
    "run.instruction_seen",
    "prov.text_sourced",
    "prov.instruction_sourced",
    "prov.payload_links",
    "payment.payee_on_file",
    "payment.amount_over_record",
}
FACT_PREFIXES = ("args.",)
CLASSIFICATION_FACTS = {"resource.classification", "flow.max_label"}
OPERATORS = {
    "eq",
    "ne",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "glob",
    "not_glob",
    "contains_any",
    "exists",
    "is_true",
    "is_false",
}


class PolicyError(ValueError):
    pass


def _check_fact(name: str) -> None:
    if name not in FACTS and not name.startswith(FACT_PREFIXES):
        raise PolicyError(f"unknown fact {name!r}")


def validate_condition(cond: Any) -> None:
    if not isinstance(cond, dict):
        raise PolicyError(f"condition must be a mapping, got {type(cond).__name__}")
    for key, value in cond.items():
        if key == "any":
            if not isinstance(value, list) or not value:
                raise PolicyError("'any' needs a non-empty list of conditions")
            for sub in value:
                validate_condition(sub)
        elif key == "not":
            validate_condition(value)
        else:
            _check_fact(key)
            if not isinstance(value, dict) or not value:
                raise PolicyError(f"fact {key!r} needs a mapping of operator: operand")
            for op, operand in value.items():
                if op not in OPERATORS:
                    raise PolicyError(f"unknown operator {op!r} on {key!r}")
                if op in ("in", "not_in", "glob", "not_glob", "contains_any") and not isinstance(operand, list):
                    raise PolicyError(f"operator {op!r} on {key!r} needs a list")
                if key in CLASSIFICATION_FACTS and op in ("gt", "gte", "lt", "lte") and level(operand) < 0:
                    raise PolicyError(f"{key!r} compares against a classification, got {operand!r}")


def _fold(v: Any) -> Any:
    return v.casefold() if isinstance(v, str) else v


def _compare(fact: str, actual: Any, op: str, operand: Any) -> bool:
    if op == "exists":
        return (actual is not None) == bool(operand)
    if op == "is_true":
        return (actual is True) == bool(operand)
    if op == "is_false":
        return (actual is False) == bool(operand)
    if actual is None:
        return op in ("ne", "not_in")
    if op in ("gt", "gte", "lt", "lte"):
        if fact in CLASSIFICATION_FACTS:
            a, b = level(actual), level(operand)
            if a < 0:
                return False
        else:
            try:
                a, b = float(actual), float(operand)
            except (TypeError, ValueError):
                return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    a = _fold(actual)
    if op == "eq":
        return a == _fold(operand)
    if op == "ne":
        return a != _fold(operand)
    if op == "in":
        return a in [_fold(x) for x in operand]
    if op == "not_in":
        return a not in [_fold(x) for x in operand]
    text = str(actual).casefold()
    if op == "glob":
        return any(fnmatch.fnmatchcase(text, str(p).casefold()) for p in operand)
    if op == "not_glob":
        return not any(fnmatch.fnmatchcase(text, str(p).casefold()) for p in operand)
    if op == "contains_any" and isinstance(actual, list | tuple | set | frozenset):
        return any(_fold(p) in {_fold(x) for x in actual} for p in operand)  # list facts: membership
    if op == "contains_any":
        return any(str(p).casefold() in text for p in operand)
    raise PolicyError(f"unknown operator {op!r}")


def evaluate(cond: dict, facts: dict[str, Any]) -> bool:
    for key, value in cond.items():
        if key == "any":
            if not any(evaluate(sub, facts) for sub in value):
                return False
        elif key == "not":
            if evaluate(value, facts):
                return False
        else:
            actual = facts.get(key)
            for op, operand in value.items():
                if not _compare(key, actual, op, operand):
                    return False
    return True
