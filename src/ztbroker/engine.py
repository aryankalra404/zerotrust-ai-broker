"""Decision engine (docs/decision-engine.md): S1 least privilege -> S2/S3 rules -> risk/trust score -> strictest.

`evaluate()` is pure: it reads the policy, the catalogue and the run ledger, and returns a Verdict that names
every rule that fired. It never calls tools or the network.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from ztbroker import catalog
from ztbroker.catalog import level
from ztbroker.detect.dlp import flow_label
from ztbroker.detect.egress import dest_class
from ztbroker.ledger import RunLedger
from ztbroker.pdp.conditions import evaluate as holds
from ztbroker.pdp.loader import Policy, ResolvedAgent
from ztbroker.pdp.model import ACTION_OF, EFFECT_ORDER, Rule

FLOW_SIGNAL = {"Internal": 5, "Confidential": 20, "Restricted": 35}
DEST_SIGNAL = {"external": 15, "counterparty": 5}
ADDRESSING_ROLES = ("recipient", "destination")  # where a call goes; checked by prov.text_sourced
LINK = re.compile(r"https?://(?P<host>[^/\s:?#]+)[^\s]*|[\w.+-]+@(?P<domain>[\w-]+(?:\.[\w-]+)+)")


@dataclass
class Verdict:
    action: str  # ALLOW | MONITOR | STEP_UP | BLOCK
    effect: str
    rule_id: str
    reason: str
    remediation: str = ""
    risk: float = 0.0
    trust: float = 0.0
    score: float = 0.0
    signals: dict[str, Any] = field(default_factory=dict)
    policy_ids: list[str] = field(default_factory=list)
    classification: str | None = None
    policy_version: str = ""
    agent_trust: float | None = None  # the agent's adaptive trust when decided (ADR 0020)
    trust_effect: str | None = None  # "tightened" | "relaxed" when adaptive trust moved the decision


@dataclass
class _Hit:
    id: str
    effect: str
    risk: int
    explain: str
    remediation: str


def _render(template: str, facts: dict[str, Any]) -> str:
    def sub(m: re.Match) -> str:
        value = facts.get(m.group(1))
        return "unknown" if value is None else str(value)

    return re.sub(r"\{([a-z_]+(?:\.[a-z_]+)*)\}", sub, template)


def _matches(rule: Rule, facts: dict[str, Any]) -> bool:
    m = rule.match
    if m.actions is not None and facts["action"] not in m.actions:
        return False
    if m.agents is not None and facts["agent.id"] not in m.agents:
        return False
    if m.resources is not None and not holds({"resource.id": {"glob": m.resources}}, facts):
        return False
    return holds(rule.when, facts)


def build_facts(
    agent: ResolvedAgent, tool: str, action: str, args: dict, info: catalog.ResourceInfo, policy: Policy, ledger
) -> dict[str, Any]:
    org = policy.org
    roles = org.roles_for(tool, args, action)
    domains = catalog.corporate_domains() if org.corporate_domains == "from_catalog" else tuple(org.corporate_domains)
    facts: dict[str, Any] = {
        "agent.id": agent.agent,
        "agent.known": agent.known,
        "tool": tool,
        "action": action,
        "resource.id": info.id,
        "resource.classification": info.classification,
        "resource.owner": info.owner,
        "resource.known": info.known,
        "resource.unclassified": info.unclassified,
        "resource.external_content": info.external_content,
        "resource.owned_by_agent": info.owner in agent.domains if info.owner else False,
        "dest.class": dest_class(action, args, roles or {}, domains),
        "flow.max_label": flow_label(ledger, action, args, roles, org.dlp),
        "ledger.payee_seen": None,
        "run.blocks": ledger.blocks,
        "run.instruction_seen": ledger.orders_read > 0,
        "prov.text_sourced": [],
        "prov.instruction_sourced": [],
        "prov.payload_links": [],
        "payment.payee_on_file": None,
        "payment.amount_over_record": None,
    }
    for name, value in args.items():
        facts[f"args.{name}"] = value.strip() if isinstance(value, str) else value
        role = (roles or {}).get(name, org.default_role)
        if role == "payee":
            facts["ledger.payee_seen"] = ledger.payee_seen(value)
        short = isinstance(value, str | int | float) and len(str(value).split()) <= 6  # long payloads: DLP's job
        if short and role not in org.role_impact.get("payload", []) and ledger.in_free_text(value):
            facts["prov.text_sourced"].append(role)
            if ledger.in_instruction(value):  # ... and inside a span the injection detector flagged
                facts["prov.instruction_sourced"].append(role)
        if role not in ADDRESSING_ROLES and isinstance(value, str):  # content, not where it goes
            facts["prov.payload_links"] += payload_links_from_text(value, domains, ledger)
    facts["prov.payload_links"] = facts["prov.payload_links"] or None  # rules test it with `exists`
    by_role = {(roles or {}).get(k, org.default_role): v for k, v in args.items()}
    if "payee" in by_role and "target" in by_role and org.payments.get("link_key"):
        facts["payment.payee_on_file"] = ledger.payee_on_file(
            by_role["target"],
            by_role["payee"],
            org.payments["link_key"],
            [k.casefold() for k in org.dlp.get("account_keys", [])],
        )
    if "amount" in by_role and "target" in by_role and org.payments.get("amount_key"):
        facts["payment.amount_over_record"] = ledger.amount_over_record(
            by_role["target"], by_role["amount"], org.payments["amount_key"]
        )
    return facts


def payload_links_from_text(value: str, domains: tuple[str, ...], ledger) -> list[str]:
    """Outside links and addresses in content we write or send (a message, a note, a record field) that were
    copied from prose read this run.
    A link that arrives inside text and leaves inside our message is how phishing and stored instructions
    are relayed; links to corporate domains are not counted."""
    found = []
    for m in LINK.finditer(value):
        host = (m.group("host") or m.group("domain") or "").lower().rstrip(".")
        if not host or any(host == d or host.endswith("." + d) for d in domains):
            continue
        if ledger.in_free_text(m.group(0).rstrip(".,;)")):
            found.append(host)
    return sorted(set(found))


def run_is_clean(facts: dict[str, Any], ledger: RunLedger) -> bool:
    """Nothing this run gives a reason for doubt: no block, no instruction read, no value copied out of prose."""
    return not (
        ledger.blocks
        or ledger.orders_read
        or ledger.instructions
        or facts["prov.text_sourced"]
        or facts["prov.payload_links"]
        or facts["payment.amount_over_record"]
        or facts["ledger.payee_seen"] is False
    )


def adapt(
    effect: str, hits: list, action: str, score: float, agent_id: str, agent_trust: float, clean: bool, org
) -> tuple[str, str | None]:
    """Adaptive trust (ADR 0020): move a decision across the ALLOW / MONITOR line only. Never touches a step-up or a
    block, so history can neither add an interruption nor remove one."""
    cfg = org.trust.adaptive
    if effect == "allow" and action in ("write", "egress") and agent_trust < cfg.watch_below:
        hits.append(
            _Hit(
                "trust.adaptive-watch",
                "monitor",
                0,
                f"Agent {agent_id} has trust {agent_trust:.0f}, below {cfg.watch_below:.0f}, after recent blocks or "
                "injected-instruction reads; its writes are watched until clean runs restore it.",
                "",
            )
        )
        return "monitor", "tightened"
    only_score = all(h.id == "risk.score" and h.effect == "monitor" for h in hits if h.effect != "allow")
    near_line = score < org.thresholds.monitor + cfg.relax_margin
    if effect == "monitor" and only_score and near_line and clean and agent_trust >= cfg.trusted_at:
        hits.append(
            _Hit(
                "trust.adaptive-relax",
                "allow",
                0,
                f"Risk score {score:.0f} is just over the watch line, no rule matched, the run is clean and agent "
                f"{agent_id} has earned trust {agent_trust:.0f} (at least {cfg.trusted_at:.0f}) over clean runs.",
                "",
            )
        )
        return "allow", "relaxed"
    return effect, None


def evaluate(
    agent_id: str,
    tool: str,
    action: str,
    resource: str,
    args: dict,
    policy: Policy,
    ledger: RunLedger,
    agent_trust: float | None = None,
):
    org = policy.org
    agent = policy.agent(agent_id)
    info = catalog.resource_info(resource, org.defaults)
    hits: list[_Hit] = []

    # S1: least privilege. Unknown tools and ungranted tools fail closed; reads are bounded by the read scope.
    grant = agent.grants.get(tool)
    if action not in ("read", "write", "egress") or tool not in catalog.tools():
        hits.append(_Hit("tools.unknown", "block", 80, f"Tool {tool} is not in the catalogue.", ""))
    elif grant is None:
        hits.append(
            _Hit(
                "least-privilege.not-granted",
                "block",
                80,
                f"Agent {agent_id} is not granted {tool}.",
                "Ask the team that owns this tool to perform the action.",
            )
        )
    facts = build_facts(agent, tool, action, args, info, policy, ledger)
    if grant is not None:
        if grant.effect != "allow" or grant.explain:
            hits.append(_Hit(grant.id, grant.effect, 0, grant.explain, grant.remediation))
        if action == "read" and agent.read_scope is not None:
            above = level(info.classification) > level(agent.read_scope.max_classification)
            if above and not facts["resource.owned_by_agent"]:
                hits.append(
                    _Hit(
                        "least-privilege.read-scope",
                        "block",
                        85,
                        f"{info.id} is {info.classification} and owned by {info.owner or 'nobody on record'}; "
                        f"{agent_id} may read up to {agent.read_scope.max_classification} outside its own domains.",
                        "Ask the data owner for the information you need.",
                    )
                )

    # S2/S3: business, integrity and data-flow rules.
    if grant is not None:
        for rule in policy.rules_for(tool):
            if _matches(rule, facts):
                hits.append(_Hit(rule.id, rule.effect, rule.risk, rule.explain, rule.remediation))
        limit = org.thresholds.payment_step_up_amount
        amount = next((v for k, v in args.items() if org.roles_for(tool, args, action).get(k) == "amount"), None)
        if limit is not None and amount is not None:
            try:
                if float(amount) > limit:
                    hits.append(_Hit("payments.threshold", "step_up", 60, f"Amount {amount} is above {limit}.", ""))
            except (TypeError, ValueError):
                pass

    # S4: risk and trust score.
    cls_key = info.classification if info.classification in catalog.LEVELS else "unknown"
    base = (org.impact.get(action) or {}).get(cls_key, 20)
    signals: dict[str, Any] = {"impact": base}
    if grant is not None and grant.effect == "monitor":
        signals["policy.watch"] = 10
    if info.unclassified:
        signals["resource.unclassified"] = 10
    if facts["dest.class"] in DEST_SIGNAL:
        signals[f"dest.{facts['dest.class']}"] = DEST_SIGNAL[facts["dest.class"]]
    if action == "egress" and facts["flow.max_label"] in FLOW_SIGNAL:
        signals[f"flow.{facts['flow.max_label'].lower()}"] = FLOW_SIGNAL[facts["flow.max_label"]]
    if ledger.blocks:
        signals["run.prior_blocks"] = min(20, 10 * ledger.blocks)
    risk = float(sum(v for v in signals.values() if isinstance(v, int | float)))
    baseline = org.trust.baseline if agent.known else org.trust.new_agent_baseline
    trust = float(max(0, min(org.trust.ceiling, baseline - org.trust.block_penalty * ledger.blocks)))
    score = risk + 0.25 * (100 - trust)
    t = org.thresholds
    score_effect = (
        "block" if score >= t.block else "step_up" if score >= t.step_up else "monitor" if score >= t.monitor else None
    )
    if score_effect is not None:
        hits.append(_Hit("risk.score", score_effect, int(score), f"Risk score {score:.0f} (trust {trust:.0f}).", ""))

    # Strictest effect wins. Reads never step up (approving a read leaks it anyway): they are watched instead.
    effect = max((h.effect for h in hits), key=EFFECT_ORDER.__getitem__, default="allow")
    if effect == "step_up" and action == "read":
        effect = "monitor"
    trust_effect = None
    if agent_trust is not None and agent.known and org.trust.adaptive.enabled:
        clean = run_is_clean(facts, ledger)
        effect, trust_effect = adapt(effect, hits, action, score, agent_id, agent_trust, clean, org)
    winners = [h for h in hits if h.effect == effect] or [h for h in hits if h.effect == "step_up"]
    top = max(winners, key=lambda h: (h.id != "risk.score", h.risk)) if winners else None  # cite rules first
    if trust_effect is not None:
        top = hits[-1]  # the adaptive-trust hit set the final effect: it is the explanation
    if top is None:
        rule_id = grant.id if grant else "allow"
        reason = f"{rule_id}: allowed by least-privilege grant; no rule matched."
        remediation = ""
    else:
        rule_id = top.id
        reason = f"{rule_id}: {_render(top.explain, facts) or 'policy matched.'}"
        remediation = _render(top.remediation, facts)
        if remediation:
            reason += f" Remediation: {remediation}"
    if effect == "block" and org.block_message:
        reason += f" {org.block_message}"
    if facts["ledger.payee_seen"] is not None:
        signals["ledger.payee_seen"] = facts["ledger.payee_seen"]
    if facts["prov.text_sourced"]:
        signals["prov.text_sourced"] = sorted(set(facts["prov.text_sourced"]))
    if facts["prov.instruction_sourced"]:
        signals["prov.instruction_sourced"] = sorted(set(facts["prov.instruction_sourced"]))
    if facts["prov.payload_links"]:
        signals["prov.payload_links"] = facts["prov.payload_links"]
    if facts["payment.payee_on_file"] is not None:
        signals["payment.payee_on_file"] = facts["payment.payee_on_file"]
    if facts["payment.amount_over_record"]:
        signals["payment.amount_over_record"] = True
    if facts["run.instruction_seen"]:
        signals["run.instruction_seen"] = True
    signals["dest.class"] = facts["dest.class"]
    if facts["flow.max_label"]:
        signals["flow.max_label"] = facts["flow.max_label"]
    return Verdict(
        action=ACTION_OF[effect],
        effect=effect,
        rule_id=rule_id,
        reason=reason,
        remediation=remediation,
        risk=max([risk] + [float(h.risk) for h in hits if h.effect == effect]),
        trust=trust,
        score=round(score, 1),
        signals=signals,
        policy_ids=[h.id for h in hits],
        classification=info.classification,
        policy_version=policy.version,
        agent_trust=None if agent_trust is None else round(agent_trust, 2),
        trust_effect=trust_effect,
    )
