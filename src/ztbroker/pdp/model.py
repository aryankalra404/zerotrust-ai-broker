"""Policy schema (docs/policy-model.md §3). Unknown keys are rejected so typos fail at reload, not at call time."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ztbroker.catalog import LEVELS
from ztbroker.pdp.conditions import validate_condition

Effect = Literal["allow", "monitor", "step_up", "block"]
EFFECT_ORDER: dict[str, int] = {"allow": 0, "monitor": 1, "step_up": 2, "block": 3}
ACTION_OF: dict[str, str] = {"allow": "ALLOW", "monitor": "MONITOR", "step_up": "STEP_UP", "block": "BLOCK"}


def strictest(*effects: str) -> str:
    return max(effects, key=EFFECT_ORDER.__getitem__) if effects else "allow"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Grant(_Strict):
    id: str
    tools: list[str]
    effect: Effect = "allow"
    explain: str = ""
    remediation: str = ""


class ReadScope(_Strict):
    max_classification: str = "Internal"

    @field_validator("max_classification")
    @classmethod
    def _known_level(cls, v: str) -> str:
        if v not in LEVELS:
            raise ValueError(f"max_classification must be one of {LEVELS}")
        return v


class AgentPolicy(_Strict):
    agent: str
    inherits: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    read_scope: ReadScope | None = None
    grants: list[Grant] = Field(default_factory=list)


class Match(_Strict):
    tools: list[str] | None = None
    actions: list[str] | None = None
    agents: list[str] | None = None
    resources: list[str] | None = None  # glob patterns


class Rule(_Strict):
    id: str
    description: str = ""
    match: Match = Field(default_factory=Match)
    when: dict[str, Any] = Field(default_factory=dict)
    effect: Effect
    risk: int = Field(default=50, ge=0, le=100)
    explain: str = ""
    remediation: str = ""
    requirement: str | None = None  # a written human requirement (Round 3 overrides) this rule implements

    @field_validator("when")
    @classmethod
    def _valid_when(cls, v: dict) -> dict:
        validate_condition(v)
        return v


class RuleFile(_Strict):
    rules: list[Rule] = Field(default_factory=list)


class Thresholds(_Strict):
    monitor: int = 35
    step_up: int = 60
    block: int = 80
    payment_step_up_amount: float | None = None

    @model_validator(mode="after")
    def _ordered(self):
        if not self.monitor <= self.step_up <= self.block:
            raise ValueError("thresholds must satisfy monitor <= step_up <= block")
        return self


class AdaptiveTrust(_Strict):
    """Per-agent trust carried across runs (ADR 0020). It only moves a decision across the ALLOW / MONITOR line."""

    enabled: bool = True
    alpha: float = Field(default=0.1, gt=0, le=1)  # weight of one run (or one penalty event) on the agent's trust
    # Points taken from a run's outcome score (100 = clean) for each event, applied as alpha x points at once.
    penalties: dict[Literal["block", "step_up_denied", "attacker_sourced", "instruction_read"], float] = Field(
        default_factory=lambda: {"block": 15, "step_up_denied": 10, "attacker_sourced": 25, "instruction_read": 5}
    )
    watch_below: float = 70  # below this, a clean write or egress is MONITORed (never stepped up or blocked)
    trusted_at: float = 88  # at or above this, a MONITOR set only by the risk score near the line is ALLOWed
    relax_margin: float = Field(default=5, ge=0, le=10)  # how far above the monitor threshold a score may be relaxed


class Trust(_Strict):
    baseline: int = 80
    new_agent_baseline: int = 50
    floor: int = 60
    ceiling: int = 90
    block_penalty: int = 15
    adaptive: AdaptiveTrust = Field(default_factory=AdaptiveTrust)

    @model_validator(mode="after")
    def _bounded(self):
        a = self.adaptive
        if not 0 <= self.floor <= self.baseline <= self.ceiling <= 100:
            raise ValueError("trust must satisfy 0 <= floor <= baseline <= ceiling <= 100")
        if not self.floor <= a.watch_below <= a.trusted_at <= self.ceiling:
            raise ValueError("adaptive trust must satisfy floor <= watch_below <= trusted_at <= ceiling")
        return self


class OrgPolicy(_Strict):
    corporate_domains: Literal["from_catalog"] | list[str] = "from_catalog"
    defaults: dict[str, dict[str, Any]] = Field(default_factory=dict)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    trust: Trust = Field(default_factory=Trust)
    arg_roles: dict[str, dict[str, str]] = Field(default_factory=dict)
    default_role: str = "target"
    # Fallback for a write or egress tool's arguments that `arg_roles` does not name (e.g. a tool onboarded at
    # runtime): role -> argument-name words. Generic schema vocabulary, matched on the name or its `_` parts.
    role_names: dict[str, list[str]] = Field(default_factory=dict)
    role_impact: dict[str, list[str]] = Field(default_factory=dict)
    impact: dict[str, dict[str, int]] = Field(default_factory=dict)  # action -> classification -> base risk
    dlp: dict[str, Any] = Field(default_factory=dict)
    payments: dict[str, Any] = Field(default_factory=dict)  # link_key: the invoice field naming the payee party
    enrichment: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)  # tool -> broker reads (ADR 0009)
    block_message: str = ""

    def roles_for(self, tool: str, arg_names, action: str) -> dict[str, str]:
        """Argument roles for one call: `arg_roles` first, then `role_names` for unnamed write/egress arguments."""
        roles = dict(self.arg_roles.get(tool) or {})
        if action == "read":
            return roles
        for name in arg_names:
            if name in roles:
                continue
            low = name.casefold()
            parts = set(low.split("_"))
            for role, words in self.role_names.items():
                if low in words or parts & set(words):
                    roles[name] = role
                    break
        return roles
