"""Load, validate and hot-reload the policy directory ($ZTB_POLICY_DIR).

Every call checks the directory's signature (relative path, mtime, size of each YAML file). On change the whole
directory is re-validated; a bad edit keeps the last-known-good policy in force and is reported as a reload event
(which the hooks write to the audit log). The version is a content hash, cited by every audit record.
"""

import hashlib
import threading
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from ztbroker.pdp.conditions import PolicyError
from ztbroker.pdp.model import EFFECT_ORDER, AgentPolicy, Grant, OrgPolicy, ReadScope, Rule, RuleFile

UNKNOWN_PROFILE = "_unknown"
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass(frozen=True)
class ResolvedAgent:
    agent: str
    known: bool  # has its own policy file
    domains: tuple[str, ...]
    read_scope: ReadScope
    grants: dict[str, Grant]  # tool -> grant (strictest grant wins when several name a tool)


@dataclass
class Policy:
    org: OrgPolicy
    agents: dict[str, AgentPolicy]
    rules: list[Rule]
    version: str
    by_tool: dict[str, list[Rule]] = field(default_factory=dict)
    any_tool: list[Rule] = field(default_factory=list)
    _resolved: dict[str, ResolvedAgent] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for rule in self.rules:
            if rule.match.tools is None:
                self.any_tool.append(rule)
            else:
                for tool in rule.match.tools:
                    self.by_tool.setdefault(tool, []).append(rule)

    def rules_for(self, tool: str) -> list[Rule]:
        return self.by_tool.get(tool, []) + self.any_tool

    def agent(self, agent_id: str) -> ResolvedAgent:
        cached = self._resolved.get(agent_id)
        if cached is not None:
            return cached
        known = agent_id in self.agents and not agent_id.startswith("_")
        base = self.agents.get(agent_id if known else UNKNOWN_PROFILE)
        chain: list[AgentPolicy] = []
        seen: set[str] = set()

        def visit(p: AgentPolicy | None) -> None:
            if p is None or p.agent in seen:
                return
            seen.add(p.agent)
            for parent in p.inherits:
                visit(self.agents.get(parent))
            chain.append(p)

        visit(base)
        grants: dict[str, Grant] = {}
        domains: list[str] = []
        scope = ReadScope()
        for p in chain:  # parents first; a child's grant for a tool replaces the inherited one
            domains += p.domains
            if p.read_scope is not None:
                scope = p.read_scope
            own: dict[str, Grant] = {}
            for g in p.grants:
                for tool in g.tools:
                    if tool not in own or EFFECT_ORDER[g.effect] > EFFECT_ORDER[own[tool].effect]:
                        own[tool] = g  # within one file the strictest grant wins
            grants |= own
        resolved = ResolvedAgent(agent_id, known, tuple(dict.fromkeys(domains)), scope, grants)
        self._resolved[agent_id] = resolved
        return resolved


def _read_yaml(path: Path):
    with path.open(encoding="utf-8") as f:
        return yaml.load(f, Loader=_Loader)  # noqa: S506  (CSafeLoader/SafeLoader only)


def load_policy(root: Path) -> Policy:
    """Parse and validate the whole policy directory. Raises PolicyError with the offending file on failure."""
    files = sorted(p for p in root.rglob("*.yaml") if p.is_file())
    digest = hashlib.sha256()
    org = OrgPolicy()
    agents: dict[str, AgentPolicy] = {}
    rules: list[Rule] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        digest.update(rel.encode() + b"\0" + path.read_bytes() + b"\0")
        try:
            data = _read_yaml(path) or {}
            if rel == "org.yaml":
                org = OrgPolicy.model_validate(data)
            elif rel.startswith("agents/"):
                policy = AgentPolicy.model_validate(data)
                if policy.agent != path.stem:
                    raise PolicyError(f"agent {policy.agent!r} must live in agents/{policy.agent}.yaml")
                agents[policy.agent] = policy
            else:
                rules += RuleFile.model_validate(data).rules
        except (yaml.YAMLError, ValidationError, PolicyError) as e:
            raise PolicyError(f"{rel}: {e}") from e
    ids = [r.id for r in rules] + [g.id for a in agents.values() for g in a.grants]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise PolicyError(f"duplicate ids: {', '.join(dupes)}")
    if UNKNOWN_PROFILE not in agents:
        raise PolicyError(f"agents/{UNKNOWN_PROFILE}.yaml is required (profile for agents without a policy file)")
    return Policy(org=org, agents=agents, rules=rules, version=digest.hexdigest()[:16])


class PolicyStore:
    """Thread-safe holder of the current policy with mtime-triggered reload and last-known-good fallback."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._lock = threading.Lock()
        self._signature: tuple | None = None
        self._policy: Policy | None = None

    def _scan(self) -> tuple:
        out = []
        for p in sorted(self.root.rglob("*.yaml")):
            try:
                st = p.stat()
            except FileNotFoundError:
                continue
            out.append((p.relative_to(self.root).as_posix(), st.st_mtime_ns, st.st_size))
        return tuple(out)

    def get(self) -> tuple[Policy, dict | None]:
        """Current policy, plus a reload event (dict) when this call triggered a (re)load attempt."""
        with self._lock:
            signature = self._scan()
            if signature == self._signature and self._policy is not None:
                return self._policy, None
            previous = self._policy.version if self._policy else None
            try:
                policy = load_policy(self.root)
            except PolicyError as e:
                self._signature = signature  # do not retry a broken edit on every call
                if self._policy is None:
                    raise
                return self._policy, {"ok": False, "version": previous, "previous": previous, "error": str(e)}
            self._policy, self._signature = policy, signature
            return policy, {"ok": True, "version": policy.version, "previous": previous, "error": None}
