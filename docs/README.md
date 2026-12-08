# Documentation

| Page | What it covers | Status |
|---|---|---|
| [competition.md](competition.md) | Rounds, scoring weights, deliverables, rules, deadlines | ✅ reference |
| [sandbox.md](sandbox.md) | The Sentinel Sandbox: agents, tools, resources, contracts, scoring gotchas | ✅ reference |
| [architecture.md](architecture.md) | Final broker design, trust boundaries, data flows, diagram | ✅ design |
| [threat-model.md](threat-model.md) | Threat register mapped to OWASP LLM 2026, OWASP Agentic 2026, MITRE ATLAS v2026.07 | ✅ design |
| [policy-model.md](policy-model.md) | Policy format, per-agent least privilege, rules, defaults, runtime changes | ✅ design |
| [decision-engine.md](decision-engine.md) | Signals, trust and risk scores, thresholds, STEP_UP vs BLOCK, explanations | ✅ design |
| [audit-trail.md](audit-trail.md) | Log format, signed hash chain + anchored head, verify / export / view | ✅ built (M1) |
| [soc-dashboard.md](soc-dashboard.md) | Real-time SOC console: live decisions, explanation cards, risk/trust, integrity badge, tamper demo | ✅ built (M10) |
| [failure-modes.md](failure-modes.md) | Fail-open / fail-closed per tool and component, with justification | ✅ design |
| [evaluation.md](evaluation.md) | How we benchmark, and the results | 🚧 M0 results (replay) + design probe |
| [references.md](references.md) | Research and standards the design cites | ✅ |
| [build-plan.md](build-plan.md) | Ordered, time-boxed milestones (Bronze first) and the red-team plan | ✅ plan |
| [proposal-outline.md](proposal-outline.md) | 5-page Technical Proposal structure and the demo video script | ✅ plan |
| [development.md](development.md) | Setup, running, testing, workflow, troubleshooting | ✅ |
| [submission-checklist.md](submission-checklist.md) | Everything each round's Drive folder must contain | ✅ |
| [decisions/](decisions/) | Architecture decision records (ADRs) | ongoing |

The organisers' own documentation is in [`../sandbox/docs/`](../sandbox/docs/): broker contract, audit
contract, metrics, student guide, and the full problem statement in `contest/`. **The contracts there are the
source of truth**; our pages summarise them.
