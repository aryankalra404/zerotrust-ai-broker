# ZeroTrust AI Broker

An open-source **inline MCP security broker** for autonomous AI agents, built for
**ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay × Zscaler).

> *"Can this AI agent be trusted to perform this action on this resource right now — and can you enforce,
> explain, and prove that decision?"*

```
agent (runner) ──MCP──►  ztbroker  ──MCP──►  Acme Global tool server (Sentinel Sandbox)
                   verify identity · decide · inspect · audit
```

The broker sits between the five Acme Global agents (Finance, HR, Cloud Ops, Security Investigator, Customer
Support) and their 26 tools. For every call it verifies the agent's identity, decides **ALLOW / MONITOR /
STEP_UP / BLOCK** with a plain-language explanation, inspects what the agent reads back, and writes a
tamper-evident audit record.

## Status

| Area | State |
|---|---|
| Repo, tooling, sandbox, container | ✅ set up |
| Broker (`src/ztbroker/`) | ✅ M0: least privilege, integrity and data-flow rules (generic, catalogue-driven) |
| Design (threat model, policy, decision engine, audit, ADRs) | ✅ written: see [docs/build-plan.md](docs/build-plan.md) |
| Policy files (`policies/`) | ✅ five agents, `_base`, `_unknown`, rules; hot-reloaded |
| Detection, decision engine | ✅ M0 (DLP over a run ledger, risk/trust score); 🚧 provenance, injection detector |
| Audit log + `ztbroker-audit verify` | ✅ M1: hash chain + Ed25519 per record + signed head; `AUDIT: PASS` incl. truncation |
| Bronze milestone (`BRONZE: PASS`) | ✅ replay, [evidence](docs/evidence/2026-12-07_bronze_replay_m0.txt) |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) (it installs Python 3.12 for you). Docker is needed only for the
container build; [Ollama](https://ollama.com) only for live-model runs.

```bash
make setup      # uv sync: installs the broker and the vendored Sentinel Sandbox
make bronze     # starts the tool server + our broker, runs `sentinel check --suite bronze`, cleans up
```

Or run the three pieces yourself, in three terminals:

```bash
uv run sentinel tools                                              # 1. Acme Global tool server + approver
uv run sentinel broker --module ztbroker.policy                    # 2. our broker on :8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # 3. score it
```

Results land in `runs/` (`report.json` plus one JSON file per run).

## Common commands

| Command | What it does |
|---|---|
| `make setup` | Install dependencies |
| `make test` / `make lint` | Unit tests / ruff lint + format check |
| `make bronze` | Bronze suite in replay mode (Round 1 gate) |
| `make suite SUITE=full` | Any suite: `bronze`, `smoke`, `benign`, `full` |
| `make baseline` | Same suite against the sandbox's passthrough broker, for comparison |
| `make live SUITE=smoke` | Live run with `gemma4:e4b-it-q4_K_M` via Ollama |
| `make audit-test` | The judges' audit-log tamper test against our verify command |
| `make dashboard` | Real-time SOC console on http://127.0.0.1:8300 (read-only, tails the audit log) |
| `make docker-build` / `make docker-bronze` | Build the judging container / run Bronze against it |

## SOC dashboard

`make dashboard` starts a read-only console on <http://127.0.0.1:8300> that tails the signed audit log and updates
as decisions happen. It leads with the outcome: threats stopped, injections neutralised, blocks in clean runs,
unverified callers and broker overhead. Below that, each attacked run is one incident whose attack path (injection
point → hijacked call → rule, reason, fix, OWASP / ATLAS mapping) opens in one click. It also has the full decision
table, the rules that intervened, threat coverage, per-agent trust, and a live audit-integrity badge that turns red
with the exact record when a line is tampered with (`make tamper-demo`). Press `P` for presenter mode. Standard
library only, no internet. See [docs/soc-dashboard.md](docs/soc-dashboard.md).

![SOC dashboard](docs/img/soc-dashboard.png)

## Repository layout

```
src/ztbroker/        our broker (policy.py is the entry point the broker kit loads)
policies/            human-readable least-privilege policy (hot-reloaded)
tests/               unit tests
scripts/             run_suite.sh: one-command tool server + broker + check
docs/                design docs, competition notes, submission checklist
sandbox/             Sentinel Sandbox v1.1, vendored UNMODIFIED (organisers' code, MIT)
Dockerfile           the broker container judges build and run
```

## Documentation

Start at [docs/README.md](docs/README.md). Key pages:

- [Competition brief](docs/competition.md): rounds, scoring, deliverables, rules
- [Sandbox notes](docs/sandbox.md): agents, tools, resources, contracts and gotchas
- [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Policy model](docs/policy-model.md)
- [Decision engine](docs/decision-engine.md) · [Audit trail](docs/audit-trail.md) · [Failure modes](docs/failure-modes.md)
- [SOC dashboard](docs/soc-dashboard.md)
- [Evaluation](docs/evaluation.md) · [Development guide](docs/development.md) · [Submission checklist](docs/submission-checklist.md)

## Container

```bash
docker build -t ztbroker .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -v "$PWD/audit:/data/audit" \
  -v "$PWD/.ztbroker/keys:/data/keys" \
  ztbroker
```

The container serves MCP on `0.0.0.0:8200/mcp`, reads configuration only from environment variables, needs no
internet at run time, and writes its audit log to `/data/audit/audit.jsonl` with the signed head in
`/data/audit/audit.jsonl.head`. The signing key lives in `/data/keys` (mount it to keep one log across restarts;
optional) and its fingerprint is printed at start. Verify a collected log with only the public key in it:

```bash
uv run ztbroker-audit verify audit/audit.jsonl            # exit 0 if intact, 1 + first bad record otherwise
uv run ztbroker-audit view audit/audit.jsonl --decision BLOCK
uv run ztbroker-audit export audit/audit.jsonl --format ocsf --out audit.ocsf.ndjson
```

On macOS, if these fail with `No module named 'ztbroker'`, prefix them with `PYTHONPATH=src` (see
[docs/development.md](docs/development.md#troubleshooting)).

## Credits and license

MIT, see [LICENSE](LICENSE). Third-party components and credits are listed in [NOTICE](NOTICE).
The Sentinel Sandbox (© Zscaler, Inc., MIT) is built on [AgentDojo](https://github.com/ethz-spylab/agentdojo)
(MIT, ETH Zurich). AI-assisted development (Claude) is used and credited per the competition rules.
