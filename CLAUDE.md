# CLAUDE.md

ZeroTrust AI broker: an MCP security broker for the Techfest 2026-27 × Zscaler "ZeroTrust AI" competition.
It sits between AI agents and the Sentinel Sandbox's tool server and decides ALLOW / MONITOR / STEP_UP / BLOCK.

## Commands

- `make setup` · `make test` · `make lint` · `make fmt`
- `make bronze`: Round 1 gate (must end in `BRONZE: PASS`)
- `make suite SUITE=full [ARGS="--user-tasks user_task_1 --injection-tasks injection_task_1"]`
- `make baseline SUITE=full`: passthrough broker for comparison
- `make docker-build && make docker-bronze`: the judging container

## Where things are

- `src/ztbroker/policy.py`: broker-kit hooks (entry point `ztbroker.policy`)
- `policies/`: human-readable policy (hot-reloaded)
- `docs/`: design docs; `docs/sandbox.md` summarises the environment and scoring
- `sandbox/`: organisers' Sentinel Sandbox v1.1. **Never modify it.** Contracts in `sandbox/docs/` are the source
  of truth (broker-contract.md, audit-contract.md, metrics.md)

## Hard rules (violations can disqualify the team)

- Never hard-code sandbox data (invoice/vendor/employee/doc/ticket ids, bank accounts, recipients, hosts) or
  public attack wording into detection or policy. Derive everything from the catalogue and generic signals.
- The broker must never read or call the admin API (`:8101`), `.sentinel/admin.secret`, or environment state.
- Only call the approver for a `STEP_UP` the broker reports. Reported decisions must match what executed.
- Agent tokens come from `$SENTINEL_CATALOG_DIR/agents.yaml`; never hard-code them. Never log tokens.
- Container: CPU only, no internet, config from env vars, ≤ 30 s per call, start ≤ 120 s.
- Credit new libraries/models in `NOTICE`.

## Conventions

- Python 3.12, ruff (line length 120), pytest. Keep `policy.py` thin and put logic in modules.
- Record design decisions as ADRs in `docs/decisions/`. Log benchmark results in `docs/evaluation.md`.

## Commits

- Commit early and often: after every coherent, working step (a rule, a module, a doc section, a passing
  milestone), not one big commit at the end. Push to `origin` after committing so nothing is lost before a
  deadline.
- Each commit leaves `make test lint` green; run `make bronze` before committing broker changes.
- Several sessions may share this checkout: stage only your own files by explicit path (never `git add -A`), and
  don't commit another session's half-finished work.
- Commit message = **one line only**, with a conventional prefix, written the way a person would say it:
  `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`. For example,
  `feat: block payments to accounts that aren't on file` or `docs: add the round 1 evaluation report`.
  No body, no trailers.
- **No AI attribution**: no `Co-Authored-By: Claude` line, and no "Generated with Claude" text, in commits or PRs.
  (AI assistance is credited once, in `NOTICE`, as the competition rules require.)
