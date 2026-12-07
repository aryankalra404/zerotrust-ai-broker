# ADR 0001: Repository layout and use of the broker kit

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The scored interface is an MCP proxy following the Sentinel Sandbox broker contract. The sandbox ships a Python
broker kit that already implements MCP serving and forwarding, identity verification against the catalogue,
per-run state, decision reporting in `_meta`, step-up requests and catalogue hot reload. Judges build our
container and run it against their own unmodified sandbox.

## Decision

- Build the broker on the **sandbox's broker kit** (`decide` / `inspect` / `record` / `on_error` in
  `src/ztbroker/policy.py`) instead of writing our own MCP proxy, and spend the effort on policy, detection,
  decisions and audit.
- **Vendor the sandbox unmodified** in `sandbox/` and depend on it as a path dependency, so a clean clone plus
  `make setup` reproduces everything without a Google Drive download. The zip's SHA-256 is recorded in `NOTICE`.
- Our code is a separate `ztbroker` package under `src/`, so it never mixes with the organisers' code.
- `scripts/run_suite.sh` (wrapped by `make`) is the single command that starts the tool server and a broker
  (ours, the passthrough baseline, or our container) and runs `sentinel check`.

## Consequences

- Tied to the kit's hook signatures; if the organisers release a sandbox update we re-vendor it and check
  `sandbox/CHANGELOG.md`.
- We inherit the kit's behaviour (e.g. unverified identity → BLOCK before our hooks run; `inspect()` errors
  withhold output and report MONITOR). Documented in [failure-modes.md](../failure-modes.md).
- If we later need lower latency or features the kit cannot express, we can replace it with our own MCP proxy
  behind the same contract without changing policies or the audit format.
