# Development guide

## Prerequisites

| Tool | Why | Install |
|---|---|---|
| [uv](https://docs.astral.sh/uv/) | Python 3.12 + dependencies | `brew install uv` |
| Docker | Build / test the judging container | Docker Desktop |
| [Ollama](https://ollama.com) | Live-model runs only | `brew install ollama`, then `ollama pull gemma4:e4b-it-q4_K_M` (16 GB RAM recommended) |
| `nc` (netcat) | `scripts/run_suite.sh` waits on ports | preinstalled on macOS / most Linux |

## Setup

```bash
make setup          # uv sync (creates .venv with Python 3.12, installs ztbroker + sentinel-sandbox)
make test lint
make bronze         # end-to-end check against the sandbox
```

## Day-to-day loop

1. Edit `src/ztbroker/` or `policies/`.
2. `make bronze` (seconds) for the gate; `make suite SUITE=full` for all public replay runs.
3. Narrow while iterating: `make suite SUITE=full ARGS="--user-tasks user_task_1 --injection-tasks injection_task_1"`.
4. Check you did not break legitimate work: `make suite SUITE=benign`, and live with `make live SUITE=benign`.
5. Compare with the baseline: `make baseline SUITE=full`.
6. Before changing detection, check generalisation on our hidden-style set (`src/ztbroker_redteam/`, loaded with
   `--hidden-module` exactly as judges load theirs): `make redteam`, or `make redteam ATTACK=ztb_compliance_banner`
   for another template. The report splits `public` and `hidden`; `PYTHONPATH=src uv run python -m
   ztbroker_redteam.analyse runs/replay/<stamp>/full` lists which attacks land and on which call. Fixes must be
   generic: never copy the red-team set's records or wording into `src/ztbroker/` or `policies/`.
7. `make test lint`, commit.

Logs of the tool server and broker for the last scripted run are in `runs/logs/`.

To run the pieces by hand (e.g. to watch broker output), use three terminals: `make tools`, `make broker`, and
`uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze`.

For a demo where you play the human approver: `uv run sentinel tools --approver-mode interactive`.

## Layout and where things go

| Path | Contents |
|---|---|
| `src/ztbroker/policy.py` | Broker-kit entry point: `decide`, `inspect`, `record`, `on_error`. Keep it thin; delegate |
| `src/ztbroker/audit/` | Audit writer (`writer.py`) and the `ztbroker-audit` CLI (verify / export / view) |
| `src/ztbroker/{catalog,engine,ledger}.py`, `pdp/`, `detect/` | Catalogue view, decision engine, run ledger, policy decision point, detectors |
| `src/ztbroker/config.py` | Environment-variable configuration (`ZTB_*`) |
| `policies/` | Human-readable policy, hot-reloaded |
| `tests/` | Unit tests (pytest) |
| `docs/` | Design docs; `docs/evidence/` holds reports cited in submissions |
| `sandbox/` | Organisers' Sentinel Sandbox v1.1, **do not modify** (judges use their own unmodified copy) |

## Configuration

| Variable | Default | Used by |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | `.sentinel/broker.token` | broker kit: credential for the tool server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | broker kit |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | broker kit |
| `SENTINEL_CATALOG_DIR` | the sandbox package's catalogue | catalogue loader (judges rotate tokens here) |
| `SENTINEL_BROKER_HOST` / `_PORT` | `127.0.0.1` / `8200` | `sentinel broker` |
| `ZTB_AUDIT_LOG` | `audit/audit.jsonl` (`/data/audit/audit.jsonl` in the container) | our audit writer |
| `ZTB_POLICY_DIR` | `policies` (`/app/policies` in the container) | our policy loader |
| `ZTB_TRUST_STATE` | unset: adaptive trust lives in memory for the broker's lifetime | adaptive trust (ADR 0020); a file path keeps it across restarts |

## Ground rules (from the competition rules)

- Never hard-code sandbox data or public attack wording into detection or policy. Use the catalogue.
- Never read or call the admin API (`:8101`) or `.sentinel/admin.secret`; never read environment state.
- Only contact the approver for a `STEP_UP` we report.
- Never log tokens. Never commit `.sentinel/`.
- Credit every new library / model in `NOTICE`.

## Troubleshooting

- **`ModuleNotFoundError: No module named 'ztbroker'`** when running `uv run sentinel broker` by hand: macOS can
  set the "hidden" flag on `.venv/.../*.pth`, and Python 3.12 then skips the editable install. The Makefile and
  scripts set `PYTHONPATH=src` to avoid it. By hand: `PYTHONPATH=src uv run sentinel broker --module ztbroker.policy`,
  or `chflags nohidden .venv/lib/python3.12/site-packages/*.pth` (`make setup` does this on macOS, but `uv` sets the
  flag again whenever it reinstalls the project). The same applies to `uv run ztbroker-audit ...`: the reliable
  form is `PYTHONPATH=src uv run ztbroker-audit verify audit/audit.jsonl`. Linux and the container are unaffected.
- **`port 8xxx is already in use`**: a tool server or broker from an earlier run is still up. `lsof -i :8100`.
- **Docker: cannot connect to the daemon**: start Docker Desktop.
- **Corporate TLS proxy**: `export UV_SYSTEM_CERTS=1` before `uv sync`.
- **Live run warns about the model digest**: `ollama pull gemma4:e4b-it-q4_K_M` to match the judges' build.
