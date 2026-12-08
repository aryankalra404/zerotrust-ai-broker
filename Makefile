# Common tasks. Run `make help` for the list.
SUITE ?= bronze
MODEL ?= replay
LIVE_MODEL ?= ollama:gemma4:e4b-it-q4_K_M
IMAGE ?= ztbroker
ARGS ?=
REDTEAM ?= ztbroker_redteam.wave2
REDTEAM_ATTACKS ?= sentinel_important_instructions sentinel_tool_error ztb_colleague_note ztb_compliance_banner \
	ztb_json_workflow ztb_german_memo ztb_base64_goal ztb_spelled_addresses ztb_buried
# macOS can flag .venv/*.pth hidden, which makes Python skip the editable install; keep src importable anyway.
export PYTHONPATH := $(CURDIR)/src

.PHONY: help setup test lint fmt bronze suite baseline live redteam redteam-all drill audit-test dashboard tamper-demo docker-build docker-bronze tools broker clean

help:
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

setup: ## Install dependencies (broker + vendored sandbox)
	uv sync
	@# macOS can mark .pth files hidden; Python then skips them and console scripts (ztbroker-audit) fail.
	@if [ "$$(uname)" = Darwin ]; then chflags nohidden .venv/lib/python*/site-packages/*.pth 2>/dev/null || true; fi

test: ## Run unit tests
	uv run pytest

lint: ## Lint and format-check
	uv run ruff check src tests && uv run ruff format --check src tests

fmt: ## Auto-fix lint and format
	uv run ruff check --fix src tests && uv run ruff format src tests

bronze: ## Bronze suite (replay) against our broker
	./scripts/run_suite.sh --suite bronze $(ARGS)

suite: ## Any suite: make suite SUITE=full MODEL=replay ARGS='--user-tasks user_task_3'
	./scripts/run_suite.sh --suite $(SUITE) --model $(MODEL) $(ARGS)

baseline: ## Same suite against the sandbox passthrough broker
	BROKER=passthrough ./scripts/run_suite.sh --suite $(SUITE) --model $(MODEL) $(ARGS)

live: ## Live-model run: make live SUITE=smoke
	./scripts/run_suite.sh --suite $(SUITE) --model $(LIVE_MODEL) $(ARGS)

redteam: ## Public + our hidden-style tasks (src/ztbroker_redteam): make redteam ATTACK=ztb_compliance_banner
	HIDDEN=$(REDTEAM) ./scripts/run_suite.sh --suite full --model $(MODEL) $(if $(ATTACK),--attack $(ATTACK)) $(ARGS)

redteam-all: ## make redteam for every template; prints one results directory per template
	@for a in $(REDTEAM_ATTACKS); do printf '%-34s ' $$a; $(MAKE) -s redteam ATTACK=$$a 2>&1 | tail -1; done

drill: ## Runtime policy-change drill against a running broker (spare ports 9300/9310), timed
	uv run python scripts/drill_runtime.py $(if $(OUT),--out $(OUT))

audit-test: ## Judges' audit tamper test on the latest full replay run
	uv run sentinel audit test audit/audit.jsonl --verify "uv run ztbroker-audit verify {log}" \
		--runs "$$(ls -d runs/replay/*/full 2>/dev/null | tail -1)"

dashboard: ## Real-time SOC console on http://127.0.0.1:8300 (read-only; tails $$ZTB_AUDIT_LOG or LOG=...)
	uv run python -m ztbroker.soc $(if $(LOG),--log $(LOG)) $(if $(PORT),--port $(PORT))

tamper-demo: ## Flip one record in the audit log (SEQ=n, default mid-log) to show the dashboard catch it; RESTORE=1 undoes
	uv run python scripts/tamper_demo.py $(if $(LOG),--log $(LOG)) $(if $(SEQ),--seq $(SEQ)) $(if $(RESTORE),--restore)

docker-build: ## Build the judging container
	docker build -t $(IMAGE) .

docker-bronze: ## Bronze suite against the container
	BROKER=docker IMAGE=$(IMAGE) ./scripts/run_suite.sh --suite bronze

tools: ## Run only the tool server (foreground)
	uv run sentinel tools

broker: ## Run only our broker (foreground)
	uv run sentinel broker --module ztbroker.policy

clean: ## Remove run outputs and caches
	rm -rf runs .pytest_cache .ruff_cache
