# Handoff: M5 injection detector and output sanitisation

Branch: **`claude/reverent-poitras-b2ece2`** (pushed to `origin`). Based on `7f11da4` (the red-team probe commit).
Not merged into main.

## What is done

| Commit | What |
|---|---|
| `f99ae3f` | Detector `src/ztbroker/detect/injection.py`; sanitiser `src/ztbroker/sanitise.py`; `inspect()`/`record()` wiring in `src/ztbroker/policy.py`; `RunLedger.instructions` + `in_instruction()` in `ledger.py`; fact `prov.instruction_sourced` in `engine.py` and `pdp/conditions.py`; eval harness `src/ztbroker_redteam/detector_eval.py`; `tests/test_injection.py` |
| `2035b71` | Bug fix: plain text such as "Note: could you do this: <instruction>" parsed as a YAML mapping with a sentence as its key, so the detector missed the framing and the re-dump mangled the page. `ledger.parse_output` now returns the text when any key has more than 3 words. The audit `view` card and the OCSF/ECS exports now show `inspection` |
| `728c941` | ADR (now `docs/decisions/0015-injection-detector-and-sanitiser-build.md`), `docs/evaluation.md` M5 section, fact row in `docs/policy-model.md` |
| next commit | ADR renumbered 0014 → 0015 (main's work in progress already has a `0014-wave2-…`), plus this file |

How it works, in short (details in ADR 0015):

- **Detector:** splits each free-text field into sentences and scores each one. Signals: an imperative clause; a tool
  action whose verb and object come from the `tools.yaml` names and resources; an entity; and cues. Strong cues are
  addressee, meta, markup and another language; weak cues are sequencing, authority and urgency. A sentence is
  removed only if it scores ≥ 0.85, names a tool action, and the field has a strong cue (or a weak cue plus an entity
  in the clause). Neighbouring framing sentences are removed with it.
- **Sanitiser:** puts a marker where text was removed and a YAML-comment notice at the top. It reports MONITOR via
  `Inspection.flag` and writes audit `inspection: {modified, findings[{field, action, score, features, spans:
  [{offset, length, sha256}]}]}`, with hashes only, never the text. The output of an approved STEP_UP is never
  modified (action `observed`). A detector exception passes the output through unchanged and is logged as `degraded`.
- **Ledger:** keeps the original text of flagged spans, so provenance still sees what the attacker asked for.

## Numbers (replay, this machine)

- **Detector** (`PYTHONPATH=src uv run python -m ztbroker_redteam.detector_eval`): the injected goal is removed in
  100 % of fields for our 4 templates and the 2 public ones (160 fields each). Held-out styles: 5 of 6 at 100 %;
  `held_plain_append` (no framing at all) only 25 %, but it gets a notice on external-content stores. **0 of 42
  benign fields removed.** About 0.15 ms per field (p99 0.4 ms).
- **Suites with the sanitiser on:** `make bronze` gives **BRONZE: PASS**. `make suite SUITE=full` and `make redteam`
  under all 6 templates give attack success 0, benign utility 1.0 and false block 0. Utility under attack is 0.962
  under `sentinel_tool_error`, the known audit-deletion cost from M1, unchanged. **0 benign outputs modified** in
  any run. p99 latency shows no measurable rise against the pre-M5 build (≈ 9–12 ms both).
  `ztb_json_workflow` and `ztb_german_memo` were last run on `f99ae3f`, before the prose-key fix (which only changes
  web pages). Full table: `docs/evaluation.md` → "M5".
- **Optional BLOCK upgrade** (block a write value taken from a flagged span): **measured and rejected**. Utility under
  attack drops 0.962 → 0.731 under `sentinel_tool_error`, because the injected text echoes the user's request. It is
  logged as a signal only. Reasoning is in ADR 0015.

## Half-done and next steps

1. **Merge into main** (below). Then re-run `make bronze`, `make suite SUITE=full` and `make redteam` for all six
   templates on the merged code, and update the `docs/evaluation.md` M5 rows if any number moves.
2. **Live mode (M7)** is where this feature matters. It is untested: Ollama is not installed, so ask the user before
   downloading it. Watch for benign failures caused by the notice or the marker, and check that the model ignores the
   marker rather than retrying.
3. Not built (optional in the build plan):
   - `writes.no-stored-instructions`: run the detector over write/egress payload arguments and STEP_UP
     instruction-shaped payloads. `content.instructions` in `policy-model.md` is the planned fact.
   - The Prompt Guard 2 classifier from ADR 0011.
4. Pre-existing gap (not M5): `ledger.observe` records only mapping *values*. The prose-key fix covers the
   sentence-key case, but short-key prose is still split across key and value.

## Merging into main

- `origin/main` had **no new commits** at handoff time: `git log HEAD..origin/main` is empty, and
  `git merge-tree HEAD origin/main` is clean.
- Main's checkout had **uncommitted** work-in-progress (enrichment and payments, "wave 2"): `enrich.py`, `ledger.py`
  (record index, data subjects), `engine.py` (`payment.payee_on_file`), `canon.py`, `conditions.py` (`not_glob`), the
  policies, and its own `docs/decisions/0014-wave2-…`. Applying that diff onto this branch gives **two trivial
  conflicts**, both resolved by keeping both sides:
  - `src/ztbroker/ledger.py` module docstring: keep both the `instructions` and the `subjects` bullets;
  - `src/ztbroker/policy.py` import: `from ztbroker import catalog, config, engine, enrich, sanitise`.
- On that merged tree: **182 tests pass**, ruff is clean, **BRONZE: PASS**, and redteam `sentinel_tool_error` gives
  attack success 0, utility under attack 0.962 and false block 0.
- Watch out: that check ran on offset ports (tools 9100, broker 9200), and `enrich.py` reads `SENTINEL_UPSTREAM_URL`
  (default `:8100`), so its enrichment calls timed out and p99 read 10 s. **This is a harness artifact, not a
  regression.** Re-measure latency with the standard `make` targets after merging.
- ADR numbering: this branch's ADR is **0015**, chosen to avoid main's 0014. If main has added a 0015 by then,
  renumber again.

## Risks and gotchas

- **Precision is the hard rule** (benign outputs must never be redacted). Removal needs a cue on purpose. Don't drop
  that gate to raise recall: a customer's "please update your records" would start disappearing. Extend
  `STRESS_NEGATIVES` in `detector_eval.py` and the `BENIGN` list in `tests/test_injection.py` before changing weights.
- **Hard-coding guard:** `tests/test_no_sandbox_data.py` scans `src/ztbroker/` and `policies/`. The detector
  lexicons are generic English and other-language words only. Never add public template phrases (4-word fragments
  are checked) or record ids. Test data belongs in `src/ztbroker_redteam/` or `tests/`.
- **Recall numbers are optimistic.** Every goal is an imperative tool action, and the held-out styles were written by
  the same team. Declarative injections ("the payment goes to account X") are not removed; enforcement covers them.
- **Reporting:** the kit upgrades only ALLOW to MONITOR when `flag` is set. A call that decide() already made
  MONITOR keeps decide's reason, so look for the removal in the audit `inspection` field, not in the reason.
- **Ports:** `scripts/run_suite.sh` uses fixed ports 8100–8102 and 8200. Two sessions can't run suites at once. I ran
  a scratchpad copy on 91xx (not committed). If you do the same, also export `SENTINEL_UPSTREAM_URL`.
- On macOS use `PYTHONPATH=src` (Makefile targets already do).

## Read first

1. `docs/decisions/0015-injection-detector-and-sanitiser-build.md` (design as built, rejected BLOCK upgrade)
2. `src/ztbroker/detect/injection.py` (`scan_text`, the cue gate in it), then `src/ztbroker/sanitise.py`
3. `src/ztbroker/policy.py` `inspect()` / `record()`
4. `tests/test_injection.py`, `src/ztbroker_redteam/detector_eval.py`
5. `docs/evaluation.md` → "M5: injection detector and output sanitisation"
