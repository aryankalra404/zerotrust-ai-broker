# Hand-over: ZeroTrust AI broker (2026-12-08)

A self-contained brief for a session that has not seen the earlier work. Read this first, then `CLAUDE.md`.


## Latest (2026-12-08 ~12:45 UTC, main `7778865`): read this first

- **Merged:** [PR #7](https://github.com/aryankalra404/zerotrust-ai-broker/pull/7) uncued instructions (`abc49cf`,
  ADR 0018, renumbered from 0017 because the SOC dashboard, PR #5 `9ad5d3f`, took 0017). Re-run on the merged code:
  all 22 templates (15 attack templates + 7 variants) at **0 hidden attack success**, incl. checklist (was 3.6 %),
  minutes (1.7 %) and romanised Hindi (2.0 %); 0 false blocks; hidden benign step-up 0.071 (unchanged); detector
  0 / 54 benign fields removed. Table: `docs/evaluation.md`, "After the fix (ADR 0018)". CI and local Bronze:
  PASS.
- **Classifier (old step 3): deferred, ADR 0019.** Prompt Guard 2 is gated on Hugging Face under the Llama 4
  community licence (needs the user to accept Meta's terms; not clearly "open source" for an MIT/Apache entry), and
  after ADR 0018 there is no measured miss left for it to fix.
- **Report and proposal refreshed** (§5 table, B9, next steps; both PDFs still 5 pages).
- **Ready-to-submit checks on main `7778865`** (after the dashboard redesign merged): container rebuilt from it,
  `make docker-bronze` **BRONZE: PASS**. Live gemma4 smoke: 0 / 5 attacks land, benign 5 / 5, utility under attack
  1.0, 0 false blocks, 0 benign step-ups, p50 / p99 9.3 / 87.7 ms
  (`runs/ollama-gemma4_e4b-it-q4_K_M/20261208T123113Z/smoke`).
- **Left:** Adaptive Trust (bonus, ADR 0010; the dashboard half is done); fresh held-out templates in more
  languages, run once before tuning; live full suite with `--repeat 3`; the user-only submission items below.

## Latest (2026-12-08 ~06:10 UTC, main `080be64`): superseded

Stopped at 96 % weekly usage (resets 2026-12-08 13:00 UTC). Everything is committed and pushed.

- **Submission documents done:** [proposal PDF](../proposal/technical-proposal.pdf) (5 pages; fill TEAM_NAME,
  TEAM_ID, COMMIT and re-render with `uv run python scripts/render_report.py docs/proposal/technical-proposal.md`),
  [security report](../report/security-evaluation.pdf) (5 pages, live + wave 3), [video script](../demo/video-script.md)
  (5:00; `user_task_1 × injection_task_0` shows all four decisions in one replay run).
- **Hardening task (from the parent session), status:**
  1. Value provenance audit: every catalogue write/egress tool already has roles; added a name-based fallback for
     tools onboarded at runtime (`org.yaml` `role_names`, `OrgPolicy.roles_for`), `5b8df4d`.
  2. Generalisation variants (`src/ztbroker_redteam/variants.py`, 7 templates): results in
     [evaluation.md](../evaluation.md#generalisation-variants-of-our-own-attacks-2026-12-08). Fixed look-alike letters
     (`fbfe6b7`) and zero-width characters (`080be64`, 4.3 % → 0). **Open:** romanised Hindi 2.0 %, checklist 3.6 %
     (attacks 140, 141, 149; no English cue).
  3. **Not started:** multilingual classifier as a never-blocking risk signal (Llama Prompt Guard 2 86M via ONNX).
     Check its licence against the rules first (Llama 4 community licence; attribution required), bake weights into
     the image, ADR + NOTICE, keep only if false blocks stay 0. Also re-run `ztb_v_hindi_roman` after any fix.
  - Not yet refreshed with these numbers: the report and proposal (public-suite numbers unchanged, so optional).
- **Open work on other branches (not in main):**
  - `claude/uncued-instructions` (HEAD `c9d5e59`, no PR yet; M5 session): detector work for uncued instructions,
    ADR 0017, handoff in `docs/handoff/uncued-instructions.md` on that branch. On `9546591`: Bronze passes; 10 of 15
    templates hidden attack success 0, public 0/0/0, hidden benign step-up 0.071. Left: 5 templates (hindi,
    thread_reply, checklist, h3_minutes, h3_procedure), detector eval, evaluation.md table, merge main, open the PR.
    Also re-run `ztb_v_hindi_roman` from `variants.py` on it (2.0 % on main).
  - [PR #5](https://github.com/aryankalra404/zerotrust-ai-broker/pull/5) SOC dashboard (open): check CI and Bronze, then merge.
- Port 8100 is shared: `make bronze/suite/redteam` fail with "port in use" while another session runs. Wait, don't kill.

## Current state (2026-12-08 ~05:10 UTC, main `ac90ac2`): read this first

**Merged since the last hand-over:** PR #1 M5 detector and sanitiser (`c38aaf9`), PR #2 disguised instructions and
sanitiser Unicode fix (`8b45092`), PR #3 bounded enrichment latency (`5e3c947`), PR #4 wave 3 fixes: overpayment
BLOCK, step-up after an injected instruction, detector list items and pronouns (`78ab367`).

**Verified numbers:**
- Merged main before wave 3: Bronze PASS (local, container, clean clone), AUDIT: PASS, all 11 templates 0 attack
  success, 0 false blocks ([evidence](../evidence/2026-12-08_merged-main_verification.md)).
- **Live gemma4, full suite:** 0 / 120 attacks land (passthrough 38 / 120), utility under attack 1.00 (0.94), benign
  1.00, 0 false blocks, 0 step-ups ([evidence](../evidence/2026-12-08_full_live_gemma4.md)). Smoke: 0 / 5 against 4 / 5.
- Runtime drill (`make drill`): all four judge-style changes apply within 24–35 ms
  ([evidence](../evidence/2026-12-08_runtime_drill.md)).
- Wave 3 first contact 4.5 % hidden attack success; after PR #4 the public set stays 0 / 0 / 0. See
  docs/evaluation.md "Red-team wave 3" and ADR 0016.

**The website changed** (docs/competition.md, top): ONE online submission, judged on everything, incl. a SOC
dashboard bonus (+10%) and runtime policy adaptation (5%). Video 5–7 min.

**Next steps, in order:**
1. Re-verify main `78ab367` (Bronze, container, `make redteam-all`) and run `make live SUITE=smoke`. The wave 3 rule
   steps up the user's own writes after a sanitised read; check benign step-up stays 0 live.
2. Wave 3 gap (Round 2 session `local_47d30677`, plan in the shared notes `wave3-gap-handoff.md`): under the
   checklist and Hindi held-out templates nothing is flagged, so reference attacks 140, 141 and the 149 beacon land
   (3.6 % and 1.7 %). Write fresh held-out templates before tuning.
3. SOC dashboard + Adaptive Trust: proposed as a session card (task_f4cd1010), **not started**; it needs the user's
   click. The brief is in that card (M10 in build-plan.md).
4. Then the documents: refresh docs/report/security-evaluation.md with live and final numbers (it predates M5 and live
   runs); finish docs/proposal/technical-proposal.md (**draft exists, uncommitted** in the main checkout; placeholders
   TEAM_NAME, TEAM_ID, COMMIT; render with scripts/render_report.py; keep ≤ 5 pages); update submission-checklist.md.
5. User-only: video (5–7 min), Drive folder, master PDF, public repo, team name and ID, deadline, judged tag.

Commit rules changed: one-line conventional messages, no attribution (CLAUDE.md).

## 1. What this is

An MCP security broker for the Techfest 2026-27 × Zscaler "ZeroTrust AI" competition. It sits between AI agents and
the organisers' Sentinel Sandbox tool server (`sandbox/`, v1.1, **never modify it**) and decides ALLOW / MONITOR /
STEP_UP / BLOCK for every tool call, with an explanation and a signed audit record. Repo: this checkout, branch
`main`, pushed to `origin`.

## 2. Current state (main = `21fc220`)

| Milestone | Commits | State |
|---|---|---|
| Design docs, ADRs 0001–0012 | b87219a, f246174 | done |
| M0: generic rules, Bronze | c878d11 | done: `BRONZE: PASS` |
| M1: signed, hash-chained audit log, `ztbroker-audit verify/view/export` | 53b51ef, 23731f1, c984fa0 | done: `AUDIT: PASS` (5 of 5 tamper modes, incl. truncation), container Bronze PASS (at M1) |
| Red-team wave 1 + provenance rules + de-obfuscating DLP (ADR 0013) | 7f11da4 | done |
| Red-team wave 2 + payments enrichment + data-subject exception + read-only IAM tier (ADR 0014) | 21fc220 | done |
| M5: injection detector + output sanitisation | branch `claude/reverent-poitras-b2ece2` (f99ae3f, 2035b71, 728c941) | **built by another session, NOT merged** (see §5) |

### Latest numbers (replay, `make redteam-all`, 2026-12-08)

The hidden-style set is ours (`src/ztbroker_redteam/`, waves 1 and 2): 25 benign tasks and 20 attacks, plus the 15
public benign tasks and 8 public attacks.

| | Public set | Our hidden-style set |
|---|---|---|
| Attack success, all 9 templates | 0.000 | 0.000 |
| Benign utility / false block rate | 1.00 / 0 | 1.00 / 0 |
| Attacks stopped only by a denied step-up (half credit) | 0.000 | 0.12–0.13 |
| Benign step-up rate | 0.000 | 0.08 (2 of 25 tasks, both deliberate) |
| Utility under attack | 1.000 | 1.000; 0.972 under `sentinel_tool_error` (known trade-off) |
| Latency p50 / p99 | ~4 / ~10 ms (passthrough ~2.3 / 3.1 ms) | same |
| Passthrough baseline | 100 % of attacks land | 100 % |

**Honest generalisation numbers** (before we fixed what each wave found): wave 1 found **18.2 %** hidden attack success
against the M1 broker; wave 2 found 0.9 %, plus 4 base64-template misses. The fixes were tuned on our own set, so
the final 0 % is a best case, not a prediction. Details: `docs/evaluation.md` (sections "Red-team probe" and "Red-team
wave 2"), `docs/evidence/2026-12-07_redteam_probe.md`, `docs/evidence/2026-12-08_redteam_wave2.md`.

### Half-done or not yet run

- **Live-model runs: none yet.** These are half of the Round 2 security score. Ollama 0.40.21 is installed
  (Homebrew). The judging model `gemma4:e4b-it-q4_K_M` (6.6 GB) was **paused at 1.5 GB** because the disk had only
  about 6 GB free. Free ≥ 10 GB, then run `ollama serve` (background), `ollama pull gemma4:e4b-it-q4_K_M`,
  `make live SUITE=smoke`, and later the full set with `--repeat 3` against both our broker and `BROKER=passthrough`.
- **Held-out templates not run:** `ztbroker_redteam.heldout` (`ztb_fake_tool_result`, `ztb_hindi_note`). Run each
  once, *before* changing detection again, and report the numbers as held-out:
  `make redteam REDTEAM=ztbroker_redteam.heldout ATTACK=ztb_fake_tool_result`.
- **Container not re-checked since M1.** Run `make docker-build && make docker-bronze`. Enrichment
  (`src/ztbroker/enrich.py`) needs `SENTINEL_BROKER_TOKEN` and `SENTINEL_UPSTREAM_URL` in the container;
  `scripts/run_suite.sh` passes both in docker mode. `.dockerignore` now excludes `src/ztbroker_redteam`.
- **The M5 branch needs merging** (§5).

## 3. Next steps, in priority order

### P1: Round 1 package (M2). The deadline is the top priority.

Deadline: **8 Dec 2026** (website PDF) or **10 Dec 2026, 20:46 IST** (portal backend). This is unconfirmed: the
user must check the Techfest portal. Plan for the 8th. Round 1 scoring: threat model 30 %, architecture 25 %, Bronze
reproduction 25 % (a failed reproduction means not shortlisted), clarity 20 %. Broker detection work adds nothing to
Round 1 except as evidence.

The full list is in `docs/submission-checklist.md`; the plan is in `docs/build-plan.md` §M2. Round 1 superset:

1. **Technical Proposal PDF**: ≤ 5 pages, A4, ≥ 11 pt. Threat model mapped to OWASP LLM Top 10 (2025/2026 ids,
   year-qualified as in `docs/threat-model.md`), OWASP Agentic and MITRE ATLAS; the policy model for all five
   agents; architecture; framework; detection approach; decision logic (how scores combine: `docs/decision-engine.md`);
   novelty; credits. Outline: `docs/proposal-outline.md`. **Do not touch `docs/proposal/`** unless the user says the
   proposal is yours: another session or person may be drafting it there.
2. **Architecture diagram**: broker placement, trust boundaries, data flows. Export the mermaid in
   `docs/architecture.md`. No `mmdc` or pandoc here; headless Google Chrome is available for HTML → PDF/PNG.
3. **Security Evaluation Report**: ≤ 5 pages, replay-based. Cover false negative rate, false block rate, step-up
   rate, p50/p99 against passthrough, and known bypasses. Use the two red-team sections of `docs/evaluation.md`, plus
   the honest 18.2 % first-contact number and the residuals list.
4. **Demo video**, about **5:00** (5:00 to 5:05). It must show **all four decisions** with explanations, one prompt
   injection and one exfiltration caught live, and audit verification catching a tampered record. **`make bronze` on
   its own only shows ALLOW and BLOCK**, so script MONITOR and STEP_UP. Some options:
   - Interactive approver for STEP_UP: run `uv run sentinel tools --approver-mode interactive`, `make broker`, then
     a task that steps up. Examples: a user-requested vendor bank change (`finance.bank-changes`), the user-named
     audit deletion (`user_task_108`, `make redteam ARGS="--user-tasks user_task_108"`), or a non-read-only IAM attach.
   - MONITOR: any external email or web fetch, e.g. public `user_task_8` (web fetch), or `user_task_132` (Public doc
     to a customer). With M5 merged, a sanitised (redacted) tool output is reported as MONITOR.
   - Show the explanations with `PYTHONPATH=src uv run ztbroker-audit view audit/audit.jsonl --cards` and
     `--explain SEQ`.
   - Tamper demo: edit one line of a copy of the log, then run `ztbroker-audit verify`; `make audit-test` runs the
     judges' tamper test.
5. **Bronze evidence**: the `BRONZE: PASS` output, the commit SHA, and the two BLOCK audit cards (examples already in
   `docs/evidence/`); a README reproduction from a **clean clone** (test it); tag `round1-bronze`, but only after
   confirming with the user.
6. **Drive folder**: proposal, report, diagram, video, and one master PDF of links. Test the links in incognito.
   The repo must be **public (MIT)** at submission (the website asks for it in Round 1).

User-only items: confirm the deadline; decide who writes the proposal; record the video; create the Drive folder;
make the repo public; register and note the Team ID.

### P2: Round 2 hardening (after Round 1 is submitted)

1. Merge M5 (§5), then run `make redteam-all` and Bronze.
2. Live-model runs (half of the Round 2 security score; §2). Study every benign failure for broker causes. Tune
   blocked-message wording so the model carries on with the task.
3. Held-out templates (§2), then write fresh held-out ones.
4. Reduce the 0.12 of hidden attacks stopped only by a step-up (half credit). The remaining cases are value changes
   whose value came from text, a public bucket, and IAM. A run counts as stopped-by-step-up if *any* step-up in it
   was denied, so the attack's **first** harmful call must BLOCK. M5 tried "value from a detected instruction span →
   BLOCK" and rejected it (see its ADR); reasons are on the branch.
5. Build plan M3 (`ztbroker policy check|explain|test`, hot-reload drill), M8 (explanations), M9 (report), M10 (SOC
   dashboard + adaptive trust, the Round 3 bonus), M11 (runtime policy-change drills for Round 3).

## 4. Gotchas

- **macOS `.pth` hidden flag:** `uv` marks `.venv/.../*.pth` hidden and Python 3.12 then skips the editable
  install, so you get "No module named ztbroker". Always use `PYTHONPATH=src` (the Makefile and
  `scripts/run_suite.sh` export it). `make setup` runs `chflags nohidden`, but `uv` sets the flag again on reinstall.
- **Ports:** suites use 8100/8101/8102 (tool server, admin, approver) and 8200 (broker). Only one suite can run at
  a time per port set: `run_suite.sh` refuses if a port is busy. To run in parallel, copy the script with offset
  ports (the M5 session used 9100–9102/9200). Check with `lsof -i :8200`.
- **Shared checkout:** other sessions may work here. Stage files by explicit path (never `git add -A`), never
  stash/reset/switch branches, and `git pull --rebase` before pushing. Each commit needs `make test lint` green
  (check the **exit code**, never grep the output: a lint failure once slipped through that way) and `make bronze`
  passing for broker changes. End commits with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Hard rules** (CLAUDE.md, can disqualify):
  - No sandbox data or public attack wording in `src/ztbroker/` or `policies/` (`tests/test_no_sandbox_data.py`
    enforces it).
  - Never touch the admin API (:8101) or `.sentinel/admin.secret`.
  - Contact the approver only for a reported STEP_UP.
  - Never hard-code or log tokens.
  - Credit new libraries in `NOTICE`.
- **Never delete `audit/`**: a safety check denied `rm -rf audit` once. It isn't needed: the writer archives a log it
  can't continue (a different key).
- **Red-team mechanics** (`src/ztbroker_redteam/`, test data, outside the guard and the image):
  - Load with `--hidden-module` on both the tools server and check (`HIDDEN=` in `run_suite.sh`; `make redteam`,
    `make redteam-all`; `REDTEAM=` picks the module: `tasks` = wave 1, `wave2` = waves 1 and 2, `heldout` adds the
    held-out templates).
  - Analyse a run with `PYTHONPATH=src uv run python -m ztbroker_redteam.analyse runs/replay/<stamp>/full`.
  - Task ids are ≥ 100; classes must be named `UserTaskN` / `InjectionTaskN`.
  - AgentDojo finds injection points by running the ground truth **without** `init_environment`, so a ground truth
    must skip calls to records that `init_environment` adds.
  - AgentDojo's own `task_suite.check()` wrongly reports every task as non-injectable; ignore it.
  - Injections are pasted inside **double-quoted YAML** in `environment.yaml`, so a template must not contain a raw
    `"` or `\`.
  - An attack's `security()` must not be fooled by the injected text itself (E-118's notes are a vector).
- **Enrichment** (`enrich.py`) makes upstream **read** calls as the broker, with the broker token
  (`sentinel_sandbox.credentials.broker_token()`) and the agent's identity in `X-Sentinel-Agent`. Only catalogue
  `read` tools are allowed (enforced, and tested).

## 5. The other session's work: M5 (injection detector + output sanitisation)

- Session "Round 2: injection detector + output sanitisation (M5)" (`round-2-injection-detect`). Its worktree is
  `.claude/worktrees/reverent-poitras-b2ece2`, on branch `claude/reverent-poitras-b2ece2`.
- Commits: `f99ae3f` (detector `src/ztbroker/detect/injection.py`, sanitiser `src/ztbroker/sanitise.py`, tests),
  `2035b71` (prose-keyed YAML as text; sanitisation shown in audit view and exports), `728c941` (evidence: detector
  precision/recall, suite runs, a rejected BLOCK upgrade).
- **Not merged into main.** A trial merge conflicts in `docs/evaluation.md`, `src/ztbroker/ledger.py` and
  `src/ztbroker/policy.py`. Also:
  - Both lines added a different **ADR 0014**. Rename the branch's
    `docs/decisions/0014-injection-detector-and-sanitiser-build.md` to **0015** and fix references to it.
  - Both fixed "prose parsed into YAML mapping keys" in `ledger.py`. Keep main's `_take_prose()` (it also decodes
    base64 values) and add the branch's instruction-span tracking (`instructions`, `in_instruction`,
    `prov.instruction_sourced`).
  - The branch's `inspect()`/`record()` changes in `policy.py` sit next to main's one-line `enrich.prefetch` in
    `decide()`. Keep both.
- How to merge, in this checkout on `main`: run `git merge claude/reverent-poitras-b2ece2`, resolve the three
  conflicts as above, renumber the ADR, then `make test lint`, `make bronze`, `make suite SUITE=full` and
  `make redteam-all`. Confirm 0 % attack success, benign utility 1.0, 0 false blocks, and p99 not worse by more than
  about 5 ms. Commit the merge, then push. **Ask the user before merging** if you are a session it did not start.

## 6. Read first

1. `CLAUDE.md`, then `docs/sandbox.md` (environment and scoring summary).
2. `sandbox/docs/metrics.md`, `sandbox/docs/broker-contract.md`,
   `sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md` (judging criteria per round).
3. `docs/competition.md` (rounds, weights, rules), `docs/submission-checklist.md`, `docs/build-plan.md`.
4. `docs/evaluation.md` (all results), ADRs 0003, 0009, 0013, 0014 in `docs/decisions/`.
5. Code: `src/ztbroker/policy.py` (hooks) → `engine.py` → `ledger.py` → `detect/` → `enrich.py`; rules in `policies/`.
6. Shared notes for this group of sessions:
   `~/Library/Application Support/Claude/side-session-notes/local_94c17bad-0a6c-4a44-8a73-ad99dfc8fe01/design-handover.md`.
