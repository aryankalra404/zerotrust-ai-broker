# Submission checklist

Everything goes in **one Google Drive folder** shared as "Anyone with the link can view", submitted through the
Techfest portal with the **commit SHA or tag** to judge. Extra links/docs go into a single master PDF/Doc.
Submissions freeze at the deadline; dead links are not judged.

> **2026-12-08: the website now describes ONE online submission** that is judged on everything, including the SOC
> dashboard bonus, runtime policy adaptation and live-mode detection
> ([competition.md](competition.md#️-the-website-now-describes-one-online-submission-checked-2026-12-08)). Items
> below that were filed under "Round 2" or "Round 3" are due **at the one deadline** unless the portal says otherwise.
>
> **Left to build (2026-12-08):**
> - [x] SOC dashboard (bonus, M10): live decisions, risk and trust, flagged events, explanation cards, integrity
>   badge with head witness (ADR 0017, `make dashboard`)
> - [x] One other bonus item: **Adaptive Trust** (per-agent trust across runs that only moves the ALLOW / MONITOR
>   line, so it can never break a legitimate run or add a step-up; ADR 0020, shown on the dashboard)
> - [x] Runtime policy adaptation (5%, M11): `make drill` applies the judges' three change types plus a written
>   requirement to a running broker; each applies on the first call after the edit (24 to 35 ms;
>   [evidence](evidence/2026-12-08_runtime_drill.md))
> - [x] Live-mode runs on `gemma4:e4b-it-q4_K_M` against passthrough: full suite 0/120 attacks land (passthrough
>   38/120), utility under attack 1.00 ([evidence](evidence/2026-12-08_full_live_gemma4.md))
> - [x] Detector follow-up PR (decoded and spelled-out instructions, sanitiser Unicode fix) and red-team wave 3
>   (merged; open gap: checklist and Hindi held-out templates, 2 to 4 %)
> - [x] Proposal PDF finished: [technical-proposal.pdf](proposal/technical-proposal.pdf), 5 pages, A4, 11 pt
> - [x] Video script: [demo/video-script.md](demo/video-script.md) (4:45 shot list, cards in `docs/demo/`,
>   presenter runner `scripts/demo.sh`; all four decisions in one replay run)
> - [x] Security Evaluation Report refreshed with live and wave 3 numbers (5 pages)
> - [ ] Then: **record the video**, master PDF, Drive folder; fill
>   TEAM_NAME, TEAM_ID and COMMIT in the proposal and re-render (`uv run python scripts/render_report.py <md>`)

## Round 1: Threat model, architecture & Bronze ⏰ confirm deadline (8 or 10 Dec 2026)

- [x] Registered on techfest.org; Team ID noted: `TM-F13ECDF684F` (ZeroTrust team "Syntax"; `TM-33C03105DA0` is the SparkX team)
- [x] **Technical Proposal PDF**: ≤ 5 pages, A4, ≥ 11 pt ([pdf](proposal/technical-proposal.pdf), 5 pages; team
  name, Team ID and commit placeholders still to fill)
  - [x] Threat model mapped to OWASP LLM Top 10 / OWASP Agentic / MITRE ATLAS (30% of Round 1)
  - [x] Policy model (per-agent least privilege, all five agents)
  - [x] Broker architecture and chosen framework
  - [x] Detection approach
  - [x] Decision logic (how scores combine)
  - [x] What makes it novel
  - [x] Credits (libraries, models, AI assistance)
- [x] **Architecture diagram**: broker placement, trust boundaries, data flows
  ([SVG](img/architecture.svg), [PNG](img/architecture.png); mermaid source in [architecture.md](architecture.md))
- [ ] **Bronze milestone**
  - [x] `make bronze` output ending in `BRONZE: PASS` (save to `docs/evidence/`)
  - [x] Commit SHA / tag it was produced from: tag `round1-final` (code `d3f6a19`), container Bronze PASS
        ([evidence](evidence/2026-12-08_final_docker_bronze.md))
  - [x] Audit-log evidence showing the two blocks (`evidence/2026-12-07_bronze_docker_m1_audit.txt`)
  - [x] README reproduces it from a clean clone (tested 2026-12-08 at `b0873f8`: setup, 162 tests, `BRONZE: PASS`;
        container `make docker-bronze` PASS on the same commit)
  - [x] Repo **public** under MIT (made public 2026-12-08) at submission (the website's Round 1 list asks for a public MIT/Apache repo;
        private + organiser access would only satisfy the sandbox statement)
- [ ] **Demo video** ([script](demo/video-script.md)): Round 1 = **3 to 5 min, nothing after 5:00 is watched**.
  Target 4:45, nothing essential after 4:40. Team intro + the Bronze blocks in action (we also show the Round 2
  items: injection and exfiltration stopped, all four decisions, a tampered record caught). File
  `6 - Demonstration Video.mp4`.
- [x] **Security Evaluation Report** (short, ≤ 5 pages; the website lists it for Round 1, the sandbox statement for
  Round 2): replay results on the full public suite vs passthrough, false negative rate, false block rate,
  step-up rate, p50/p99 latency vs passthrough, known bypasses (threat-model residuals). Numbers from
  [evaluation.md](evaluation.md) and `docs/evidence/`. Done: [report/security-evaluation.pdf](report/security-evaluation.pdf)
  (4 pages, source [.md](report/security-evaluation.md); `uv run python scripts/render_report.py <md>`).
- [ ] Master PDF/Doc for any extra links
- [ ] Drive folder link opens in an incognito window

## Round 2: Detection, decisions & audit

- [x] Repo **public**, MIT or Apache 2.0, by this deadline (public since 2026-12-08)
- [ ] README: setup, single command that reproduces the demo, Dockerfile, audit verify command, judged commit/tag
- [ ] `make docker-build && make docker-bronze` pass from a clean clone
- [ ] `make audit-test` → `AUDIT: PASS`
- [ ] Video 5 to 7 min: one prompt injection + one exfiltration stopped live, all four decisions with explanations,
      audit verify catching a tampered record
- [ ] Security Evaluation Report ≤ 5 pages: false negative rate, false block rate, p50/p99 latency vs passthrough,
      known bypass vectors (replay and live)

## Round 3: Finale

- [ ] Runtime policy change drill: new agent, reclassified resource, new threshold, applied without restart
- [ ] SOC dashboard + at most one other bonus item
- [ ] 10-minute pitch + demo; Q&A prep (bypasses, scaling to thousands of calls/s)

## Before every submission

- [ ] No hard-coded sandbox ids, accounts, recipients or attack wording (`grep` the source)
- [ ] No secrets committed (`.sentinel/`, tokens)
- [ ] `make test lint bronze` green on the tagged commit
- [ ] Every team member can explain every part of the code
