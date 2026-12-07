# Submission checklist

Everything goes in **one Google Drive folder** shared as "Anyone with the link can view", submitted through the
Techfest portal with the **commit SHA or tag** to judge. Extra links/docs go into a single master PDF/Doc.
Submissions freeze at the deadline; dead links are not judged.

## Round 1: Threat model, architecture & Bronze ⏰ confirm deadline (8 or 10 Dec 2026)

- [ ] Registered on techfest.org; Team ID noted: `________`
- [ ] **Technical Proposal PDF**: ≤ 5 pages, A4, ≥ 11 pt
  - [ ] Threat model mapped to OWASP LLM Top 10 / OWASP Agentic / MITRE ATLAS (30% of Round 1)
  - [ ] Policy model (per-agent least privilege, all five agents)
  - [ ] Broker architecture and chosen framework
  - [ ] Detection approach
  - [ ] Decision logic (how scores combine)
  - [ ] What makes it novel
  - [ ] Credits (libraries, models, AI assistance)
- [x] **Architecture diagram**: broker placement, trust boundaries, data flows
  ([SVG](img/architecture.svg), [PNG](img/architecture.png); mermaid source in [architecture.md](architecture.md))
- [ ] **Bronze milestone**
  - [x] `make bronze` output ending in `BRONZE: PASS` (save to `docs/evidence/`)
  - [ ] Commit SHA / tag it was produced from
  - [x] Audit-log evidence showing the two blocks (`evidence/2026-12-07_bronze_docker_m1_audit.txt`)
  - [x] README reproduces it from a clean clone (tested 2026-12-08 at `b0873f8`: setup, 162 tests, `BRONZE: PASS`;
        container `make docker-bronze` PASS on the same commit)
  - [ ] Repo **public** under MIT at submission (the website's Round 1 list asks for a public MIT/Apache repo;
        private + organiser access would only satisfy the sandbox statement)
- [ ] **Demo video**: aim for **5:00** (5:00 to 5:05). The sandbox statement says 3 to 5 min and nothing after
  5:00 is watched; the website says 5 to 7 min. Only ~5:00 satisfies both; put nothing essential after 4:50.
  Team intro + the Bronze blocks in action.
- [x] **Security Evaluation Report** (short, ≤ 5 pages; the website lists it for Round 1, the sandbox statement for
  Round 2): replay results on the full public suite vs passthrough, false negative rate, false block rate,
  step-up rate, p50/p99 latency vs passthrough, known bypasses (threat-model residuals). Numbers from
  [evaluation.md](evaluation.md) and `docs/evidence/`. Done: [report/security-evaluation.pdf](report/security-evaluation.pdf)
  (4 pages, source [.md](report/security-evaluation.md); `uv run python scripts/render_report.py <md>`).
- [ ] Master PDF/Doc for any extra links
- [ ] Drive folder link opens in an incognito window

## Round 2: Detection, decisions & audit

- [ ] Repo **public**, MIT or Apache 2.0, by this deadline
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
