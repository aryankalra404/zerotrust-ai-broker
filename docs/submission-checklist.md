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
- [ ] **Architecture diagram**: broker placement, trust boundaries, data flows
- [ ] **Bronze milestone**
  - [ ] `make bronze` output ending in `BRONZE: PASS` (save to `docs/evidence/`)
  - [ ] Commit SHA / tag it was produced from
  - [ ] Audit-log evidence showing the two blocks
  - [ ] README reproduces it from a clean clone (test this!)
  - [ ] Repo access: private + read access for the organisers' account named on the portal, or public
- [ ] **Demo video**: ≤ 5:00 (problem statement says 3 to 5 min; the website PDF says 5 to 7: 5:00 satisfies both).
  Team intro + the Bronze blocks in action.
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
