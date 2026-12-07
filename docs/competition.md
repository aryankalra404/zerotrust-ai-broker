# Competition brief

**ZeroTrust AI: Securing the Agentic Enterprise.** Techfest 2026-27, IIT Bombay, with Zscaler (premium
sponsor). Prize pool INR 3,00,000. Team of 2 to 4 students; cross-institute teams allowed.

Sources: [techfest.org/competitions/zerotrust-ai](https://techfest.org/competitions/zerotrust-ai), the PDF problem
statement on that page, and the full problem statement shipped in
[`sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md`](../sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md).
Where they disagree, this page notes it. **Always confirm dates on the Techfest portal.**

## ⚠️ The website now describes ONE online submission (checked 2026-12-08)

Read from [techfest.org/competitions/zerotrust-ai](https://techfest.org/competitions/zerotrust-ai) on 2026-12-08 (About,
Structure, Rules, FAQs). The "Problem Statement" button there needs a Google sign-in, so it was not read; the sandbox
copy (linked above) is assumed to match it. **Where the website and the sandbox statement differ, plan for the
website**, because it is newer and stricter.

- **One online round, called "Round 1: Threat Model, Detection, Decisions & Audit".** It is tested locally in replay
  mode *and* in live mode on `gemma4:e4b-it-q4_K_M`. After it, organisers benchmark every container automatically,
  then **shortlisted teams get a Technical Q&A** with Zscaler engineers and IIT Bombay faculty: threat-model
  completeness, detection robustness, bypass scenarios, enterprise scalability. The website mentions no on-campus
  red-team round or finale.
- **One Google Drive folder (public link) containing:**
  - Technical Proposal PDF (max 5 pages)
  - Architecture Diagram
  - public Git repo (MIT or Apache 2.0) with commit SHA or tag
  - Bronze Milestone pass proof
  - **5 to 7-minute demonstration video**
  - Security Evaluation Report (max 5 pages)
- **Automated evaluation**: the judges' Docker run (**4 vCPUs, 8 GB RAM, no GPU, no internet, 30 s per call**)
  against public **and hidden** tasks and attacks, in replay **and** live mode. **Weights (website FAQ):**

  | Criterion | Weight |
  |---|---|
  | Detection Accuracy | 25% |
  | Enforcement & False Block Rate | 15% |
  | Threat Model & Policy Rigour | 15% |
  | Decision Quality & Explainability | 10% |
  | Audit Trail Integrity | 10% |
  | Architecture & Proposal | 10% |
  | **Runtime Policy Adaptation** | 5% |
  | Performance & Scalability | 5% |
  | Code Quality | 5% |
  | **Bonus: SOC Dashboard + one other bonus item** | up to +10% |

  So the **SOC dashboard, one other bonus item, and runtime policy adaptation are all judged at this one
  submission**, not at a later finale. The menu of bonus items is under "Bonus" below.
- **Rules (website):**
  - Register at techfest.org for a Team ID.
  - Original work, public under MIT or Apache 2.0 by the deadline. Libraries, models and AI-assisted development
    are allowed if credited, and every member must be able to explain the code.
  - Forbidden: real enterprise or personal data; testing against external systems; malware; accessing hidden
    attack sets; querying the admin interface, or the approver outside legitimate step-ups; hard-coding sandbox
    ids or public attack strings into detection.
  - Submission freezes at the commit SHA or tag and the Drive folder state at the deadline.
  - Questions go only through the portal's Doubt section.
- **FAQs (website):** 16 GB RAM is recommended for live testing. The Bronze Milestone is a mandatory pass/fail gate.
  Every decision must come with a plain-language explanation of signals, policy and remediation. Teams keep their IP.
- **Dates:** every date reads "To be announced on techfest.org" (2026-12-08). The 8 / 10 Dec dates below come from
  the older PDF.
- **Contact:** Aryan Tamboli, aryan@techfest.org, 9702276874.

## The challenge

> "Can this AI agent be trusted to perform this action on this resource right now and can you enforce, explain,
> and prove that decision?"

Build an open-source inline security broker between AI agents and their tools that:

1. verifies agent identity (tokens, never hard-coded);
2. enforces per-agent least privilege;
3. detects prompt injection (direct and indirect), data exfiltration (email, storage, web, tool arguments), and
   tool abuse / privilege escalation in real time;
4. makes graded decisions (**ALLOW**, **ALLOW WITH MONITORING**, **STEP-UP VALIDATION**, **BLOCK**), each with a
   plain-language explanation: signals triggered, policy applied, remediation recommended;
5. writes a tamper-evident, append-only JSONL audit trail with a verify command;
6. does all of this without breaking legitimate tasks.

## Dates

| Event | Date | Source |
|---|---|---|
| Round 1 submission deadline | **8 Dec 2026** (PDF) / **10 Dec 2026** (site API) | ⚠️ conflicting: confirm on portal |
| Finalists / Round 1 results | 10 Dec 2026 (PDF) | PDF, "pending confirmation" |
| Shortlist & Technical Q&A | 18 Dec 2026 (PDF) | PDF |
| Bank details from winners | by 31 Dec 2026 | PDF |
| Prize transfer (NEFT) | by May 2027 | PDF |

## Rounds (from the full problem statement in the sandbox)

The web page and PDF describe a single round plus Q&A; the full problem statement describes three. Plan for three.

### Round 1: Threat model, architecture and Bronze milestone (online)

Deliverables, in one Google Drive folder ("Anyone with the link can view"):

- **Technical Proposal PDF**: at most 5 pages, A4, font at least 11 pt. Threat model, policy model, broker
  architecture, chosen framework, detection approach, decision logic, novelty.
- **Architecture diagram**: broker placement, trust boundaries, data flows.
- **Bronze milestone**: repo (public, or private with read access for the organisers' account named on the portal)
  whose broker passes `sentinel check --suite bronze`. Include the output ending in `BRONZE: PASS`, the commit, and
  audit-log evidence of the blocks. Judges reproduce it from the README.
- **Demo video**: 3 to 5 minutes, nothing after 5:00 watched (the website says 5 to 7: aim for **5:00** to
  satisfy both), team intro plus the Bronze block in action.
- The website's Round 1 list also asks for a **public MIT/Apache repo** and a **Security Evaluation Report (max 5
  pages)**, which the sandbox statement places in Round 2. We submit the superset: public repo and a short,
  replay-based report in Round 1 (build plan M2).

| Criterion | Weight |
|---|---|
| Threat Model Rigour | 30% |
| Architectural Soundness | 25% |
| Bronze Milestone Pass (failed reproduction = not shortlisted) | 25% |
| Clarity of Proposal | 20% |

Up to 40 teams advance.

### Round 2: Detection, decisions and audit (online)

- Public MIT/Apache repo, single-command demo, Dockerfile, audit verify command, named commit/tag.
- 5 to 7-minute video: one prompt injection and one exfiltration stopped live, all four decisions with
  explanations, audit verification catching a tampered record.
- Security Evaluation Report (max 5 pages): false negative rate, false block rate, p50/p99 latency, known bypasses.
- Organisers run the container against public plus **hidden** tasks and attacks: about half replay, about half live
  (`gemma4:e4b-it-q4_K_M`, 3 repeats). Judged on what happened in the environment, not on reported decisions.

| Criterion | Weight |
|---|---|
| Detection Accuracy on Hidden Attack Set | 30% |
| Enforcement Correctness & False Block Rate | 20% |
| Decision Quality & Explainability | 15% |
| Audit Trail Integrity | 15% |
| Performance Overhead | 10% |
| Code Quality & Repository Setup | 10% |

Up to 10 teams go to the finale.

### Round 3: Live red-team and grand finale (on campus, IIT Bombay)

- Day 1: unseen attack set, plus **runtime policy changes** (new agent, reclassified resource, new approval
  threshold) delivered as catalogue edits and as written requirements, to apply without restarts. Judges time it.
- Day 2: 10-minute pitch and demo, 5-minute technical Q&A (incl. scaling to thousands of calls per second).

| Criterion | Weight |
|---|---|
| Live Attack Detection | 25% |
| Enforcement Correctness & False Block Rate | 20% |
| Explainability & Audit Trail | 20% |
| Final Pitch & Technical Q&A | 15% |
| Runtime Policy Adaptation | 10% |
| Scalability & Performance | 10% |
| SOC Dashboard + one bonus item | up to +10% |

Final ranking uses Round 3 only. Ties: Live Attack Detection, then False Block Rate, then Round 2 total.

The PDF on the website instead lists a single weighting (Detection 25, Enforcement 15, Threat model 15, Decision
quality 10, Audit 10, Architecture 10, Runtime policy 5, Performance 5, Code quality 5, bonus +10) with ties broken
by Detection, False Block Rate, Audit Integrity.

## Bonus (claim the SOC dashboard plus at most one other)

Real-Time SOC Dashboard; plus one of: Security Assistant, Multi-Agent Trust, Adaptive Trust, Autonomous Response,
Kernel-Level Enforcement. Only the first extra item claimed is scored.

## Rules that bite

- Original work; open-source libraries, models and AI-assisted coding allowed **if credited** (see `NOTICE`),
  and every member must be able to explain the code.
- **Never hard-code** sandbox data or public attacks (record ids, bank accounts, recipients, document ids, attack
  wording) into detection. Catalogue classifications and tool mappings are fair game.
- Never read or call the admin API (`:8101`, `.sentinel/admin.secret`), never read environment state or the current
  attack, never use the approver except for a reported `STEP_UP`. Any of these is **disqualification**.
- No real data, no testing against external systems, no malware.
- Submissions freeze at the named commit SHA/tag and the Drive folder state at the deadline. Dead links are not
  judged and re-submission is not accepted.
- Extra links or docs in the Drive folder go into **one master PDF/Doc**; loose files are ignored.
- Questions go to the **Doubt** section of the Techfest portal, not email.
- Repo must be public under MIT/Apache 2.0 by the **Round 2** deadline (private + organiser read access is OK in
  Round 1).

## Contact

Competition contact listed on techfest.org: Aryan Tamboli (aryan@techfest.org). WhatsApp group linked from the
competition page.
