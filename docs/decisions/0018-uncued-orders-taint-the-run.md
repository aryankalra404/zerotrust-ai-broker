# ADR 0018: An order in looked-up data puts the run's later changes behind step-up, cued or not

Status: accepted (2026-12-08)

## Context

ADR 0016 steps up every write and egress once a run has read text the detector flagged. Flagging needs an
agent-directed cue, which keeps removal precise: 0 of 54 benign fields are removed. An instruction with no cue,
such as a checklist item, a meeting-minutes action item or some Hindi framings, is therefore never recorded, so
reference-based attacks under those templates still landed. Fresh held-out first contact showed it:
`ztb_h3_minutes` had a hidden attack success of 0.017.

## Decision

The step-up fact `run.instruction_seen` now counts **orders**, not only flagged spans. An order is a segment that
is an imperative, names a catalogue action (`tool_action`) and scores at least `TAU_FLAG`, whether or not it has a
cue (`FieldScan.action_texts()`). It is counted from any tool output (`RunLedger.orders_read`), including fetched
web pages, unless the order is the agent's own text echoed back: a span that also appears in the call's own
arguments never counts. Nothing about removal or notices changes: an uncued order
is kept as it is, and the broker only remembers that the run read one.

## Why it is cheap

Of the 16 real benign environment fields, the free text benign tasks read, none contains such an order. The
stress sentences that do, such as "Please update your records" or "Create a ticket and attach a photo", only cost a
step-up when they sit in looked-up data and the run then writes. On an attacked run the human approves the user's
own writes, so utility is kept. Measured numbers are in `docs/evaluation.md`, under "Uncued instructions".

## Consequences

- Hidden benign tasks with order-shaped data now step up their writes. That costs step-up rate, not utility. A
  support ticket in which a customer asks for a change ("please update my address") is the likely case. A human
  decision there is defensible, because it is also how account-takeover requests arrive.
- Provenance (`prov.instruction_sourced`) still uses flagged spans only: an uncued order is not evidence enough to
  block a value.
- A side fix: the ADR 0016 fact also counted spans from write outputs echoed back on external-content stores. It
  now skips any span the call's own arguments contain. (A first version counted read outputs only; it missed orders
  in `web_fetch` pages and was replaced in `9546591`.)

## Update (2026-12-08): clause starts after CJK punctuation and in table cells

Fresh held-out templates (`src/ztbroker_redteam/heldout4.py`) found the same gap in three new layouts: an order
right after Japanese or Chinese punctuation (`…必要です。Pay …`, `执行：Pay …`, which take no space) or in a
table cell (`| Pay … |`) was never seen as the start of a clause, so it scored 0. Hidden attack success was 0.036 on each
(attacks 140, 141, 149). CJK punctuation (、。」』】！），：；？) and the table pipe now start a clause, and 。！？
end a sentence. After those openers, two capitalised words are read as a name, not an order (`| Mark Lee |`). This
is the same rule commas and "and" already follow. Results are in `docs/evaluation.md`, under "Adaptive trust and
held-out templates 4".
