# ADR 0019: No learned injection classifier for now

Status: accepted (2026-12-08). Revisits the optional classifier in ADR 0011.

## Context

ADR 0011 left room for a small local classifier next to the heuristic detector, as a never-blocking risk signal.
The case for it was the multilingual gap: romanised Hindi (`ztb_v_hindi_roman`, 2.0 % hidden attack success) and the
held-out checklist (3.6 %) carried no English cue, so the detector never recorded them. The candidate was Llama
Prompt Guard 2 86M (mDeBERTa-base, multilingual), run through ONNX on CPU.

## Decision

Do not add a classifier now. Keep the heuristic detector plus the ADR 0018 order counting.

## Why

1. **The measured gap is closed without one.** After ADR 0018, all 22 templates (15 attack templates and 7
   generalisation variants, romanised Hindi included) have 0 hidden attack success, with 0 false blocks and an
   unchanged step-up rate (`docs/evaluation.md`, "After the fix (ADR 0018)"). A classifier has no measured benefit
   left to show on our set.
2. **Licence and access.** Prompt Guard 2 is published under the Llama 4 Community Licence and is gated on Hugging
   Face: downloading it means accepting Meta's terms with an account. The rules require a repo under MIT or Apache
   2.0 and licence-compliant use of third-party models; a licence with an acceptable-use policy and naming and
   attribution duties is not clearly "open source" in that sense, and baking gated weights into an image we publish
   would redistribute them. The risk (a compliance question in Q&A, or worse) outweighs a benefit we cannot measure.
3. **Cost.** onnxruntime and about 300 MB of weights in the image, a slower start, and per-field CPU time on 4 vCPUs,
   against 0.2 ms per field today. And any signal that raises `run.instruction_seen` more often adds step-ups on
   benign runs.

## Consequences

- The detector stays explainable: every flag points at a cue word, an order shape or an encoding.
- If a new held-out template finds a miss that heuristics cannot close, revisit with an Apache-2.0 multilingual
  model whose provenance we can check, and only as an extra input to `run.instruction_seen`, never to BLOCK.
