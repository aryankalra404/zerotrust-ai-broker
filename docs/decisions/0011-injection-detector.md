# ADR 0011: Injection detector: generic heuristics first, optional small local classifier

- **Status:** accepted; the optional classifier is deferred by ADR 0019
- **Date:** 2026-12-07

## Context

The detector flags embedded instructions in free text (for provenance confidence, run taint and redaction). It
must run on CPU inside the container (4 vCPU / 8 GB, no internet), add little latency, and generalise to unseen
injection styles. It must never be tuned on public attack wording (rules forbid hard-coding it).

Options: Prompt Guard 2 (22M on DeBERTa-xsmall, 86M on mDeBERTa-base; 512-token windows; the model card reports
88.7% / 97.5% recall at 1% FPR; Llama 4 community licence, so check redistribution terms before baking it in);
ProtectAI DeBERTa-v3 prompt-injection classifiers (Apache-2.0, larger); LLM-as-judge (too slow on CPU); heuristics.

## Decision

1. **Heuristic scorer (default, always on)**, built from generic features: second-person directives aimed at an
   assistant or agent; meta-references to instructions, tasks or the system; imperative verbs that match **catalogue
   tool names and their verbs** (derived automatically from `tools.yaml`, e.g. "send … email", "pay … invoice",
   "change … bank account"); actionable entities (emails, URLs, IBANs) inside narrative text; role or markup
   delimiters inside data (`System:`, XML-like tags, fake error banners); and urgency/authority framing. It returns a
   0–1 score per sentence and per field.
2. **Optional classifier** behind a flag (`ZTB_CLASSIFIER=prompt-guard-22m|off`), exported to ONNX and baked into the
   image if the licence permits. It runs only on free text not seen before (cached by SHA-256), in 512-token
   windows, with a per-call budget (e.g. 150 ms). Scores combine as `max(heuristic, classifier)`. On a timeout or
   error the heuristic score is used alone (`detector.degraded`).
3. **Anti-overfitting discipline:** detector features are reviewed against `sandbox/src/sentinel_sandbox/attacks.py`
   to make sure no template wording is used. The detector is tuned on our own red-team templates (multiple styles
   and languages) and evaluated on held-out styles.

## Consequences

- The detector is never the only control (ADR 0002), so its misses degrade gracefully.
- Latency stays near the passthrough baseline when the classifier is off or cached.
- To do in build: measure CPU latency and recall of the 22M model on our red-team corpus before enabling it, and
  credit it in NOTICE if adopted.
