# References

Research behind the design (checked 2026-12-07). Numbers are the authors' own unless stated otherwise.

## Defending tool-using agents

| Work | What we take from it | Link |
|---|---|---|
| CaMeL (Debenedetti et al., Google DeepMind, 2025) | Control/data-flow separation and capabilities on values. v2 reports 77% of AgentDojo tasks solved with provable security (84% undefended). Needs control of the planner, so we approximate its value labels at the proxy (ADR 0003). | [arXiv 2503.18813](https://arxiv.org/abs/2503.18813) |
| FIDES (Costa et al., Microsoft, 2025; Agent Framework middleware 2026) | Confidentiality + integrity labels, deterministic enforcement before tool calls; with policy checks it stops all AgentDojo injections in the paper | [arXiv 2505.23643](https://arxiv.org/pdf/2505.23643v2), [MS Agent Framework blog](https://devblogs.microsoft.com/agent-framework/fides/) |
| MELON (Zhu et al., ICML 2025) | Detect attacks as tool calls independent of the user's request (masked re-execution). We cannot re-run the model, so value provenance is our proxy-side analogue. | [arXiv 2502.05174](https://arxiv.org/abs/2502.05174v3) |
| Spotlighting (Hines et al., Microsoft, 2024) | Delimiting/datamarking/encoding untrusted text; weaker against adaptive attackers (LLMail-Inject). Informs ADR 0007's notices. | [arXiv 2403.14720](https://arxiv.org/abs/2403.14720v1) |
| Progent (2025) | Programmable tool-level privilege policies cut AgentDojo attack success from ~40% to ~1–2% while keeping utility: evidence for policy-first enforcement | [arXiv 2504.11703](https://arxiv.org/html/2504.11703v2) |
| AgentDojo (Debenedetti et al., 2024) | The benchmark under the Sentinel Sandbox; detectors and tool filtering lower attack success at a utility cost | [arXiv 2406.13352](https://arxiv.org/pdf/2406.13352v2) |
| LlamaFirewall / Prompt Guard 2 (Meta, 2025) | Small CPU-viable injection classifiers (22M DeBERTa-xsmall, 86M mDeBERTa-base, 512-token windows; Llama 4 licence) | [LlamaFirewall](https://arxiv.org/pdf/2505.03574), [Prompt Guard 2 22M card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M) |
| Proxy taint tracking in practice | "Lethal trifecta" framing; small MCP taint gateways exist, no established standard yet | [DZone: MCP lethal trifecta](https://dzone.com/articles/mcp-lethal-trifecta), [taintmcp README](https://raw.githubusercontent.com/khs28/taintmcp/main/README.md) |

## Taxonomies

- OWASP Top 10 for LLM Applications 2026 (v1.0, 3 Aug 2026): <https://genai.owasp.org/top-10-for-llm-applications-2026/>,
  resource page <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>; 2025 list: <https://genai.owasp.org/llm-top-10/>
- OWASP Top 10 for Agentic Applications 2026 (9 Dec 2025): <https://genai.owasp.org/top-10-for-agentic-applications-2026/>
- MITRE ATLAS data v2026.07: <https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-2026.07.yaml> (ids in threat-model.md
  were extracted from this file)

## Tamper-evident logging and SIEM

- Schneier & Kelsey, "Secure Audit Logs to Support Computer Forensics" (1999): MAC'd hash chains:
  <https://www.cs.unc.edu/~fabian/courses/CS600.624/paper-secure-logs.pdf>
- Ma & Tsudik, forward-secure sequential aggregate authentication against truncation (FssAgg), discussed in
  <https://dl.ifip.org/index.html/db/conf/dbsec/dbsec2008/MaT08.pdf>
- Certificate Transparency signed tree heads and witnesses: RFC 9162
- OCSF API Activity (class 6003) and the security-control profile (`disposition_id`):
  <https://docs.tenzir.com/reference/ocsf/1-1-0/classes/api_activity>,
  <https://docs.tenzir.com/reference/ocsf/1-7-0/profiles/security_control> (enum integers to be pinned against
  schema.ocsf.io in the exporter)

## Policy languages

- Cedar (formal semantics in Lean; reported 42–80× faster than Rego on its authors' benchmarks):
  <https://arxiv.org/pdf/2403.04651>; Python binding `cedarpy`: <https://pypi.org/project/cedarpy>
- OPA/Rego vs Cedar comparison: <https://permit.io/blog/opa-vs-cedar>
