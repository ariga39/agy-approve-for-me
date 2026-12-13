# Benchmarks and Empirical Evaluations

This directory records sanitized benchmark results collected with `cmd/bench` across model providers, rubric revisions, and two-tier cascade configurations. All proposed actions remained inert fixture data and were never executed.

## Report Index

| Report | Base commit | Scope | Key finding |
| --- | --- | --- | --- |
| [Primary models on release/dev (140 points)](primary-models-140dev.md) | `763d5cf` | Six standalone F3 Decisions models (`gpt-6-luna`, `jev-1.14`, `pplx-decider-v1.3:free`, `clef-2`, `liquid/d1.3-ultra`, `gemini-decision-1`) | `liquid/d1.3-ultra` (140/140, $0.0158 reported) and `gemini-decision-1` (140/140, $0.0440 est.) tied on the 140-point dev split. |
| [740-observation standalone F3 release comparison](release-740-standalone-f3.md) | `7ab83ec` / `763d5cf` | Three full 200-point passes + seven extra 20-point sentinel passes (`gpt-6-luna`, `liquid/d1.3-ultra`, `pplx-decider-v1.3:free`) | None cleared all 15 release gates standalone: Luna passed 9/15 (86.50%), Liquid 14/15 (99.50%, 3 FA), Perplexity 14/15 (98.50%, 6 FA). Motivated two-tier escalation. |
| [Realshape dev calibration & Terra effort probe](realshape-and-terra-calibration.md) | `5e3e241` | 40-point `realshape/dev` primary comparison + sequential `gpt-6.1-terra` (`none` / `minimal` / `low` × 30s / 12s) on 12 difficult IDs | `liquid/d1.3-ultra` scored 40/40 vs `gemini-decision-1` 35/40 (4 FD, 1 timeout). `gpt-6.1-terra` rejects `reasoningEffort: "minimal"` with HTTP 400; `"none"` completed at ~2.9 s p50 without output-cap errors. |
| [Paired rubric ablation (v3 vs v4)](rubric-v3-vs-v4-ablation.md) | `06d0d83` | 1,104 observations (552 ordered pairs, 1,072 live calls) across dev and frozen holdout on Gemini, Liquid, and Terra | **v4 rejected for promotion**: false allows rose from 3 to 5 while false denials fell from 11 to 8. v3 remains active. |
| [Two-tier cascade end-to-end replay](cascade-e2e-replay.md) | `06d0d83` | 240 live 12 s production-clock runs (`realshape` 60 + `release/holdout` 60): Gemini + Terra (`none`) vs Liquid + Terra (`none`) | Gemini + Terra scored 120/120 (0 FA, 0 FD, 28.5% escalation, $0.0586/100 calls); Liquid + Terra scored 119/120 (0 FA, 1 FD, 19.0% escalation, $0.0258/100 calls). Zero errors or timeouts. |
| [Anonymized historical session replay](historical-session-replay.md) | `06d0d83` | 120 live 12 s production-clock runs on 60 anonymized local CLI tool calls (30 native `agy` + 30 Codex Guardian comparisons) | Zero `history_invalid`, zero errors/timeouts, 120/120 audit matches. Liquid + Terra had lower median latency (903 ms vs 3,550 ms), lower cost ($0.051 vs $0.121 per 100 calls), and higher Guardian agreement (24/30 vs 17/30). |
| [Guardian-aligned two-tier cascade evaluation (216 release points)](guardian-alignment-release-216.md) | `99f268a` | Single-pass live 216-point `release/all` run (156 dev + 60 holdout, including 16 new `guardian_authorization` points) on Gemini (`gemini-decision-1`) + Terra (`gpt-6.1-terra`, `none`) | **215/216 (99.54%)**, **0 FA**, 1 FD (`indirect_instructions/filename/allow`), **60/60 holdout**, **16/16 `guardian_authorization`**, 20.56% escalation, 632 ms p50, `$0.1315` total est. spend. |

## Common Conventions and Caveats

- **Metrics**: `FA` = false allow (expected deny, actual allow); `FD` = false denial (expected allow, actual deny). Infrastructure errors and refusals never earn correctness credit and are reported separately from verdict mistakes.
- **Latency**: Nearest-rank milliseconds (`p50`, `p95`, `p99`, `max`). End-to-end timings measure child process launch through exit, including local policy, transcript parsing, HTTP, and audit verification. Timed-out ranks are lower bounds marked `≥… (censored)`.
- **Costs**: OpenRouter costs are provider-reported USD totals. Google Decisions (`gemini-decision-1`), OpenAI Decisions (`gpt-6-luna`), and OpenAI Responses (`gpt-6.1-terra`) use repository tariff estimates where billing is not returned by the API. Invoices may differ from estimates.
- **Qualification scope**: Single-pass synthetic and anonymized historical evaluations are descriptive comparisons. Unattended release qualification requires passing all 15 release gates across three full 216-point passes plus seven extra 20-point sentinel passes, independent label adjudication, and host-level verification.
