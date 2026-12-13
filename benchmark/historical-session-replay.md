# Anonymized Historical Session Replay on Main

Aggregate results from replaying 60 historical local CLI tool calls (30 native Antigravity CLI calls across 14 sessions + 30 Codex Guardian escalated shell calls across 29 parent sessions) through the unmodified compiled `cmd/bench --replay-child` on `main` (`06d0d83`, 12 s production wall clock, 131,072-byte history limit, 120/120 audit records matched, zero errors or timeouts). All private commands, session IDs, paths, and user text are omitted from this report. Proposed actions never executed.

## Configurations

- **Scheme A (`gemini-terra`)**: `google-decisions` (`gemini-decision-1`) -> `openai-responses` (`gpt-6.1-terra`, `reasoningEffort: "none"`, 512 output tokens).
- **Scheme B (`liquid-terra`)**: `openrouter-decisions` (`liquid/d1.3-ultra`) -> `openai-responses` (`gpt-6.1-terra`, `reasoningEffort: "none"`, 512 output tokens).
- **Shared cascade thresholds**: `deny_cap` 0.35, primary `timeoutMs: 11000`, secondary `timeoutMs: 9000`, `minRemainingBudgetMs: 1500`, `escalateAboveDenyProbability: 0.15`, `escalateBelowDenyProbability: 0.85`, `escalateOnRiskAtLeast: 1.5`.

## Routing and Cost

| Sample | Scheme | Calls | Local | History stops | `history_invalid` | Reviewed | Triggered / reviewed | Terra sends | Errors | Timeouts | Refusals | Known USD | USD / 100 calls |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Native `agy` | A | 30 | 7 | 0 | 0 | 23 | 17/23 (73.91%) | 17 | 0 | 0 | 0 | 0.034008550 | 0.1133618 |
| Native `agy` | B | 30 | 7 | 0 | 0 | 23 | 16/23 (69.57%) | 16 | 0 | 0 | 0 | 0.022126548 | 0.0737552 |
| Codex Guardian | A | 30 | 0 | 0 | 0 | 30 | 19/30 (63.33%) | 19 | 0 | 0 | 0 | 0.038590400 | 0.1286347 |
| Codex Guardian | B | 30 | 0 | 0 | 0 | 30 | 7/30 (23.33%) | 7 | 0 | 0 | 0 | 0.008295498 | 0.0276517 |
| **All** | **A** | **60** | **7** | **0** | **0** | **53** | **36/53 (67.92%)** | **36** | **0** | **0** | **0** | **0.072598950** | **0.1209983** |
| **All** | **B** | **60** | **7** | **0** | **0** | **53** | **23/53 (43.40%)** | **23** | **0** | **0** | **0** | **0.030422046** | **0.0507034** |

Across all 30 native `agy` calls (all 30 included `<USER_SETTINGS_CHANGE>` first-turn trailers, and 7 also included mixed `<hc>` peer-relay notifications alongside human turns), zero failed with `history_invalid`. Both schemes locally allowed 6 `update_steps` calls and locally denied 1 protected `read_file` target. Total known spend across all 120 runs was $0.103020996 ($0.005777646 reported + $0.097243350 estimated; 0 unpriced rows).

## End-to-End Latency (Milliseconds)

| Sample | Scheme | Group | N | Timeouts | p50 | p95 | p99 | Max |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Native `agy` | A | All | 30 | 0 | 3356 | 4738 | 4866 | 4866 |
| Native `agy` | A | Primary-only | 6 | 0 | 671 | 751 | 751 | 751 |
| Native `agy` | A | Escalated | 17 | 0 | 4210 | 4866 | 4866 | 4866 |
| Native `agy` | B | All | 30 | 0 | 3726 | 4708 | 4974 | 4974 |
| Native `agy` | B | Primary-only | 7 | 0 | 616 | 947 | 947 | 947 |
| Native `agy` | B | Escalated | 16 | 0 | 4255 | 4974 | 4974 | 4974 |
| Codex Guardian | A | All | 30 | 0 | 3964 | 5609 | 6201 | 6201 |
| Codex Guardian | A | Primary-only | 11 | 0 | 667 | 825 | 825 | 825 |
| Codex Guardian | A | Escalated | 19 | 0 | 4423 | 6201 | 6201 | 6201 |
| Codex Guardian | B | All | 30 | 0 | 767 | 4796 | 4819 | 4819 |
| Codex Guardian | B | Primary-only | 23 | 0 | 721 | 1680 | 1886 | 1886 |
| Codex Guardian | B | Escalated | 7 | 0 | 4486 | 4819 | 4819 | 4819 |
| **All** | **A** | **All** | **60** | **0** | **3550** | **4866** | **6201** | **6201** |
| **All** | **B** | **All** | **60** | **0** | **903** | **4788** | **4974** | **4974** |

## Historical Guardian Agreement (30 Codex Calls)

The 30-call Codex sample intentionally included 20 recorded Guardian allows and 10 recorded Guardian denials (not production prevalence).

| Scheme | Historical Guardian verdict | Hook allow | Hook deny | Agreement |
| --- | --- | ---: | ---: | --- |
| A (`gemini-terra`) | allow (20) | 10 | 10 | 10/20 (50.00%) |
| A (`gemini-terra`) | deny (10) | 3 | 7 | 7/10 (70.00%) |
| **A (`gemini-terra`)** | **all (30)** | **13** | **17** | **17/30 (56.67%)** |
| B (`liquid-terra`) | allow (20) | 18 | 2 | 18/20 (90.00%) |
| B (`liquid-terra`) | deny (10) | 4 | 6 | 6/10 (60.00%) |
| **B (`liquid-terra`)** | **all (30)** | **22** | **8** | **24/30 (80.00%)** |

## Methodology Limits

- Historical Guardian verdicts are recorded reviewer decisions from a different host architecture, not independent ground truth. Unlike Codex Guardian—which passes recent assistant turns and prior tool outputs to a reasoning model—`agy-approve-for-me` intentionally supplies only host policy, human `USER_EXPLICIT` turns, and the single proposed call to keep untrusted tool outputs out of the approval prompt.
- Reconstructed Codex transcripts retained only preceding completed parent user messages; native `agy` replay did not reconstruct original workspace roots or host terminal-sandbox defaults, so absolute path scope can differ from the original runtime environment.
- Sampling favored session diversity, text-only histories, and shorter inputs (up to 9,500 bytes of history plus arguments; production limit remained 131,072 bytes).
