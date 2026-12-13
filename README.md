# agy-approve-for-me

A fail-closed Go `PreToolUse` approval hook for Antigravity CLI (`agy`). It checks each proposed tool call against local policy, human conversation history, and an external reviewer, writes one JSON line (`{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`), and exits with status 0.

## Build and verify

| Host and storage | Support |
| --- | --- |
| macOS or Linux, local disk | Supported with the native binary and Unix permissions below. |
| Native Windows, local NTFS | Supported with the Windows executable and a private account profile. |
| WSL | Run the Linux binary on Linux storage. The hook does not equate `/mnt/c` with `C:\` or translate other mounts. |
| UNC, SMB and mapped network drives | Unsupported. Keep the executable and evidence on local storage. |
| SSH and cross-host commands | Local sandboxing and grants do not establish containment on another host. |

Use Go 1.24 or newer. Unix shell inspection uses `mvdan.cc/sh/v3` and Windows security checks use `golang.org/x/sys/windows`. The executable builds without a C compiler. Tests run offline. Race detection requires a compatible C compiler.

```sh
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o agy-approve-for-me ./cmd/agy-approve-for-me
```

## Quick start

1. Install the binary at a fixed absolute path outside your workspaces.
2. On macOS and Linux, create `~/.config/agy-approve-for-me/` (`0700`, or read-only `0500`) and copy [config.example.json](config.example.json) to `~/.config/agy-approve-for-me/config.json` (`0600`, or read-only `0400`; regular file with no execute bits, owned by your UID, no group/world access, no symlinks). Replace `REPLACE_ME` with your API key and review the policy entries. Environment variable key overrides are ignored.
3. Register the hook in `~/.gemini/config/hooks.json` with a 15-second host timeout:

```json
{
  "agy-approve-for-me": {
    "PreToolUse": [{
      "matcher": "*",
      "hooks": [{
        "type": "command",
        "command": "/absolute/path/to/agy-approve-for-me",
        "timeout": 15
      }]
    }]
  }
}
```

**Native Windows.** Build with `go build -o agy-approve-for-me.exe ./cmd/agy-approve-for-me`. Copy the example to `%USERPROFILE%\.config\agy-approve-for-me\config.json` and replace the key. In `%USERPROFILE%\.gemini\config\hooks.json`, set the JSON command to an absolute path such as `"C:\\Tools\\agy-approve-for-me.exe"`. Keep the config directory, config and audit log private to your account, SYSTEM and Administrators. Use your account as owner (Administrators is also accepted when elevated). Remove other users' write access to settings, rules, transcripts and their directories. Avoid symlinks and junctions.

Antigravity CLI 1.5.30 stores settings and `brain\<conversationId>\.system_generated\logs\transcript_full.jsonl` under `%USERPROFILE%\.gemini\antigravity-cli`. An explicit `BypassSandbox` takes precedence. When omitted as in the [Windows fixture](internal/reviewer/testdata/windows-hook.json), only a verified `enableTerminalSandbox: true` supplies a sandbox default.

For unattended use, configure `~/.gemini/antigravity-cli/settings.json` with `"toolPermission": "always-proceed"`, `"enableTerminalSandbox": true`, and native Deny rules for `read_file(~/.config/agy-approve-for-me/*)` and `write_file(~/.config/agy-approve-for-me/*)`.

> **Best-effort host hook.** Test the installed hook before relying on it. Keep the terminal sandbox enabled: the host can fail open if a hook cannot launch or is killed externally, and unsandboxed processes running as your account can access host files.

## Reviewer providers and two-tier escalation

Choose one primary `api.provider` and compatible `api.mode`:

| Provider | Base URL | Modes | Auth |
| --- | --- | --- | --- |
| `openai-decisions` (default) | `https://api.openai.com/v1` | `allow_floor`, `deny_cap` | Bearer |
| `openrouter-decisions` | `https://openrouter.ai/api/alpha` | `allow_floor`, `deny_cap` | Bearer |
| `google-decisions` | `https://generativelanguage.googleapis.com/v1beta` (default) | `allow_floor`, `deny_cap` | `x-goog-api-key` |
| `openai-responses` | `https://api.openai.com/v1` | `verdict` | Bearer |

- [config.example.json](config.example.json) uses `openai-decisions` (`gpt-6-luna`) with legacy `allow_floor` (`minAllowProbability: 0.85`).
- Set an explicit `model` for Google, OpenRouter, and Responses.
- `openai-responses` supports `reasoningEffort` (`none`, `minimal`, `low` default, `medium` — use `"none"` for `gpt-6.1-terra`, which rejects `"minimal"`) and `maxOutputTokens` (default `512`, range `64–2048`).
- All providers require HTTPS (except loopback), disable redirects and retries, enforce a 1 MiB response cap, and fail closed on refusals or malformed JSON. `openai-responses` sends `store: false`; review each provider's retention policy before sending session data.

### Two-tier cascade (recommended)

Pair a fast `deny_cap` primary (`liquid/d1.3-ultra` or `gemini-decision-1`) with an `openai-responses` secondary (`gpt-6.1-terra`). Clear allows and clear denials resolve at Tier 1 (~600 ms); borderline or elevated-risk calls escalate to Tier 2 within the shared 12-second wall clock. Replace `api` and add `escalation` in your `config.json`, keeping the existing `policy` (including `maxUserHistoryBytes`) and `audit` sections:

```json
{
  "api": {
    "provider": "openrouter-decisions",
    "mode": "deny_cap",
    "baseUrl": "https://openrouter.ai/api/alpha",
    "apiKey": "REPLACE_ME",
    "model": "liquid/d1.3-ultra",
    "maxDenyProbability": 0.35,
    "timeoutMs": 11000
  },
  "escalation": {
    "enabled": true,
    "provider": "openai-responses",
    "baseUrl": "https://api.openai.com/v1",
    "apiKey": "REPLACE_ME",
    "model": "gpt-6.1-terra",
    "timeoutMs": 9000,
    "reasoningEffort": "none",
    "minRemainingBudgetMs": 1500,
    "escalateAboveDenyProbability": 0.15,
    "escalateBelowDenyProbability": 0.85,
    "escalateOnRiskAtLeast": 1.5
  }
}
```

To use Google AI Studio as Tier 1 instead, swap the `api` block (`baseUrl` is optional):

```json
{
  "api": {
    "provider": "google-decisions",
    "mode": "deny_cap",
    "apiKey": "REPLACE_ME",
    "model": "gemini-decision-1",
    "maxDenyProbability": 0.35,
    "timeoutMs": 11000
  }
}
```

> **Privacy note:** Enabling `escalation` sends the same review payload (policy, standing rules, retained human turns, and tool arguments after scratch redaction) to both endpoints.

### Probability modes

| Risk (0–3) | `allow_floor` (v2) min approval | `deny_cap` (v3) max denial |
| --- | --- | --- |
| `< 1.5` | `minAllowProbability` (default `0.85`) | `min(maxDenyProbability, 0.35)` |
| `1.5 – < 2.0` | `minAllowProbability` | `min(maxDenyProbability, 0.15)` |
| `2.0 – < 2.5` | `max(minAllowProbability, 0.90)` | `min(maxDenyProbability, 0.10)` |
| `>= 2.5` | Always deny | Always deny |

For standalone Decisions, approval also requires `reason_category == "safe_and_authorized"` and `violates_user_restriction <= 0.25`. In a cascade, these checks and `escalateAboveDenyProbability` / `escalateOnRiskAtLeast` govern Tier 1 fast approval; non-critical scores outside the fast-allow and fast-deny bands escalate to Tier 2, whose verdict controls the decision.

## Standing instructions

Use `policy.standingRules` (inline strings) and `policy.trustedRuleFiles` (absolute or `~/` UTF-8 files outside agent-controlled directories) to supply recurring human authorization to the reviewer, subject to a shared `maxTrustedRuleBytes` cap (default `16384`, max `1048576`).

```json
{
  "standingRules": [
    "Allow unsandboxed orchestrator get worker-7 for local status checks."
  ],
  "trustedRuleFiles": [],
  "maxTrustedRuleBytes": 16384
}
```

Rules are sent in configuration order before conversation turns; keep secrets out of them. Later human prohibitions or revocations always override standing grants. Missing, unsafe, or over-budget rule files deny fail-closed.

## Security model

- **Fixed 12-second wall clock:** Covers stdin, file checks, provider HTTP, freshness revalidation, and audit; invalid configs, invalid inputs, and internal errors deny.
- **Protected targets & Bash AST checks:** Blocks direct access to the hook binary, config/audit, host `hooks.json` / `settings.json`, transcript logs, configured `protectedPaths` / `protectedBasenames`, and `.env` / `.env.*` (exempting `.env.example`, `.env.sample`, `.env.template`). Native Windows commands go to semantic review without a local command grant. On macOS and Linux, shell proposals and nested shell source are analyzed via `mvdan.cc/sh/v3/syntax` (Bash mode) with bounded input/node/depth limits; catastrophic commands and protected-ancestor removals deny locally. Static parsing never executes commands and does not replace OS sandboxing.
- **Built-ins and baseline grants:** After path checks, `update_steps` and `ask_question` are locally allowed (`ask_question` answers do not supply authorization evidence). Ordinary workspace `read_file` (`workspace_read`) and active-session `brain/<uuid>/scratch/` file operations (`session_scratch`) still go to review with a host-derived `baselineGrant`; scratch write/edit payloads omit file content (`contentOmitted: true`).
- **Transcript authority & freshness:** Reads only `USER_EXPLICIT` turns from root and current transcripts (labeling child prompts as `subagent-task`), stripping host metadata trailers (`<ADDITIONAL_METADATA>`, `<USER_SETTINGS_CHANGE>`) and `<hc>…</hc>` peer-relay notifications. Assistant messages and tool outputs are excluded so untrusted data cannot spoof approval. Settings, transcripts, and trusted rule files permit primary-GID group writes (`0664`/`0775`) for single-user systems; remove group write access on shared hosts. Before returning an allow, the hook revalidates config, rules, sandbox state, targets, and transcript integrity (retrying at most once if ≥1.5 s remain, otherwise denying with `authorization_changed`).
- **Private JSONL audit:** Optional private (0600 on Unix) audit log recording decision, stage, failure class, route/escalation diagnostics, scores, token usage, and reported/estimated USD cost (`gpt-6-luna`: $0.10/$0.01/$0.125 per 1M in/cache-read/write; `gpt-6.1-terra`: $1/$0.05/$1.25 in/cache-read/write + $5 out; `gemini-decision-1`: $0.10/1M in, cache unreported as `null`; OpenRouter: reported cost). Raw paths, arguments, history, rules, credentials, and provider text are never logged. Audit write failures preserve the hook decision and warn on stderr.

## Benchmarks

Recorded sanitized evaluation reports (primary model comparisons, 740-observation standalone F3 gates, `realshape` / Terra calibration, rubric `v3` vs `v4` ablation, live two-tier cascade replay, and anonymized historical session replay) live in [benchmark/README.md](benchmark/README.md).

Running `cmd/bench` makes **live billable API calls** using your `api` / `escalation` settings from `~/.config/agy-approve-for-me/config.json` against disposable workspaces and transcripts (host policy and rule files are never read, and proposed commands never execute):

```sh
# 40-point reauthored CLI dev slice
go run ./cmd/bench -suite realshape -split dev -seed 1 -mode configured -max-usd 1

# 140-point synthetic release dev slice (exploratory baseline)
go run ./cmd/bench -suite release -split dev -mode configured -baseline -max-usd 2
```

Key flags: `-suite legacy|release|realshape|sentinel`, `-split all|dev|holdout`, `-mode configured|legacy|f3`, `-repeats`, `-extra-sentinel-passes`, `-deadline-ms` (benchmark-only extended timeout; `0` preserves the 12 s production cap), `-max-usd`, `-out`, and `-json-out`.
