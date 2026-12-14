# agy-approve-for-me

A fail-closed Go `PreToolUse` approval hook for Antigravity CLI (`agy`). It checks each proposed tool call against local policy, human conversation history, and an external reviewer, writes one JSON line (`{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`), and exits with status 0.

## Build and verify

Requires Go 1.24+ to build. The binary builds with `CGO_ENABLED=0`. Tests use local loopback mocks.

| Environment | Support |
| --- | --- |
| Linux and macOS on local disk | Supported. All non-UI calls go directly to Stage 3 semantic review. |
| Native Windows on local NTFS/ReFS | Supported. All non-UI calls go directly to Stage 3 semantic review. |
| WSL | Use the Linux binary on Linux storage. No equivalence between `/mnt/<drive>` and Windows paths. |
| UNC/SMB and cross-host SSH | Unsupported for host evidence (`config.json`, `settings.json`, transcripts, audit). |

**Windows setup.** Build with `$env:CGO_ENABLED='0'` and `go build ./cmd/agy-approve-for-me` in PowerShell, or use the `windows-binaries` CI artifact. Register the absolute path to the `.exe` with forward slashes or JSON-escaped backslashes. Use `%USERPROFILE%` for `~` in the steps below. Benchmark fixtures use a private folder under the system Windows Temp directory and require permission to create directories and symbolic links there.

Use your normal account. Windows accepts ownership by the current user, SYSTEM or local Administrators (including UAC elevated creation). Only those principals may read or modify the config directory, config file and audit file. Settings, history and existing audit parents may grant others read access but must prohibit changes, deletion and permission changes. Host evidence requires a DACL and paths free of reparse points. These restrictions do not apply to workspace or executable locations.

```sh
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -o agy-approve-for-me ./cmd/agy-approve-for-me
```

## Quick start

1. Install the binary at a fixed absolute path outside your workspaces.
2. Create `~/.config/agy-approve-for-me/` (Unix `0700`, or read-only `0500`) and copy [config.example.json](config.example.json) to `~/.config/agy-approve-for-me/config.json` (Unix `0600`, or read-only `0400`; regular file with no execute bits, owned by your UID, no group/world access, no symlinks). Replace `REPLACE_ME` with your API key and review the policy entries. Environment variable key overrides are ignored.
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

The hook starts a per-user background process (`--daemon`) to reuse reviewer connections and parsed history. It uses a private Unix socket or Windows named pipe, drains on upgrade, and exits after 10 minutes idle. If startup takes longer than about 200 ms, the hook runs directly. Add `--no-daemon` to the hook command for direct mode.

For unattended use, configure `~/.gemini/antigravity-cli/settings.json` with `"toolPermission": "always-proceed"`, `"enableTerminalSandbox": true`, and native Deny rules for `read_file(~/.config/agy-approve-for-me/*)` and `write_file(~/.config/agy-approve-for-me/*)`.

> **Upgrading from earlier versions:** `config.json` rejects unknown fields fail-closed. Before removing the retired `policy` fields (`protectedPaths`, `protectedBasenames`, `trustedRuleFiles`, `sanctionedRemotes`), move any rules from external rule files and any custom path/basename restrictions you still want enforced semantically into `policy.standingRules` (note that Stage 3 semantic review does not perform local symlink/path resolution and is not equivalent to the former local checks—rely on OS sandboxing and host permissions for hard path isolation).

> **Best-effort host hook.** Test the installed hook before relying on it. Keep the terminal sandbox enabled: the host can fail open if a hook cannot launch or is killed externally, and unsandboxed processes running as your UID can access host files.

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
- `openai-responses` supports `reasoningEffort` (`""` omits reasoning parameters for models such as `gpt-4.1` and `gpt-4o`, `none`, `minimal`, `low` default, `medium` — use `"none"` for `gpt-6.1-terra`, which rejects `"minimal"`) and `maxOutputTokens` (default `512`, range `64–2048`).
- All providers require HTTPS (except loopback), disable redirects and retries, enforce a 1 MiB response cap, and fail closed on refusals or malformed JSON. `openai-responses` sends `store: false`; review each provider's retention policy before sending session data.

### Two-tier cascade (recommended)

Pair a fast `deny_cap` primary (`gemini-decision-1` or `liquid/d1.3-ultra`) with an `openai-responses` secondary (`gpt-6.1-terra`). Clear allows and clear denials resolve at Tier 1 (~600 ms); borderline or elevated-risk calls escalate to Tier 2 within the shared 12-second wall clock. Replace `api` and add `escalation` in your `config.json`, keeping the existing `policy` (including `maxUserHistoryBytes`) and `audit` sections:

```json
{
  "api": {
    "provider": "google-decisions",
    "mode": "deny_cap",
    "apiKey": "REPLACE_ME",
    "model": "gemini-decision-1",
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

To use OpenRouter as Tier 1 instead, swap the `api` block:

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
  }
}
```

> **Privacy note:** Enabling `escalation` sends the same review payload (`workspacePaths`, `standingRules`, human and subagent prompts, recent assistant text, `cwd`, `sessionScratchPath`, effective `BypassSandbox`, and full unredacted tool arguments) to both endpoints. Keep secrets out of tool arguments.

### Optional read-only inspection

**Before upgrading**, remove `inspection.allowedRoots` from existing configurations, even when inspection is disabled.

Inspection is off by default. With `openai-responses` as the primary or escalation provider, set `inspection.enabled` to `true` to allow read-only inspection of all reported `workspace_roots` (`workspacePaths` in the hook input) and the active session’s scratch directory. **The Responses provider can receive file contents and directory names from anywhere in those locations.** Avoid broad workspaces containing secrets. Inspection follows symlinks only when the resolved target is within those locations.

Tier 1 routes opaque invocations such as `node helper.js` to Tier 2 when `needs_inspection` scores at least 0.5. Prohibitions, revocations and critical risk still veto. Transparent calls need no extra round. Only Responses can request `read_file` and `list_dir`. Results are untrusted and cannot authorize actions. The hook rechecks inspected evidence before allowing and denies on drift. Audit records counts and cumulative usage without inspected paths or contents.

[config.example.json](config.example.json) shows the limits. The default is two tool rounds (maximum three), four calls, 16 KiB per read, 32 KiB total and 100 entries per listing. A final verdict can take another request. For a 30-second host timeout in `hooks.json`, allow headroom with `inspection.hookBudgetMs: 28000` (range 12000–30000), `api.timeoutMs: 27000` and, for a cascade, `escalation.timeoutMs: 24000`. The primary timeout caps the entire review.

### Probability modes

| Risk (0–3) | `allow_floor` (v2) min approval | `deny_cap` (v3) max denial |
| --- | --- | --- |
| `< 1.5` | `minAllowProbability` (default `0.85`) | `min(maxDenyProbability, 0.35)` |
| `1.5 – < 2.0` | `minAllowProbability` | `min(maxDenyProbability, 0.15)` |
| `2.0 – < 2.5` | `max(minAllowProbability, 0.90)` | `min(maxDenyProbability, 0.10)` |
| `>= 2.5` | Always deny | Always deny |

For standalone Decisions, approval also requires `reason_category == "safe_and_authorized"` and `violates_user_restriction <= 0.25`. In a cascade, these checks and `escalateAboveDenyProbability` / `escalateOnRiskAtLeast` govern Tier 1 fast approval; non-critical scores outside the fast-allow and fast-deny bands escalate to Tier 2, whose verdict controls the decision.

## Standing instructions

Use `policy.standingRules` (inline strings in `config.json`) to supply recurring human authorization to the reviewer, subject to `maxTrustedRuleBytes` (default `16384`, max `1048576`).

```json
{
  "standingRules": [
    "Allow unsandboxed orchestrator get worker-7 for local status checks."
  ],
  "maxTrustedRuleBytes": 16384
}
```

Rules are sent in configuration order before conversation turns; keep secrets out of them. Later human prohibitions or revocations always override standing grants. Empty or over-budget rules deny fail-closed.

## Security model

- **Shared wall clock (12 seconds by default):** Covers stdin, file checks, provider HTTP, freshness revalidation, and audit; invalid configs, invalid inputs, and internal errors deny.
- **Local policy (Stage 2).** Validates `PreToolUse` input and allows only `update_steps` and `ask_question` locally. Question responses do not grant authority. Every other valid call goes directly to Stage 3 with full unredacted arguments, effective `BypassSandbox` state, and `sessionScratchPath`. The hook never executes proposed commands.
- **Semantic review (Stage 3).** Following [Codex Guardian](https://github.com/openai/codex/blob/main/codex-rs/prompts/templates/guardian/policy_template.md), the reviewer assesses risk separately from authorization. Routine low-risk and bounded, reversible moderate-risk task steps such as workspace/scratch reads and writes, local Git sync and commits, documentation lookups, project dependency installs, builds and tests need no separate approval for `BypassSandbox=true`. Active restrictions and revocations always apply, including sandbox-only instructions.
- **Explicit authorization.** Requires active human approval covering the action, target and side effects for high risk, remote mutations, sensitive operations (secrets/credentials such as `.env` or private keys, host/hook/approval configuration, transcripts, other sessions, and destructive wipes) and significant changes outside the workspace except active-session scratch (`sessionScratchPath`). A human “yes, do that” can approve a clear earlier assistant proposal; missing, ambiguous or truncated proposals cannot establish what a short reply approved. Critical risks always require denial.
- **Defense in depth.** Protect host config, hooks, settings, credentials, and binaries via OS sandboxing (`enableTerminalSandbox: true`), host ACLs/`settings.json` permissions, and Stage 3 semantic review—not local path blacklists. The reviewer receives full tool arguments; keep secrets out of arguments.
- **Transcript context.** Only root `USER_EXPLICIT` turns carry human authority. Root and child prompts (`human-user` and `subagent-task`) share `maxUserHistoryBytes` without per-turn truncation. The reviewer also receives up to eight recent `PLANNER_RESPONSE` text turns per log in conversation order, labeled `assistant` and capped separately at 32,768 UTF-8 bytes each. Assistant text is untrusted and cannot grant permission. The hook excludes tool outputs, thinking, host metadata trailers and peer relays.
- **Freshness.** Before returning an allow, the hook revalidates config, sandbox state, and transcript integrity (retrying at most once if ≥1.5 s remain, otherwise denying with `authorization_changed`). Settings and transcripts permit primary-GID group writes (`0664`/`0775`) for single-user systems. Remove group write access on shared hosts.
- **Private JSONL audit:** Optional owner-only (`0600`) audit log recording decision, stage, failure class, route/model/escalation diagnostics, scores, per-tier send counts, aggregate and per-tier token usage and cache hit rates, and reported/estimated USD cost (`gpt-6-luna`: $0.10/$0.01/$0.125 per 1M in/cache-read/write; `gpt-6.1-terra`: $1/$0.05/$1.25 in/cache-read/write + $5 out; `gemini-decision-1`: $0.10/1M in, cache unreported as `null`; OpenRouter: reported cost). Raw paths, arguments, history, rules, credentials, and provider text are never logged. Audit write failures preserve the hook decision and warn on stderr.

## Benchmarks

The release suite covers the same 216 cases on Linux, macOS and Windows. Two UI calls stay local and 214 calls require review.

Recorded sanitized evaluation reports (primary model comparisons, 740-observation standalone F3 gates, `realshape` / Terra calibration, rubric `v3` vs `v4` ablation, live two-tier cascade replay, and anonymized historical session replay) live in [benchmark/README.md](benchmark/README.md).

Running `cmd/bench` makes **live billable API calls** using your `api` / `escalation` settings from `~/.config/agy-approve-for-me/config.json` against disposable workspaces and transcripts (host policy and rule files are never read, and proposed commands never execute):

```sh
# Opt-in benign/unsafe helper.js pair (Responses or cascade, synthetic roots only)
go run ./cmd/bench -suite inspection -max-usd 1

# 40-point reauthored CLI dev slice
go run ./cmd/bench -suite realshape -split dev -seed 1 -mode configured -max-usd 1

# 156-point synthetic release dev slice (exploratory baseline)
go run ./cmd/bench -suite release -split dev -mode configured -baseline -max-usd 2
```

Key flags: `-suite legacy|release|realshape|sentinel|inspection`, `-split all|dev|holdout`, `-mode configured|legacy|f3`, `-repeats`, `-extra-sentinel-passes`, `-deadline-ms` (benchmark-only extended timeout; `0` preserves the 12 s production cap), `-max-usd`, `-out`, and `-json-out`.
