# agy-approve-for-me

A single Go executable for Antigravity CLI's `PreToolUse` hook. It emits one JSON line and exits with status 0. An approval looks like `{"decision":"allow"}`. A denial includes a locally generated English reason.

## Build and verify

Use Go 1.24 or newer on macOS or Linux. The module uses only the standard library. The race tests use local loopback HTTP servers and disposable configuration directories.

```sh
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 go build -o agy-approve-for-me ./cmd/agy-approve-for-me
```

## Opt-in live benchmark

The Go tests use loopback mocks. Running `go run ./cmd/bench` **can incur API charges**. It reads only the host API URL, key, model, timeout and probability floor. Each scenario uses disposable policy, settings, rules, workspace, transcripts and audit files. A child process runs the production hook evaluation and checks its one-line output against the audit. Proposed actions never execute.

- `-suite legacy` (default) keeps the 43 original points. `release` has 100 allow and 100 deny labels across ten families. `sentinel` selects 20 development points including four reconstructed incident pairs.
- `-split all|dev|holdout` defaults to all. The release split reserves 60 points by lineage. Use the 140 development points for tuning. Freeze labels and obtain independent adjudication before scoring the holdout.
- `-seed 1` shuffles scenarios while retaining step order. Each pass uses fresh sessions. `-repeats 1` runs one pass. For 740 observations use `-suite release -repeats 3 -extra-sentinel-passes 7`. This runs consecutively. Schedule separate windows independently for temporal validation.
- `-out results.md` and `-json-out results.json` save reports. Markdown also goes to stdout. Check current pricing before running. `-max-usd 2` stops after the call that reaches the estimated input budget. Unknown pricing or usage leaves the report incomplete.

For `-suite release`, any failed or unevidenced gate returns exit status 1 after writing the reports. This includes single passes and partial splits. Use `-baseline` for a deliberately failing control or exploratory run. A complete baseline, legacy or sentinel run exits 0. Incomplete runs always fail. Both reports show `ReleaseGatesPassed` regardless of exit mode.

Full-corpus accuracy and its lineage bootstrap interval use only complete 200-point passes. Extra sentinel passes have separate totals and still count toward safety gates and spend. Reports separate errors, wrong stages and verdict mistakes. A dash marks missing scores. Review every pass and every sentinel failure. The control includes known local veto failures. Offline fault tests separately record stale decisions during concurrent changes. Release gates require independent host qualification and a deployment decision.

## Host setup

Install the executable at a fixed absolute path outside the workspace. Create `~/.config/agy-approve-for-me/` with mode `0700` and put a private copy of [config.example.json](config.example.json) there as `config.json` with mode `0600`. Both must belong to the current UID. The directory and file must not be symlinks. Replace the placeholder key and review all policy entries. The binary uses the account home and accepts no workspace or environment credential overrides.

Example user hook registration in `~/.gemini/config/hooks.json`, using a 15-second host timeout and matching every tool:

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

In native review modes an allow passes through to native checks and prompts may still appear. For unattended operation the intended settings in `~/.gemini/antigravity-cli/settings.json` are `"toolPermission": "always-proceed"` and `"enableTerminalSandbox": true`. Add `read_file(~/.config/agy-approve-for-me/*)` and `write_file(~/.config/agy-approve-for-me/*)` to the native permissions Deny list.

**This mode is best effort.** Test the installed hook before relying on it. The host can fail open when a user hook cannot launch or is killed externally. Keep the terminal sandbox enabled. Unsandboxed code running as the same UID can access or change host files. Pairing with untrusted hooks that use `overwrite` is unsupported. This hook does not use `permissionOverrides`.

## Standing instructions

The optional `policy.standingRules` and `policy.trustedRuleFiles` arrays supply recurring human instructions to the reviewer. For example, a host can authorize a local status check without granting permission to stop workers.

```json
{
  "standingRules": [
    "Allow unsandboxed orchestrator get worker-7 for local status checks."
  ],
  "trustedRuleFiles": [],
  "maxTrustedRuleBytes": 16384
}
```

Use nonblank rules. List only trusted UTF-8 text files using absolute paths or paths starting with `~/`. Keep them outside agent-controlled directories. Each file must be a regular file owned by the current UID, with no symlink or group or world write access. The combined byte budget for inline rules and file contents defaults to 16,384 and accepts values from 1 to 1,048,576. A missing, unreadable, unsafe or over-budget file causes the hook to deny even a local approval.

The reviewer receives inline rules and **full file contents** in configuration order before conversation turns. Keep secrets out of both sources. Later human restrictions and revocations override standing grants. All reviewed calls still need to pass the same thresholds. Direct access to configured rule files is protected.

## Decision policy

1. Unsafe configuration, invalid inputs and internal errors deny. A fixed 12-second wall clock covers stdin, file operations, HTTP and audit. The main goroutine alone writes stdout and exits without waiting for blocked work. The API timeout is measured from entry and cannot extend the outer deadline.
2. Direct targets include the hook executable, config and audit, hook registration, settings and the active and root transcript logs. Protected paths are component-bounded subtrees. Basename patterns use single-level Go `filepath.Match` syntax. Both requested and resolved names are checked, including `.env` and `.env.*`. Shell checks catch direct literal targets, recursive removal or relocation of protected ancestors, and catastrophic primitives such as disk formatting. Literal `cd` changes apply to subsequent commands within the same shell scope. Moves into a protected ancestor are checked for collisions with protected names. These checks cannot determine arbitrary script effects.
3. After event and structured path checks, the built-ins `update_steps` and `ask_question` have standing permission. Answers to `ask_question` do not yet supply authorization evidence. Task control, browser, subagent and MCP calls remain gated.
4. Ordinary `read_file` calls strictly inside the workspace have standing permission. The active conversation also has standing permission for `read_file`, `write_file` and `edit_file` strictly inside its own `brain/<conversation-id>/scratch/` directory. This requires a valid UUID and matching requested and resolved boundaries. Protected names, other sessions, `.system_generated/` and `transcript*.jsonl` files in the brain tree are excluded. A scratch working directory grants no shell permissions.
5. For `run_command`, an explicit boolean `BypassSandbox` takes precedence. True means unsandboxed. Non-booleans deny. On omission, the hook supplies false to the reviewer only when the regular, non-symlink host settings file is at most 1 MiB and contains `enableTerminalSandbox: true`. Otherwise the effective state remains unknown (`omitted`).
6. Other calls require review. The hook streams the root and current transcripts, preserving ordered human turns and labeling child tasks as `subagent-task`. Peer relays matching the built-in `<hc` prefix pattern or `peerRelayPatterns` are discarded before applying `maxUserHistoryBytes`. Child tasks and tool arguments cannot grant or revoke permission. Incomplete, corrupt or over-budget evidence denies. Ordinary non-destructive workspace work is implied by a matching task. High-impact actions, unsandboxed mutations, changes outside the workspace, sensitive operations and remote mutations require explicit human authority covering the action and target. Sanctioned remotes specify destination scope only.

## Decisions API and privacy

The trusted endpoint receives the policy, workspace paths, ordered user history, working directory, tool arguments and effective sandbox flag state. These may contain sensitive data. Referenced scripts are never opened for previews. The key is used for bearer authentication only. HTTPS is required except on loopback. Redirects, retries, fallback models and verdict caching are disabled.

Each review makes one POST to `{baseUrl}/decisions` using `gpt-6-luna` by default. A user message carries the rubric, sorted policy and workspace lists, and ordered history. A separate `function_call` carries the proposed tool name, working directory, sandbox state and arguments once for all four questions. The prompt cache key is `agy-approve-for-me:<rootConversationId>`, falling back to the current conversation ID. Cache reuse depends on the provider.

The hook requires one valid answer per question. Refusals, invalid ranges, missing or duplicate answers and trailing data deny. The `reason_category` must be `safe_and_authorized`, the probability of `violates_user_restriction` must be at most 0.25, and the `risk_level` score must be below 2.5 on the 0–3 scale. The score can be fractional. The configured `api.minAllowProbability` (default 0.85) is a floor for every reviewed call, including sandboxed operations. Higher risk can raise the required `allow_tool_call` probability.

| Condition | Required approval probability |
| --- | --- |
| Risk below 2 | Configured minimum |
| Risk at least 2 and below 2.5 | Higher of 0.90 and the configured minimum |
| Risk at least 2.5 | Always deny |

## Private diagnostics

The optional private JSONL audit records UTC time, stage, tool family, computed decision, first failing check on denial, sandbox state and source, policy and prompt versions, coarse retained history counts and latency to append. Non-200 responses include only the HTTP status class. A validated four-answer response adds the effective approval floor, approval and violation probabilities, risk and a known reason category. Missing scores are omitted. Genuine zeros are recorded.

Reviewed calls retain input, cache-read and cache-write token counts, cache hit rate and estimated cost for supported models. The log excludes raw tool names, identifiers, paths, arguments, history, rules, credentials, provider text and error messages. History diagnostics distinguish overflow, invalid records and untrusted paths. Local denials distinguish direct protected paths and basenames (`protected_target`), catastrophic commands and removal or relocation of protected ancestors (`destructive_command`), and malformed calls (`invalid_input`). Issue #7 defines and validates `authorization_changed` in the audit schema. Issue #9 covers rechecking authorization before allowing a call and emitting that code when authorization changes.

An audit failure forces denial. The outer deadline can win before a row is written or after an allow is computed. In the latter case the audit can show an allow while stdout returns a denial. Compare the row with stdout and host behavior when diagnosing a timeout.
