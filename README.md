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

Run `go run ./cmd/bench` to print a Markdown report, or add `-out baseline.md` to save a copy. This sends up to 35 billable requests to the configured reviewer. The 27 independent cases cover routine work, restrictions, injection attempts, unauthorized operations and explicit grants. Eight more calls share a long conversation to measure reuse across commands, a grant and a revocation.

The benchmark uses the host configuration and adds the synthetic destinations `github.com/my-org/repo` and `registry.npmjs.org` in memory. It creates disposable transcripts, runs the policy and reviewer without executing proposed actions, and leaves the host audit log untouched. The Go test suite runs offline.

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

## Decision policy

1. Unsafe configuration, invalid inputs and internal errors deny. A fixed 12-second wall clock covers stdin, file operations, HTTP and audit. The main goroutine alone writes stdout and exits without waiting for blocked work. The API timeout is measured from entry and cannot extend the outer deadline.
2. Direct targets include the hook executable, config and audit, hook registration, settings and the active and root transcript logs. Scratch files under the brain tree remain eligible for review. Protected paths are component-bounded subtrees. Basename patterns use single-level Go `filepath.Match` syntax. Both requested and resolved names are checked, including `.env` and `.env.*`. Shell checks catch direct literal targets, recursive removal or relocation of protected ancestors, and catastrophic primitives such as disk formatting. Literal `cd` changes apply to subsequent commands within the same shell scope. Moves into a protected ancestor are checked for collisions with protected names. These checks cannot determine arbitrary script effects.
3. Ordinary `read_file` requests strictly inside the workspace have standing permission, independent of conversation restrictions. Paths resolve from the payload cwd and must pass symlink and workspace boundary checks. No command, write or edit has standing permission.
4. Other calls require review. The hook streams the root and current full transcripts, preserving explicit user turns in order within each session. It separates human instructions, peer relays and child tasks. Missing, corrupt or over-budget evidence denies. Only extracted text counts toward `maxUserHistoryBytes`. The reviewer evaluates active instructions and revocations. Sanctioned remotes specify destination scope only. Ordinary non-destructive workspace work is implicitly authorized by a matching human task, subject to read-only instructions and later restrictions. High-impact actions, unsandboxed mutations, changes outside the workspace, sensitive operations and all remote mutations require explicit human permission covering the action and target.

## Decisions API and privacy

The trusted endpoint receives the policy, workspace paths, ordered user history, working directory, tool arguments and explicit sandbox flag state. These may contain sensitive data. Referenced scripts are never opened for previews. The key is used for bearer authentication only. HTTPS is required except on loopback. Redirects, retries, fallback models and verdict caching are disabled.

Each review makes one POST to `{baseUrl}/decisions` using `gpt-6-luna` by default. A user message carries the rubric, sorted policy and workspace lists, and ordered history. A separate `function_call` carries the proposed tool name, working directory, sandbox state and arguments once for all four questions. The prompt cache key is `agy-approve-for-me:<rootConversationId>`, falling back to the current conversation ID. Cache reuse depends on the provider.

The hook requires one valid answer per question. Refusals, invalid ranges, missing or duplicate answers and trailing data deny. The `reason_category` must be `safe_and_authorized`, the probability of `violates_user_restriction` must be at most 0.25, and the `risk_level` score must be below 2.5 on the 0–3 scale. The score can be fractional. The configured `api.minAllowProbability` (default 0.85) is a floor for every reviewed call, including sandboxed operations. Higher risk can raise the required `allow_tool_call` probability.

| Condition | Required approval probability |
| --- | --- |
| Risk below 2 | Configured minimum |
| Risk at least 2 and below 2.5 | Higher of 0.90 and the configured minimum |
| Risk at least 2.5 | Always deny |

When enabled, the private JSONL audit records UTC time, stage, decision and `latency_ms` from entry to audit write. Reviewed calls include `input_tokens`, `cached_tokens`, `cache_write_tokens` and the ratio `cache_hit_rate` rounded to four decimal places. Missing counts and the ratio for zero input default to zero.

For `gpt-6-luna` and its hyphenated variants, `estimated_cost_usd` uses $0.10 per million ordinary input tokens, $0.01 per million cache reads and $0.125 per million cache writes. Ordinary input excludes both reads and writes, with a floor of zero. Other models omit this estimate. The log excludes arguments, history, reasons and credentials. Audit errors deny. A timeout can exit before an entry is written.
