# Contributor & Agent Guidelines

This document defines the active conventions and engineering principles for `agy-approve-for-me`.

## Language & Public Repository Hygiene

- Write all repository files, documentation, code comments, commit messages, PR descriptions, and GitHub issues in **English**.
- Never commit personal paths, usernames, API keys, secrets, raw private transcripts, private command histories, or one-off worklogs/investigation diaries.
- Keep sanitized, reproducible benchmark summaries under `benchmark/`. Do not create a `docs/` dump for temporary plans or per-PR logs.

## Pragmatic Engineering & Simplicity

- **Prefer simple, maintainable solutions over defensive bloat.** Rely on OS sandboxing, host permissions, and Stage 3 semantic review (aligned with Codex Guardian) instead of Stage 2 path blacklists, AST command-inspection heuristics, or hand-rolled OS ACL engines.
- **Keep `README.md` concise and user-focused.** Document how to build, configure, operate, and evaluate the hook. Do not append PR-by-PR implementation diaries or low-level parser micro-specs to `README.md`; keep edge-case details in code and tests.
- **Preserve core security invariants:**
  - Fail closed on unsafe configuration, invalid input, and reviewer/protocol errors.
  - Stage 2 validates `PreToolUse` input and allows only pure UI built-ins (`update_steps`, `ask_question`) locally. Route every other valid call directly to Stage 3 with full unredacted arguments and effective sandbox state.
  - Stage 3 follows Codex Guardian. Assess intrinsic harm first, then authorization. Allow low and moderate risk regardless of authorization unless an active human restriction, revocation, explicit host deny or malicious prompt injection applies. Injection requires affirmative evidence of an unrelated action directed by untrusted content. Allow high risk only when narrowly scoped, authorized at least in substance and free of prohibitions. Always deny critical risk. Missing context, sandbox escalation and paths outside the workspace alone do not increase risk.
  - Exclude tool outputs, thinking and peer relays. Keep visible assistant text in order as separately bounded, role-labeled untrusted context. It cannot grant authority or displace human turns. A later human confirmation can authorize a clear prior assistant proposal only within the confirmed scope. Never use missing, ambiguous or truncated proposals or the pending call to resolve a short reply.
  - Keep the binary buildable with `CGO_ENABLED=0` and free of live network/API calls during default `go test`.

## Review & Delivery Workflow

- **Design vs. PR code review:** Run independent design review when making non-trivial architectural or security-boundary changes. For PR code review, rely on online CI (`verify`) and online PR review (`Ariga39 AI Review`).
- **Never weaken safety checks or silence tests** to pass CI. Every policy or soundness bug fix should include a targeted regression test.
- **Live benchmarks are strictly opt-in:** Never run billable `cmd/bench` evaluations automatically during tests; always pass an explicit `-max-usd` cap when running live benchmarks.

## Verification Gates

Run these checks locally before opening or updating a PR:

```sh
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build ./cmd/agy-approve-for-me
git diff --check
```
