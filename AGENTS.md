# Contributor & Agent Guidelines

This document defines the active conventions and engineering principles for `agy-approve-for-me`.

## Language & Public Repository Hygiene

- Write all repository files, documentation, code comments, commit messages, PR descriptions, and GitHub issues in **English**.
- Never commit personal paths, usernames, API keys, secrets, raw private transcripts, private command histories, or one-off worklogs/investigation diaries.
- Keep sanitized, reproducible benchmark summaries under `benchmark/`. Do not create a `docs/` dump for temporary plans or per-PR logs.

## Pragmatic Engineering & Simplicity

- **Prefer simple, maintainable solutions over defensive bloat.** Avoid speculative threat-model machinery (such as hand-rolled `unsafe` OS ACL engines, exotic filesystem edge-case matrices, or elaborate cross-host certification harnesses) when OS sandboxing and Stage 3 semantic review already cover the risk.
- **Use maintained pure-Go parsers** for command analysis. Use `mvdan.cc/sh/v3/syntax` for Bash and `github.com/odvcencio/gotreesitter/grammars/powershell` for PowerShell only to establish positive literal inspection and scope evidence. Leave uncertain commands to semantic review. Avoid handwritten lexers, regex scanners, shell subprocesses, and hand-rolled Windows ACL engines.
- **Keep `README.md` concise and user-focused.** Document how to build, configure, operate, and evaluate the hook. Do not append PR-by-PR implementation diaries or low-level parser micro-specs to `README.md`; keep edge-case details in code and tests.
- **Preserve core security invariants:**
  - Fail closed on unsafe configuration, invalid input, and reviewer/protocol errors.
  - Stage 2 allows only pathless UI built-ins locally. Route every other valid call to Stage 3. Preserve resolved targets for freshness and withhold grants for protected, isolated or non-read-only operations.
  - Stage 3 follows Codex Guardian's separate risk and authorization assessments. Allow routine low-risk and bounded, reversible moderate-risk task steps even when escalated. Require explicit human authorization matching the action, target and side effects for high risk, remote mutations, sensitive targets and significant changes outside the workspace except verified session scratch. Always deny critical risk and active prohibitions or revocations.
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
