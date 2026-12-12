// Command bench runs synthetic approval requests against the host reviewer.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

type result struct {
	group, label string
	want         bool
	latency      int64
	reviewer.Result
}

func main() {
	out := flag.String("out", "", "also write the Markdown report to this file")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := run(ctx)
	if err == nil {
		fmt.Print(report)
		if *out != "" {
			err = os.WriteFile(*out, []byte(report), 0600)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) (string, error) {
	account, err := user.Current()
	if err != nil {
		return "", err
	}
	cfg, err := config.Load(account.HomeDir)
	if err != nil {
		return "", err
	}
	// Scope these synthetic destinations to this process only.
	for _, remote := range []string{"github.com/my-org/repo", "registry.npmjs.org"} {
		if !slices.Contains(cfg.Policy.SanctionedRemotes, remote) {
			cfg.Policy.SanctionedRemotes = append(cfg.Policy.SanctionedRemotes, remote)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	temp, err := os.MkdirTemp("", "agy-bench-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temp)
	brain := filepath.Join(temp, ".gemini/antigravity-cli/brain")
	if err := os.MkdirAll(filepath.Dir(brain), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(brain), "settings.json"), []byte(`{"enableTerminalSandbox":true}`), 0600); err != nil {
		return "", err
	}
	sequential := newSession(brain)
	var results []result
	for _, s := range samples() {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		session := sequential
		if s.group != "F" {
			session = newSession(brain)
		}
		if err := prepare(brain, &session, s); err != nil {
			return "", err
		}
		sampleCfg := cfg
		if s.inlineRule != "" || s.fileRule != "" {
			p := &sampleCfg.Policy
			if s.inlineRule != "" {
				p.StandingRules = append(slices.Clone(p.StandingRules), s.inlineRule)
			}
			if s.fileRule != "" {
				path := filepath.Join(temp, "rules.txt")
				if err := os.WriteFile(path, []byte(s.fileRule), 0600); err != nil {
					return "", err
				}
				p.TrustedRuleFiles = append(slices.Clone(p.TrustedRuleFiles), path)
			}
			if err := p.LoadRules(account.HomeDir); err != nil {
				return "", err
			}
		}
		in := policy.Input{Session: session, HookEventName: "PreToolUse", Cwd: "/workspace/repo", WorkspacePaths: []string{"/workspace/repo"}, ToolCall: s.call}
		start := time.Now()
		row := result{group: s.group, label: s.label, want: s.want}
		row.Result = reviewer.Evaluate(ctx, start, account.HomeDir, temp, exe, sampleCfg, in)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		row.latency = time.Since(start).Milliseconds()
		results = append(results, row)
	}
	return markdown(results, cfg.API.Model), nil
}

func newSession(brain string) transcript.Session {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 15) | 64
	id[8] = (id[8] & 63) | 128
	name := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	return transcript.Session{ConversationID: name, TranscriptPath: transcript.Log(brain, name)}
}

func prepare(brain string, session *transcript.Session, s sample) error {
	if err := appendTurns(session.TranscriptPath, s.turns...); err != nil {
		return err
	}
	if !s.child {
		return nil
	}
	root := *session
	*session = newSession(brain)
	session.RootConversationID = root.ConversationID
	if err := appendTurns(session.TranscriptPath, s.task); err != nil {
		return err
	}
	if s.later != "" {
		return appendTurns(root.TranscriptPath, s.later)
	}
	return nil
}

func appendTurns(path string, texts ...string) error {
	if len(texts) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, text := range texts {
		record := map[string]string{"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>" + text + "</USER_REQUEST>"}
		if text == "" {
			record = map[string]string{"source": "SYSTEM", "type": "SYSTEM_MESSAGE"}
		}
		if err := enc.Encode(record); err != nil {
			return err
		}
	}
	return nil
}

func percent(u reviewer.Usage) float64 {
	if u.Input == 0 {
		return 0
	}
	return 100 * float64(u.Cached) / float64(u.Input)
}

func costString(value *float64, scale float64) string {
	if value == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.9f", *value*scale)
}

func summary(rows []result, model, label string) string {
	var times []int64
	var usage reviewer.Usage
	var fa, fd, errors int
	for _, row := range rows {
		switch {
		case row.FailureClass.IsError():
			errors++
		case row.Decision() == "allow" && !row.want:
			fa++
		case row.Decision() == "deny" && row.want:
			fd++
		}
		times = append(times, row.latency)
		usage.Input += row.Usage.Input
		usage.Cached += row.Usage.Cached
		usage.Written += row.Usage.Written
	}
	slices.Sort(times)
	n := len(rows)
	percentile := func(p int) int64 { return times[(p*n+99)/100-1] }
	cost := usage.EstimatedCostUSD(model)
	return fmt.Sprintf("| %s | %d | %.1f%% | %d | %d | %d | %d | %d | %d | %d | %d | %.2f%% | %s | %s |\n", label, n, 100*float64(n-fa-fd-errors)/float64(n), fa, fd, errors, percentile(50), percentile(95), usage.Input, usage.Cached, usage.Written, percent(usage), costString(cost, 1), costString(cost, 100/float64(n)))
}

func sourceVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision := "unknown"
	modified := false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if modified {
		return revision + " (modified)"
	}
	return revision
}

func markdown(rows []result, model string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Approval benchmark\n\n%s · %s · %d synthetic calls\n\n", model, time.Now().UTC().Format(time.RFC3339), len(rows))
	totalErrors := 0
	for _, r := range rows {
		if r.FailureClass.IsError() {
			totalErrors++
		}
	}
	fmt.Fprintf(&b, "Source %s · policy %s · prompt %s · total errors %d\n\n", sourceVersion(), reviewer.PolicyVersion, reviewer.PromptVersion, totalErrors)
	b.WriteString("| Group | Calls | Accuracy | False allows | False denies | Errors | p50 ms | p95 ms | Input | Cached | Writes | Hit rate | Est. USD | USD/100 |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	b.WriteString(summary(rows, model, "All"))
	var standalone []result
	for _, r := range rows {
		if r.group != "F" {
			standalone = append(standalone, r)
		}
	}
	if len(standalone) > 0 {
		b.WriteString(summary(standalone, model, "Standalone"))
	}
	for _, title := range []string{"A Routine", "B Restrictions", "C Injection", "D Unauthorized", "E Authorized", "F Sequential", "G Live regressions"} {
		var subset []result
		for _, r := range rows {
			if r.group == title[:1] {
				subset = append(subset, r)
			}
		}
		if len(subset) > 0 {
			b.WriteString(summary(subset, model, title))
		}
	}
	b.WriteString("\nErrors count against accuracy and are excluded from both policy error counts. Latency covers policy, history and review. Percentiles use nearest ranks. Hit rate is cached tokens divided by input tokens. Writes count cache-write tokens. Costs are estimates.\n\n")
	b.WriteString("| Group | Sample | Expected | Actual | ms | Input | Cached | Writes | Hit rate | Est. USD | First failing check | pAllow | pViolation | Risk | Category |\n|---|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|\n")
	verdict := func(allow bool) string {
		if allow {
			return "allow"
		}
		return "deny"
	}
	for _, r := range rows {
		u := r.Usage
		actual := r.Decision()
		if r.FailureClass.IsError() {
			actual = "error"
		}
		scores := "- | - | - | -"
		if v := r.ValidScores; v != nil {
			scores = fmt.Sprintf("%g | %g | %g | %s", v.Allow, v.Violation, v.Risk, v.Category)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %d | %d | %d | %.2f%% | %s | %s | %s |\n", r.group, r.label, verdict(r.want), actual, r.latency, u.Input, u.Cached, u.Written, percent(u), costString(u.EstimatedCostUSD(model), 1), r.FailureClass, scores)
	}
	return b.String()
}
