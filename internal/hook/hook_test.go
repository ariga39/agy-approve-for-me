package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func TestRetryBudget(t *testing.T) {
	var production Options
	if production.canRetry(1499*time.Millisecond) || !production.canRetry(1500*time.Millisecond) {
		t.Fatal("retry must require at least 1.5 seconds")
	}
	fast := Options{MinimumRetryTime: 100 * time.Millisecond}
	if !fast.canRetry(100*time.Millisecond) || fast.canRetry(99*time.Millisecond) {
		t.Fatal("retry option ignored")
	}
}

func TestEarlyDenialsAreLocal(t *testing.T) {
	now := time.Now()
	for input, want := range map[string]reviewer.FailureClass{"{": reviewer.InvalidInput, "{}": reviewer.InvalidConfig} {
		r := Run(now, Budget, strings.NewReader(input), nil, func() string { return "" })
		if r.DecisionSource != "local" || r.FailureClass != want || r.PrimarySent {
			t.Fatal(r)
		}
	}
}

func TestUIWithoutSecondPass(t *testing.T) {
	home := testhost.Home(t)
	dir := filepath.Join(home, config.Dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"api":{"baseUrl":"https://example.invalid","apiKey":"fixture","timeoutMs":500},"policy":{"maxUserHistoryBytes":100},"audit":{"enabled":true,"path":"~/.config/agy-approve-for-me/audit.jsonl"}}`), 0400); err != nil {
		t.Fatal(err)
	}
	// A directory at the audit leaf fails even under elevated accounts.
	if err := os.Mkdir(filepath.Join(dir, "audit.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"update_steps", "ask_question"} {
		loads := 0
		in := policy.Input{Cwd: home, HookEventName: "PreToolUse", ToolCall: policy.Call{Name: name}}
		start := time.Now()
		r := Evaluate(start, start.Add(Budget), home, in, func(home string) (config.Config, error) { loads++; return config.Load(home) })
		if loads != 1 || r.Decision() != "allow" || !r.AuditFailed {
			t.Fatal(name, loads, r)
		}
	}
}

func TestInputValidation(t *testing.T) {
	now := time.Now()
	for _, raw := range []string{`{"cwd":"x","Cwd":"y"}`, `{"toolCall":{"name":"x","name":"y"}}`, "{\"cwd\":\"\xff\"}"} {
		r := EvaluateInput(now, now.Add(Budget), strings.NewReader(raw), nil, func() string { t.Fatal("invalid input reached evaluation"); return "" })
		if r.FailureClass != reviewer.InvalidInput {
			t.Fatal(r)
		}
	}
	_, in, err := ReadInput(strings.NewReader(`{"toolCall":{"args":{"Name":"A","name":"B","headers":{"Accept":"a","accept":"b"}}}}`))
	if err != nil || len(in.ToolCall.Args) != 3 {
		t.Fatal(err, in)
	}
}

func TestPendingWatchdogUpdate(t *testing.T) {
	for range 32 {
		updates := make(chan time.Time, 1)
		updates <- time.Now().Add(time.Second)
		r := runUntil(time.Now().Add(-time.Second), updates, func(time.Time) reviewer.Result { return reviewer.Result{} })
		if r.Decision() != "allow" {
			t.Fatal(r)
		}
	}
}

func TestAuditReserve(t *testing.T) {
	end := time.Now()
	later := end.Add(time.Second)
	if !reviewDeadline(end, end, 0).Equal(end.Add(-auditReserve)) || !reviewDeadline(end, later, 0).Equal(end) || !reviewDeadline(end, later, 1).Equal(end.Add(-auditReserve)) {
		t.Fatal("incorrect audit reserve")
	}
}
