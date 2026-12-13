package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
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
	home := t.TempDir()
	dir := filepath.Join(home, config.Dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"api":{"baseUrl":"https://example.invalid","apiKey":"fixture","timeoutMs":500},"policy":{"maxUserHistoryBytes":100},"audit":{"enabled":true,"path":"~/.config/agy-approve-for-me/audit.jsonl"}}`), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	for _, name := range []string{"update_steps", "ask_question"} {
		loads := 0
		in := policy.Input{Cwd: home, HookEventName: "PreToolUse", ToolCall: policy.Call{Name: name}}
		start := time.Now()
		r := Evaluate(start, start.Add(Budget), home, in, func(home string) (config.Config, error) { loads++; return config.Load(home) })
		if loads != 1 || r.Decision() != "allow" || !r.AuditFailed && os.Getuid() != 0 && runtime.GOOS != "windows" {
			t.Fatal(name, loads, r)
		}
	}
}
