package audit

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func TestTelemetry(t *testing.T) {
	for _, tc := range []struct {
		model      string
		usage      *reviewer.Usage
		rate, cost float64
	}{
		{"gpt-6-luna", &reviewer.Usage{Input: 3000, Cached: 2000, Written: 500}, 0.6667, 0.0001325},
		{"gpt-6-luna-2026", &reviewer.Usage{Input: 100, Cached: 90, Written: 20}, 0.9, 0.0000034},
		{"gpt-6-luna", &reviewer.Usage{}, 0, 0},
		{"gpt-6-lunatic", &reviewer.Usage{Input: 4, Cached: 1}, 0.25, -1},
		{"custom", &reviewer.Usage{}, 0, -1},
		{"gpt-6-luna", nil, 0, -1},
	} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		stage := "review"
		if tc.usage == nil {
			stage = "policy"
		}
		r := validResult()
		r.Stage = stage
		if tc.usage != nil {
			r.Usage = *tc.usage
		}
		if err := Append(path, time.Now().Add(-20*time.Millisecond), tc.model, r); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var event map[string]any
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		if _, ok := event["usage_incomplete"]; ok {
			t.Fatal("unexpected incomplete usage flag")
		}
		if event["latency_ms"].(float64) < 20 {
			t.Fatal(string(data))
		}
		cost, ok := event["estimated_cost_usd"].(float64)
		if ok != (tc.cost >= 0) || (ok && math.Abs(cost-tc.cost) > 1e-14) {
			t.Fatal(string(data))
		}
		if tc.usage == nil {
			if _, ok := event["input_tokens"]; ok {
				t.Fatal(string(data))
			}
		} else if event["cache_hit_rate"] != tc.rate || event["cache_write_tokens"] != float64(tc.usage.Written) {
			t.Fatal(string(data))
		}
	}
}

func validResult() reviewer.Result {
	return reviewer.Result{PolicyVersion: reviewer.LegacyVersion, PromptVersion: reviewer.LegacyVersion, Stage: "review", ToolFamily: reviewer.Other, SandboxState: reviewer.NotApplicable, SandboxSource: reviewer.None,
		RetainedTurnBucket: "0", RetainedByteBucket: "0"}
}

func TestRejectUnknownDiagnostics(t *testing.T) {
	const bad = "CANARY_UNAPPROVED"
	// Decision is derived from FailureClass, so it cannot be injected through Append.
	r := validResult()
	if !validDiagnostics(r, r.Decision()) || validDiagnostics(r, bad) {
		t.Fatal("incorrect decision validation")
	}
	for field, mutate := range map[string]func(*reviewer.Result){
		"policy_version":        func(r *reviewer.Result) { r.PolicyVersion = bad },
		"prompt_version":        func(r *reviewer.Result) { r.PromptVersion = bad },
		"stage":                 func(r *reviewer.Result) { r.Stage = bad },
		"tool_family":           func(r *reviewer.Result) { r.ToolFamily = bad },
		"first_failing_check":   func(r *reviewer.Result) { r.FailureClass = bad },
		"http_status_class":     func(r *reviewer.Result) { r.HTTPStatusClass = bad },
		"sandbox_state":         func(r *reviewer.Result) { r.SandboxState = bad },
		"sandbox_source":        func(r *reviewer.Result) { r.SandboxSource = bad },
		"retained_turns_bucket": func(r *reviewer.Result) { r.RetainedTurnBucket = bad },
		"retained_bytes_bucket": func(r *reviewer.Result) { r.RetainedByteBucket = bad },
		"reason_category":       func(r *reviewer.Result) { r.ValidScores = &reviewer.Scores{Category: bad} },
	} {
		t.Run(field, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			r := validResult()
			mutate(&r)
			if err := Append(path, time.Now(), "test", r); err != os.ErrInvalid {
				t.Fatalf("got %v, want invalid diagnostic", err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("unexpected audit file")
			}
		})
	}
}

func TestAuthorizationChangedSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := validResult().Deny(reviewer.AuthorizationChanged, "Authorization changed.")
	if err := Append(path, time.Now(), "test", r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	var row map[string]any
	if err != nil || json.Unmarshal(data, &row) != nil || row["first_failing_check"] != "authorization_changed" || row["decision"] != "deny" {
		t.Fatal(err, row)
	}
}
