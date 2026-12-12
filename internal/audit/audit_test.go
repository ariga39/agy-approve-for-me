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
		usage      *reviewer.Usage
		rate, cost float64
	}{
		{&reviewer.Usage{Input: 3000, Cached: 2000, Written: 500}, 0.6667, 0.0001325},

		{&reviewer.Usage{}, 0, 0},
		{&reviewer.Usage{Input: 4, Cached: 1}, 0.25, -1},
		{&reviewer.Usage{}, 0, -1},
		{nil, 0, -1},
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
			if tc.cost >= 0 {
				r.EstimatedUSD = &tc.cost
				r.TotalCostUSD = &tc.cost
			} else {
				r.CostUnknown = true
			}
		}
		if err := Append(path, time.Now().Add(-20*time.Millisecond), r); err != nil {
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
	return reviewer.Result{Diagnostics: reviewer.Diagnostics{PrimaryProvider: "openai-decisions", PrimaryMode: "allow_floor", EffectiveRoute: "single", DecisionSource: "local"}, PolicyVersion: reviewer.LegacyVersion, PromptVersion: reviewer.LegacyVersion, Stage: "review", ToolFamily: reviewer.Other, SandboxState: reviewer.NotApplicable, SandboxSource: reviewer.None,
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
			if err := Append(path, time.Now(), r); err != os.ErrInvalid {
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
	if err := Append(path, time.Now(), r); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	var row map[string]any
	if err != nil || json.Unmarshal(data, &row) != nil || row["first_failing_check"] != "authorization_changed" || row["decision"] != "deny" {
		t.Fatal(err, row)
	}
}

func TestRejectCrossFieldDiagnosticsBeforeOpen(t *testing.T) {
	for name, change := range map[string]func(*reviewer.Result){
		"provider":                 func(r *reviewer.Result) { r.PrimaryProvider = "PRIVATE" },
		"mode":                     func(r *reviewer.Result) { r.PrimaryMode = "PRIVATE" },
		"source":                   func(r *reviewer.Result) { r.DecisionSource = "escalation" },
		"route":                    func(r *reviewer.Result) { r.EffectiveRoute = "cascade" },
		"verdict risk":             func(r *reviewer.Result) { r.VerdictRisk = "PRIVATE" },
		"verdict category":         func(r *reviewer.Result) { r.VerdictCategory = "PRIVATE" },
		"secondary":                func(r *reviewer.Result) { r.EscalationProvider = "PRIVATE" },
		"secondary HTTP":           func(r *reviewer.Result) { r.EscalationHTTPStatusClass = "PRIVATE" },
		"failure":                  func(r *reviewer.Result) { r.EscalationFailureClass = "PRIVATE" },
		"sent without trigger":     func(r *reviewer.Result) { r.EscalationSent = true },
		"trigger without provider": func(r *reviewer.Result) { r.EscalationTriggered = true },
		"layer time":               func(r *reviewer.Result) { r.PrimaryLatencyMS = -1 },
		"unknown with total":       func(r *reviewer.Result) { r.CostUnknown = true; r.TotalCostUSD = new(float64) },
		"negative cost":            func(r *reviewer.Result) { v := -1.; r.EstimatedUSD = &v },
		"infinite cost":            func(r *reviewer.Result) { v := math.Inf(1); r.ReportedUSD = &v },
		"nan score": func(r *reviewer.Result) {
			r.ValidScores = &reviewer.Scores{Category: "safe_and_authorized", Risk: math.NaN()}
		},
		"cache partition": func(r *reviewer.Result) { r.Usage = reviewer.Usage{Input: 100, Cached: 90, Written: 20} },
		"reasoning":       func(r *reviewer.Result) { r.Usage.Reasoning = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := validResult()
			change(&r)
			path := filepath.Join(t.TempDir(), "audit")
			if Append(path, time.Now(), r) != os.ErrInvalid {
				t.Fatal("invalid diagnostic accepted")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("file opened before validation")
			}
		})
	}
}

func TestRouteIdentity(t *testing.T) {
	for _, tc := range []struct{ provider, mode, route, policy, prompt string }{
		{"openai-decisions", "allow_floor", "single", "v2", "v2"},
		{"openrouter-decisions", "deny_cap", "single", "v3", "v3"},
		{"openai-responses", "verdict", "single", "v3", "v3-responses"},
		{"openrouter-decisions", "deny_cap", "cascade", "v3", "v3+responses"},
	} {
		r := validResult()
		r.PrimaryProvider, r.PrimaryMode, r.EffectiveRoute, r.DecisionSource = tc.provider, tc.mode, tc.route, "primary"
		r.PolicyVersion, r.PromptVersion = tc.policy, tc.prompt
		path := filepath.Join(t.TempDir(), "audit")
		if err := Append(path, time.Now(), r); err != nil {
			t.Fatal(tc, err)
		}
		data, err := os.ReadFile(path)
		var row map[string]any
		if err != nil || json.Unmarshal(data, &row) != nil || row["provider"] != tc.provider || row["mode"] != tc.mode || row["primary_provider"] != nil || row["primary_mode"] != nil || row["prompt_version"] != tc.prompt || row["policy_version"] != tc.policy {
			t.Fatal(tc, string(data))
		}
		r.PromptVersion = "v3+responses"
		if tc.route == "cascade" {
			r.PromptVersion = "v3"
		}
		if validDiagnostics(r, r.Decision()) {
			t.Fatal("wrong prompt accepted", tc)
		}
	}
}
