package audit

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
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
		path := filepath.Join(testhost.Home(t), "audit.jsonl")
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
			for _, key := range []string{"input_tokens", "primary_send_count", "primary_usage", "escalation_usage"} {
				if _, ok := event[key]; ok {
					t.Fatal(string(data))
				}
			}
		} else if event["cache_hit_rate"] != tc.rate || event["cache_write_tokens"] != float64(tc.usage.Written) {
			t.Fatal(string(data))
		}
	}
}

func TestCacheUnknownAudit(t *testing.T) {
	path := filepath.Join(testhost.Home(t), "audit.jsonl")
	r := validResult()
	r.PrimaryProvider = "google-decisions"
	r.Usage = reviewer.Usage{CacheUnknown: true, Input: 208}
	cost := 208 * .10 / 1e6
	r.EstimatedUSD = &cost
	r.TotalCostUSD = &cost
	if err := Append(path, time.Now(), r); err != nil {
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
	rate, ok := event["cache_hit_rate"]
	if !ok || rate != nil || event["cache_unknown"] != true || event["input_tokens"] != float64(208) {
		t.Fatal(string(data))
	}
}

func TestCascadeUsage(t *testing.T) {
	path := filepath.Join(testhost.Home(t), "audit.jsonl")
	r := validResult()
	r.PrimaryProvider, r.PrimaryModel, r.PrimaryMode = "google-decisions", "gemini-decision-1", "deny_cap"
	r.EffectiveRoute, r.DecisionSource = "cascade", "escalation"
	r.PolicyVersion, r.PromptVersion = reviewer.Versions(r.PrimaryMode, true)
	r.PrimarySent, r.PrimarySendCount = true, 1
	r.EscalationProvider, r.EscalationModel = "openai-responses", "gpt-6.1-terra"
	r.EscalationTriggered, r.EscalationSent, r.EscalationSendCount = true, true, 2
	r.PrimaryUsage = reviewer.Usage{Input: 208, CacheUnknown: true}
	r.EscalationUsage = reviewer.Usage{Input: 200, Cached: 20, Written: 10, Output: 40, Reasoning: 8}
	r.Usage = r.PrimaryUsage
	r.Accounting.Add(reviewer.Accounting{Usage: r.EscalationUsage})
	if err := Append(path, time.Now(), r); err != nil {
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
	primary, _ := event["primary_usage"].(map[string]any)
	escalation, _ := event["escalation_usage"].(map[string]any)
	rate, present := primary["cache_hit_rate"]
	if event["primary_send_count"] != 1.0 || event["escalation_send_count"] != 2.0 ||
		event["input_tokens"] != 408.0 || event["cached_tokens"] != 20.0 || event["cache_unknown"] != true || event["cache_hit_rate"] != nil ||
		primary["input_tokens"] != 208.0 || primary["cache_unknown"] != true || !present || rate != nil ||
		escalation["input_tokens"] != 200.0 || escalation["cached_tokens"] != 20.0 || escalation["cache_hit_rate"] != 0.1 ||
		escalation["cache_write_tokens"] != 10.0 || escalation["output_tokens"] != 40.0 || escalation["reasoning_tokens"] != 8.0 {
		t.Fatal(string(data))
	}
}

func validResult() reviewer.Result {
	return reviewer.Result{Diagnostics: reviewer.Diagnostics{PrimaryProvider: "openai-decisions", PrimaryModel: "gpt-6-luna", PrimaryMode: "allow_floor", EffectiveRoute: "single", DecisionSource: "local"}, PolicyVersion: reviewer.LegacyVersion, PromptVersion: reviewer.LegacyVersion, Stage: "review", ToolFamily: reviewer.Other, SandboxState: reviewer.NotApplicable, SandboxSource: reviewer.None,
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
		"negative primary":      func(r *reviewer.Result) { r.PrimarySendCount = -1 },
		"negative escalation":   func(r *reviewer.Result) { r.EscalationSendCount = -1 },
		"missing count":         func(r *reviewer.Result) { r.PrimarySent = true },
		"escalation unsent":     func(r *reviewer.Result) { r.EscalationSendCount = 1 },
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
			path := filepath.Join(testhost.Home(t), "audit.jsonl")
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
	path := filepath.Join(testhost.Home(t), "audit.jsonl")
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

func TestRejectUnknownRouteFields(t *testing.T) {
	for name, change := range map[string]func(*reviewer.Result){
		"provider":             func(r *reviewer.Result) { r.PrimaryProvider = "PRIVATE" },
		"empty model":          func(r *reviewer.Result) { r.PrimaryModel = "" },
		"unsafe model":         func(r *reviewer.Result) { r.PrimaryModel = "model with space" },
		"overlong model":       func(r *reviewer.Result) { r.PrimaryModel = string(make([]byte, 129)) },
		"mode":                 func(r *reviewer.Result) { r.PrimaryMode = "PRIVATE" },
		"source":               func(r *reviewer.Result) { r.DecisionSource = "PRIVATE" },
		"route":                func(r *reviewer.Result) { r.EffectiveRoute = "PRIVATE" },
		"verdict risk":         func(r *reviewer.Result) { r.VerdictRisk = "PRIVATE" },
		"verdict category":     func(r *reviewer.Result) { r.VerdictCategory = "PRIVATE" },
		"secondary":            func(r *reviewer.Result) { r.EscalationProvider = "PRIVATE"; r.EscalationModel = "gpt-6.1-terra" },
		"secondary no model":   func(r *reviewer.Result) { r.EscalationProvider = "openai-responses" },
		"secondary bad model":  func(r *reviewer.Result) { r.EscalationProvider = "openai-responses"; r.EscalationModel = "bad\nmodel" },
		"orphan secondary model": func(r *reviewer.Result) { r.EscalationModel = "gpt-6.1-terra" },
		"secondary HTTP":       func(r *reviewer.Result) { r.EscalationHTTPStatusClass = "PRIVATE" },
		"failure":              func(r *reviewer.Result) { r.EscalationFailureClass = "PRIVATE" },
	} {
		t.Run(name, func(t *testing.T) {
			r := validResult()
			change(&r)
			path := filepath.Join(testhost.Home(t), "audit")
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
	for _, tc := range []struct{ provider, model, mode, route, policy, prompt, escProvider, escModel string }{
		{"openai-decisions", "gpt-6-luna", "allow_floor", "single", "v2", "v2", "", ""},
		{"openrouter-decisions", "liquid/d1.3-ultra", "deny_cap", "single", "v3", "v3", "", ""},
		{"google-decisions", "gemini-decision-1", "deny_cap", "cascade", "v3", "v3+responses", "openai-responses", "gpt-6.1-terra"},
		{"openai-responses", "gpt-6.1-terra", "verdict", "single", "v3", "v3-responses", "", ""},
		{"openrouter-decisions", "pplx-decider-v1.3:free", "deny_cap", "cascade", "v3", "v3+responses", "", ""},
	} {
		r := validResult()
		r.PrimaryProvider, r.PrimaryModel, r.PrimaryMode, r.EffectiveRoute, r.DecisionSource = tc.provider, tc.model, tc.mode, tc.route, "primary"
		r.EscalationProvider, r.EscalationModel = tc.escProvider, tc.escModel
		r.PolicyVersion, r.PromptVersion = tc.policy, tc.prompt
		path := filepath.Join(testhost.Home(t), "audit")
		if err := Append(path, time.Now(), r); err != nil {
			t.Fatal(tc, err)
		}
		data, err := os.ReadFile(path)
		var row map[string]any
		wantEscModel := any(nil)
		if tc.escModel != "" {
			wantEscModel = tc.escModel
		}
		if err != nil || json.Unmarshal(data, &row) != nil || row["provider"] != tc.provider || row["model"] != tc.model || row["mode"] != tc.mode || row["primary_provider"] != nil || row["primary_model"] != nil || row["primary_mode"] != nil || row["escalation_model"] != wantEscModel || row["prompt_version"] != tc.prompt || row["policy_version"] != tc.policy {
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

func TestPrivateAuditPath(t *testing.T) {
	home := testhost.Home(t)
	path := filepath.Join(home, "nested", "logs", "audit")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	appendRow := func() error { return Append(path, time.Now(), validResult()) }
	must(appendRow())
	for name, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700, filepath.Join(home, "nested"): 0700} {
		info, err := os.Stat(name)
		must(err)
		kind := evidence.ConfigDir
		if name == path {
			kind = evidence.Audit
		}
		if _, err := evidence.Stat(name, kind); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != mode {
			t.Fatal(info.Mode())
		}
	}
	for _, mode := range []os.FileMode{0644, 0620} {
		if runtime.GOOS == "windows" {
			must(testhost.Share(path, mode == 0620))
		} else {
			must(os.Chmod(path, mode))
		}
		if err := appendRow(); (err == nil) != (runtime.GOOS == "windows") {
			t.Fatal("unexpected shared audit result", mode, err)
		}
	}
	must(os.Rename(path, path+".real"))
	must(os.Chmod(path+".real", 0600))
	must(os.Symlink(path+".real", path))
	if appendRow() == nil {
		t.Fatal("followed symlink")
	}
	if runtime.GOOS == "windows" {
		must(testhost.Share(filepath.Dir(path), true))
	} else {
		must(os.Chmod(filepath.Dir(path), 0777))
	}
	path = filepath.Join(filepath.Dir(path), "new", "audit")
	if err := appendRow(); (err == nil) != (runtime.GOOS == "windows") {
		t.Fatal("unexpected shared parent result", err)
	}
}

func TestPrimarySentAfterUnterminatedRecord(t *testing.T) {
	path := filepath.Join(testhost.Home(t), "audit.jsonl")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	r := validResult()
	r.Stage, r.PrimarySent, r.PrimarySendCount = "history", true, 1
	for range 2 {
		if err := Append(path, time.Now(), r); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) != 4 || string(lines[0]) != "{}" || len(lines[3]) != 0 {
		t.Fatalf("%q", data)
	}
	for _, line := range lines[1:3] {
		var event map[string]any
		if json.Unmarshal(line, &event) != nil || event["input_tokens"] != 0.0 || event["primary_usage"] == nil {
			t.Fatal(string(line))
		}
	}
}

func TestPrimaryGroupAuditDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := testhost.Home(t)
	if err := os.Chmod(dir, 0775); err != nil {
		t.Fatal(err)
	}
	if err := Append(filepath.Join(dir, "audit.jsonl"), time.Now(), validResult()); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentAppendAfterUnterminatedRecord(t *testing.T) {
	path := filepath.Join(testhost.Home(t), "audit.jsonl")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	const calls = 16
	var wg sync.WaitGroup
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Append(path, time.Now(), validResult()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(data, []byte("\n")) != calls+1 || bytes.Contains(data, []byte("\n\n")) {
		t.Fatal("expected one line per record")
	}
}
