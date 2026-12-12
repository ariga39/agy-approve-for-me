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
		r := reviewer.Result{Stage: stage, FailureClass: reviewer.ProtectedTarget}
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

func TestRejectUnknownCategory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := reviewer.Result{Stage: "review", ValidScores: &reviewer.Scores{Category: "CANARY_CATEGORY"}}
	if err := Append(path, time.Now(), "test", r); err == nil {
		t.Fatal("invalid category accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected audit file")
	}
}
