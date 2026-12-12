package audit

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTelemetry(t *testing.T) {
	for _, tc := range []struct {
		model      string
		usage      *Usage
		rate, cost float64
	}{
		{"gpt-6-luna", &Usage{Input: 3000, Cached: 2000, Written: 500}, 0.6667, 0.0001325},
		{"gpt-6-luna-2026", &Usage{Input: 100, Cached: 90, Written: 20}, 0.9, 0.0000034},
		{"gpt-6-luna", &Usage{}, 0, 0},
		{"gpt-6-lunatic", &Usage{Input: 4, Cached: 1}, 0.25, -1},
		{"custom", &Usage{}, 0, -1},
		{"gpt-6-luna", nil, 0, -1},
	} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		stage := "review"
		if tc.usage == nil {
			stage = "policy"
		}
		if err := Append(path, stage, "deny", time.Now().Add(-20*time.Millisecond), tc.model, tc.usage); err != nil {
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
			if len(event) != 4 {
				t.Fatal(string(data))
			}
		} else if event["cache_hit_rate"] != tc.rate || event["cache_write_tokens"] != float64(tc.usage.Written) {
			t.Fatal(string(data))
		}
	}
}
