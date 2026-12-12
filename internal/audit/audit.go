package audit

import (
	"encoding/json"
	"math"
	"os"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

type metrics struct {
	reviewer.Usage
	HitRate float64  `json:"cache_hit_rate"`
	Cost    *float64 `json:"estimated_cost_usd,omitempty"`
}

func usageMetrics(u reviewer.Usage, model string) *metrics {
	m := &metrics{Usage: u}
	if u.Input > 0 {
		m.HitRate = math.Round(float64(u.Cached)*10000/float64(u.Input)) / 10000
	}
	m.Cost = u.EstimatedCostUSD(model)
	return m
}

// Never record arguments, response text or reasons.
func Append(path string, start time.Time, model string, r reviewer.Result) error {
	if r.ValidScores != nil && !reviewer.ValidCategory(r.ValidScores.Category) {
		return os.ErrInvalid
	}
	var m *metrics
	if r.Stage == "review" {
		m = usageMetrics(r.Usage, model)
	}
	f, e := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return os.ErrPermission
	}
	now := time.Now()
	return json.NewEncoder(f).Encode(struct {
		Time     time.Time              `json:"time"`
		Stage    string                 `json:"stage"`
		Tool     reviewer.ToolFamily    `json:"tool_family"`
		Decision string                 `json:"decision"`
		Failure  reviewer.FailureClass  `json:"first_failing_check,omitempty"`
		HTTP     string                 `json:"http_status_class,omitempty"`
		Sandbox  reviewer.SandboxState  `json:"sandbox_state"`
		Source   reviewer.SandboxSource `json:"sandbox_source"`
		Floor    *float64               `json:"effective_floor,omitempty"`
		*reviewer.Scores
		Policy  string `json:"policy_version"`
		Prompt  string `json:"prompt_version"`
		Turns   string `json:"retained_turns_bucket"`
		Bytes   string `json:"retained_bytes_bucket"`
		Latency int64  `json:"latency_ms"`
		*metrics
	}{
		Time: now.UTC(), Latency: now.Sub(start).Milliseconds(),
		Stage: r.Stage, Tool: r.ToolFamily, Decision: r.Decision(),
		Failure: r.FailureClass, HTTP: r.HTTPStatusClass,
		Sandbox: r.SandboxState, Source: r.SandboxSource, Floor: r.EffectiveFloor, Scores: r.ValidScores,
		Policy: reviewer.PolicyVersion, Prompt: reviewer.PromptVersion,
		Turns: r.RetainedTurnBucket, Bytes: r.RetainedByteBucket, metrics: m,
	})
}
