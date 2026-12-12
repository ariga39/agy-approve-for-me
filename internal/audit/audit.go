package audit

import (
	"encoding/json"
	"math"
	"os"
	"slices"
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

func oneOf[T ~string](value T, allowed ...T) bool {
	return slices.Contains(allowed, value)
}

func validDiagnostics(r reviewer.Result, decision string) bool {
	return oneOf(r.PolicyVersion, reviewer.LegacyVersion, reviewer.DenialVersion) && r.PromptVersion == r.PolicyVersion && oneOf(r.Stage, "policy", "history", "review") &&
		oneOf(decision, "allow", "deny") &&
		oneOf(r.ToolFamily, reviewer.ReadFile, reviewer.WriteFile, reviewer.EditFile, reviewer.RunCommand, reviewer.UIBuiltin, reviewer.Other) &&
		oneOf(r.FailureClass, "", reviewer.InvalidInput, reviewer.InvalidConfig, reviewer.ProtectedTarget, reviewer.DestructiveCommand, reviewer.InvalidSandboxFlag,
			reviewer.HistoryOverBudget, reviewer.HistoryInvalid, reviewer.HistoryUntrusted, reviewer.AuthorizationChanged,
			reviewer.ReviewerTransport, reviewer.ReviewerHTTPStatus, reviewer.ReviewerDeadline, reviewer.ReviewerInvalidResponse, reviewer.ReviewerRefusal,
			reviewer.ReasonCategoryDenied, reviewer.ViolationVeto, reviewer.CriticalRisk, reviewer.BelowThreshold,
			reviewer.AuditFailure, reviewer.OuterDeadline, reviewer.InternalPanic) &&
		oneOf(r.HTTPStatusClass, "", "1xx", "2xx", "3xx", "4xx", "5xx") &&
		oneOf(r.SandboxState, reviewer.Bypass, reviewer.Sandboxed, reviewer.Omitted, reviewer.Invalid, reviewer.NotApplicable) &&
		oneOf(r.SandboxSource, reviewer.Explicit, reviewer.HostDefault, reviewer.None) &&
		oneOf(r.RetainedTurnBucket, "0", "1-5", "6-20", "21-60", "61+") &&
		oneOf(r.RetainedByteBucket, "0", "1-2k", "2k-8k", "8k-32k", "32k+") &&
		(r.ValidScores == nil || reviewer.ValidCategory(r.ValidScores.Category))
}

// Never record arguments, response text or reasons.
func Append(path string, start time.Time, model string, r reviewer.Result) error {
	decision := r.Decision()
	if !validDiagnostics(r, decision) {
		return os.ErrInvalid
	}
	var m *metrics
	if r.Stage == "review" || r.Usage.Input > 0 {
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
		Policy          string `json:"policy_version"`
		Prompt          string `json:"prompt_version"`
		Turns           string `json:"retained_turns_bucket"`
		Bytes           string `json:"retained_bytes_bucket"`
		Latency         int64  `json:"latency_ms"`
		UsageIncomplete bool   `json:"usage_incomplete,omitempty"`
		*metrics
	}{
		Time: now.UTC(), Latency: now.Sub(start).Milliseconds(), UsageIncomplete: r.UsageIncomplete,
		Stage: r.Stage, Tool: r.ToolFamily, Decision: decision,
		Failure: r.FailureClass, HTTP: r.HTTPStatusClass,
		Sandbox: r.SandboxState, Source: r.SandboxSource, Floor: r.EffectiveFloor, Scores: r.ValidScores,
		Policy: r.PolicyVersion, Prompt: r.PromptVersion,
		Turns: r.RetainedTurnBucket, Bytes: r.RetainedByteBucket, metrics: m,
	})
}
