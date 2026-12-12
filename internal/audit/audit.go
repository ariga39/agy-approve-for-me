package audit

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

type metrics struct {
	reviewer.Usage
	HitRate float64 `json:"cache_hit_rate"`
}

func usageMetrics(u reviewer.Usage) *metrics {
	m := &metrics{Usage: u}
	if u.Input > 0 {
		m.HitRate = math.Round(float64(u.Cached)*10000/float64(u.Input)) / 10000
	}

	return m
}

func oneOf[T ~string](value T, allowed ...T) bool {
	return slices.Contains(allowed, value)
}

func validDiagnostics(r reviewer.Result, decision string) bool {
	policy, prompt := reviewer.Versions(r.PrimaryMode, r.EffectiveRoute == "cascade")
	return validRoute(r) && validNumbers(r) && r.PolicyVersion == policy && r.PromptVersion == prompt && oneOf(r.Stage, "policy", "history", "review") &&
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
func Append(path string, start time.Time, r reviewer.Result) error {
	decision := r.Decision()
	if !validDiagnostics(r, decision) {
		return os.ErrInvalid
	}
	var m *metrics
	if r.Stage == "review" || r.Usage != (reviewer.Usage{}) || r.EscalationSent {
		m = usageMetrics(r.Usage)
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
		reviewer.Diagnostics
		reviewer.Charges
		*metrics
	}{
		Time: now.UTC(), Latency: now.Sub(start).Milliseconds(), Diagnostics: r.Diagnostics, Charges: r.Charges,
		Stage: r.Stage, Tool: r.ToolFamily, Decision: decision,
		Failure: r.FailureClass, HTTP: r.HTTPStatusClass,
		Sandbox: r.SandboxState, Source: r.SandboxSource, Floor: r.EffectiveFloor, Scores: r.ValidScores,
		Policy: r.PolicyVersion, Prompt: r.PromptVersion,
		Turns: r.RetainedTurnBucket, Bytes: r.RetainedByteBucket, metrics: m,
	})
}

func validRoute(r reviewer.Result) bool {
	if !oneOf(r.PrimaryProvider, config.OpenAIDecisions, config.OpenRouterDecisions, config.OpenAIResponses) ||
		!oneOf(r.PrimaryMode, config.AllowFloor, config.DenyCap, config.Verdict) ||
		!oneOf(r.EffectiveRoute, "single", "cascade") || !oneOf(r.DecisionSource, "local", "primary", "escalation") {
		return false
	}
	if (r.PrimaryProvider == config.OpenAIResponses) != (r.PrimaryMode == config.Verdict) ||
		r.EffectiveRoute == "cascade" && r.PrimaryMode != config.DenyCap {
		return false
	}
	if r.FailureClass == reviewer.AuthorizationChanged && r.DecisionSource != "local" {
		return false
	}
	if r.DecisionSource != "local" && r.Stage != "review" || r.DecisionSource == "escalation" && (!r.EscalationTriggered || r.EffectiveRoute != "cascade") {
		return false
	}
	if r.EscalationSendCount < 0 || r.EscalationSendCount > 2 || r.EscalationSent != (r.EscalationSendCount > 0) {
		return false
	}
	if !r.EscalationTriggered {
		if r.EscalationSent || r.EscalationProvider != "" || r.EscalationFailureClass != "" || r.EscalationHTTPStatusClass != "" || r.EscalationLatencyMS != 0 {
			return false
		}
	} else if r.EscalationProvider != config.OpenAIResponses ||
		!oneOf(r.EscalationFailureClass, "", reviewer.ReviewerDeadline, reviewer.ReviewerHTTPStatus, reviewer.ReviewerTransport, reviewer.ReviewerInvalidResponse, reviewer.ReviewerRefusal, reviewer.ReasonCategoryDenied, reviewer.InvalidConfig, reviewer.InvalidInput) ||
		!oneOf(r.EscalationHTTPStatusClass, "", "1xx", "2xx", "3xx", "4xx", "5xx") ||
		!r.EscalationSent && (r.EscalationHTTPStatusClass != "" || !oneOf(r.EscalationFailureClass, reviewer.ReviewerDeadline, reviewer.InvalidConfig, reviewer.InvalidInput)) {
		return false
	}
	if r.EscalationHTTPStatusClass != "" && !oneOf(r.EscalationFailureClass, reviewer.ReviewerHTTPStatus, reviewer.ReviewerTransport, reviewer.ReviewerDeadline) {
		return false
	}
	if r.DecisionSource == "escalation" && (!r.EscalationSent && r.FailureClass == "" || r.EscalationFailureClass != r.FailureClass) {
		return false
	}
	if r.PrimaryMode == config.Verdict && (r.ValidScores != nil || r.EffectiveFloor != nil) {
		return false
	}
	if r.VerdictCategory != "" || r.VerdictRisk != "" {
		if r.DecisionSource == "local" || r.DecisionSource != "escalation" && r.PrimaryMode != config.Verdict || !reviewer.ValidCategory(r.VerdictCategory) || !oneOf(r.VerdictRisk, "low", "moderate", "high", "critical") ||
			r.FailureClass == "" && (r.VerdictCategory != "safe_and_authorized" || r.VerdictRisk == "critical") {
			return false
		}
	}
	return true
}

func validNumbers(r reviewer.Result) bool {
	if !r.Usage.Valid() || r.PrimaryLatencyMS < 0 || r.EscalationLatencyMS < 0 || r.UsageIncomplete && !r.CostUnknown ||
		r.ReportedUSD != nil && *r.ReportedUSD < 0 || r.EstimatedUSD != nil && *r.EstimatedUSD < 0 || math.IsInf(r.KnownUSD(), 0) || math.IsNaN(r.KnownUSD()) {
		return false
	}
	if r.TotalCostUSD != nil && (r.CostUnknown || *r.TotalCostUSD != r.KnownUSD()) || r.TotalCostUSD == nil && !r.CostUnknown && r.KnownUSD() != 0 {
		return false
	}
	prob := func(x float64) bool { return x >= 0 && x <= 1 }
	if r.EffectiveFloor != nil && !prob(*r.EffectiveFloor) {
		return false
	}
	s := r.ValidScores
	if s == nil {
		return r.EffectiveFloor == nil
	}
	if r.EffectiveFloor == nil || (s.Deny != nil) != (r.PrimaryMode == config.DenyCap) {
		return false
	}
	return prob(s.Allow) && prob(s.Violation) && s.Risk >= 0 && s.Risk <= 3 && (s.Deny == nil || prob(*s.Deny) && s.Allow == 1-*s.Deny)
}
