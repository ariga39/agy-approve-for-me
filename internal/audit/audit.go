package audit

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

type metrics struct {
	reviewer.Usage
	HitRate *float64 `json:"cache_hit_rate"`
}

func usageMetrics(u reviewer.Usage) *metrics {
	m := &metrics{Usage: u}
	if u.CacheUnknown {
		return m
	}
	m.HitRate = new(float64)
	if u.Input > 0 {
		*m.HitRate = math.Round(float64(u.Cached)*10000/float64(u.Input)) / 10000
	}

	return m
}

func oneOf[T ~string](value T, allowed ...T) bool {
	return slices.Contains(allowed, value)
}

func validDiagnostics(r reviewer.Result, decision string) bool {
	policy, prompt := reviewer.Versions(r.PrimaryMode, r.EffectiveRoute == "cascade")
	return oneOf(r.PrimaryProvider, config.OpenAIDecisions, config.OpenRouterDecisions, config.GoogleDecisions, config.OpenAIResponses) &&
		oneOf(r.PrimaryMode, config.AllowFloor, config.DenyCap, config.Verdict) &&
		oneOf(r.EffectiveRoute, "single", "cascade") && oneOf(r.DecisionSource, "local", "primary", "escalation") &&
		oneOf(r.EscalationProvider, "", config.OpenAIResponses) &&
		oneOf(r.EscalationFailureClass, "", reviewer.ReviewerDeadline, reviewer.ReviewerHTTPStatus, reviewer.ReviewerTransport, reviewer.ReviewerInvalidResponse, reviewer.ReviewerRefusal, reviewer.ReasonCategoryDenied, reviewer.InvalidConfig, reviewer.InvalidInput) &&
		oneOf(r.EscalationHTTPStatusClass, "", "1xx", "2xx", "3xx", "4xx", "5xx") &&
		(r.VerdictCategory == "" || reviewer.ValidCategory(r.VerdictCategory)) &&
		oneOf(r.VerdictRisk, "", "low", "moderate", "high", "critical") && r.PolicyVersion == policy && r.PromptVersion == prompt && oneOf(r.Stage, "policy", "history", "review") &&
		oneOf(decision, "allow", "deny") &&
		oneOf(r.ToolFamily, reviewer.ReadFile, reviewer.WriteFile, reviewer.EditFile, reviewer.RunCommand, reviewer.UIBuiltin, reviewer.Other) &&
		oneOf(r.FailureClass, "", reviewer.InvalidInput, reviewer.InvalidConfig, reviewer.ProtectedTarget, reviewer.DestructiveCommand, reviewer.InvalidSandboxFlag,
			reviewer.HistoryOverBudget, reviewer.HistoryInvalid, reviewer.HistoryUntrusted, reviewer.AuthorizationChanged,
			reviewer.ReviewerTransport, reviewer.ReviewerHTTPStatus, reviewer.ReviewerDeadline, reviewer.ReviewerInvalidResponse, reviewer.ReviewerRefusal,
			reviewer.ReasonCategoryDenied, reviewer.ViolationVeto, reviewer.CriticalRisk, reviewer.BelowThreshold,
			reviewer.OuterDeadline, reviewer.InternalPanic) &&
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
	// Do not validate a lexical parent and then let a symlink followed
	// by ".." select a different directory at open time.
	if filepath.Clean(path) != path {
		return os.ErrInvalid
	}
	if err := ensureParent(filepath.Dir(path)); err != nil {
		return err
	}
	f, e := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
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

// Require a private writer boundary before creating each missing directory.
func ensureParent(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := ensureParent(filepath.Dir(dir)); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return os.ErrPermission
	}
	return nil
}
