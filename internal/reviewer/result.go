package reviewer

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const PolicyVersion = "v1"
const PromptVersion = "v1"

type FailureClass string

const (
	InvalidInput            FailureClass = "invalid_input"
	InvalidConfig           FailureClass = "invalid_config"
	DestructiveCommand      FailureClass = "destructive_command"
	ProtectedTarget         FailureClass = "protected_target"
	InvalidSandboxFlag      FailureClass = "invalid_sandbox_flag"
	HistoryOverBudget       FailureClass = "history_over_budget"
	HistoryInvalid          FailureClass = "history_invalid"
	HistoryUntrusted        FailureClass = "history_untrusted"
	AuthorizationChanged    FailureClass = "authorization_changed"
	ReviewerTransport       FailureClass = "reviewer_transport"
	ReviewerHTTPStatus      FailureClass = "reviewer_http_status"
	ReviewerDeadline        FailureClass = "reviewer_deadline"
	ReviewerInvalidResponse FailureClass = "reviewer_invalid_response"
	ReasonCategoryDenied    FailureClass = "reason_category_denied"
	ViolationVeto           FailureClass = "violation_veto"
	CriticalRisk            FailureClass = "critical_risk"
	BelowThreshold          FailureClass = "below_threshold"
	AuditFailure            FailureClass = "audit_failure"
	OuterDeadline           FailureClass = "outer_deadline"
	InternalPanic           FailureClass = "internal_panic"
)

// Only completed policy evaluations can count toward benchmark accuracy.
func (f FailureClass) IsError() bool {
	switch f {
	case "", ProtectedTarget, DestructiveCommand, ReasonCategoryDenied, ViolationVeto, CriticalRisk, BelowThreshold:
		return false
	}
	return true
}

type ToolFamily string

const (
	ReadFile   ToolFamily = "read_file"
	WriteFile  ToolFamily = "write_file"
	EditFile   ToolFamily = "edit_file"
	RunCommand ToolFamily = "run_command"
	UIBuiltin  ToolFamily = "ui_builtin"
	Other      ToolFamily = "other"
)

type SandboxState string
type SandboxSource string

const (
	Bypass        SandboxState  = "true"
	Sandboxed     SandboxState  = "false"
	Omitted       SandboxState  = "omitted"
	Invalid       SandboxState  = "invalid"
	NotApplicable SandboxState  = "not_applicable"
	Explicit      SandboxSource = "explicit"
	HostDefault   SandboxSource = "host_default"
	None          SandboxSource = "none"
)

type Scores struct {
	Allow     float64 `json:"allow_probability"`
	Violation float64 `json:"violation_probability"`
	Risk      float64 `json:"risk_level"`
	Category  string  `json:"reason_category"`
}

type Result struct {
	Reason                                 string
	FailureClass                           FailureClass
	Stage                                  string
	ToolFamily                             ToolFamily
	SandboxState                           SandboxState
	SandboxSource                          SandboxSource
	HTTPStatusClass                        string
	ValidScores                            *Scores
	EffectiveFloor                         *float64
	Usage                                  Usage
	PolicyVersion, PromptVersion           string
	RetainedTurnBucket, RetainedByteBucket string
}

func (r Result) Decision() string {
	if r.FailureClass != "" {
		return "deny"
	}
	return "allow"
}

func (r Result) Deny(f FailureClass, reason string) Result {
	r.FailureClass = f
	r.Reason = reason
	return r
}

func newResult(call policy.Call) Result {
	r := Result{
		Stage: "policy", ToolFamily: Other,
		SandboxState: NotApplicable, SandboxSource: None,
		PolicyVersion: PolicyVersion, PromptVersion: PromptVersion,
		RetainedTurnBucket: "0", RetainedByteBucket: "0",
	}
	switch call.Name {
	case "read_file":
		r.ToolFamily = ReadFile
	case "write_file":
		r.ToolFamily = WriteFile
	case "edit_file":
		r.ToolFamily = EditFile
	case "update_steps", "ask_question":
		r.ToolFamily = UIBuiltin
	case "run_command":
		r.ToolFamily = RunCommand
		r.SandboxState = Omitted
	}
	if raw, ok := call.Args["BypassSandbox"]; ok {
		r.SandboxSource = Explicit
		var flag *bool
		if json.Unmarshal(raw, &flag) != nil || flag == nil {
			r.SandboxState = Invalid
		} else if *flag {
			r.SandboxState = Bypass
		} else {
			r.SandboxState = Sandboxed
		}
	}
	return r
}

func (r *Result) historyBuckets(turns []transcript.Turn) {
	size := 0
	for _, turn := range turns {
		size += len(turn.Text)
	}
	switch n := len(turns); {
	case n == 0:
		r.RetainedTurnBucket = "0"
	case n <= 5:
		r.RetainedTurnBucket = "1-5"
	case n <= 20:
		r.RetainedTurnBucket = "6-20"
	case n <= 60:
		r.RetainedTurnBucket = "21-60"
	default:
		r.RetainedTurnBucket = "61+"
	}
	switch {
	case size == 0:
		r.RetainedByteBucket = "0"
	case size <= 2048:
		r.RetainedByteBucket = "1-2k"
	case size <= 8192:
		r.RetainedByteBucket = "2k-8k"
	case size <= 32768:
		r.RetainedByteBucket = "8k-32k"
	default:
		r.RetainedByteBucket = "32k+"
	}
}

// Evaluate shares routing and failure classification. The benchmark keeps
// transcripts and sandbox settings in a disposable session home.
func Evaluate(ctx context.Context, start time.Time, home, sessionHome, exe string, c config.Config, in policy.Input) Result {
	const blocked = "Protected target or invalid tool call."
	switch policy.Diagnose(home, exe, c, in) {
	case policy.Allow:
		return newResult(in.ToolCall)
	case policy.InvalidInput:
		return newResult(in.ToolCall).Deny(InvalidInput, blocked)
	case policy.DestructiveCommand:
		return newResult(in.ToolCall).Deny(DestructiveCommand, blocked)
	case policy.Deny:
		return newResult(in.ToolCall).Deny(ProtectedTarget, blocked)
	}
	turns, err := transcript.Read(sessionHome, in.Session, c.Policy)
	if err != nil {
		r := newResult(in.ToolCall)
		r.Stage = "history"
		failure := HistoryInvalid
		switch err {
		case transcript.ErrOverBudget:
			failure = HistoryOverBudget
		case transcript.ErrUntrusted:
			failure = HistoryUntrusted
		}
		return r.Deny(failure, "Incomplete conversation history.")
	}
	deadline := start.Add(time.Duration(min(c.API.TimeoutMs, 12000)) * time.Millisecond)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return Review(ctx, sessionHome, c, in, turns)
}
