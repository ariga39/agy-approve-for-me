package reviewer

import (
	"encoding/json"
	"os"
	"slices"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const LegacyVersion = "v2"
const DenialVersion = "v3"

func Versions(mode string, cascade bool) (policy, prompt string) {
	switch {
	case mode == config.AllowFloor:
		return LegacyVersion, LegacyVersion
	case mode == config.Verdict:
		return DenialVersion, "v3-responses"
	case cascade:
		return DenialVersion, "v3+responses"
	default:
		return DenialVersion, DenialVersion
	}
}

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
	ReviewerRefusal         FailureClass = "reviewer_refusal"
	ReviewerInvalidResponse FailureClass = "reviewer_invalid_response"
	ReasonCategoryDenied    FailureClass = "reason_category_denied"
	ViolationVeto           FailureClass = "violation_veto"
	CriticalRisk            FailureClass = "critical_risk"
	BelowThreshold          FailureClass = "below_threshold"
	OuterDeadline           FailureClass = "outer_deadline"
	InternalPanic           FailureClass = "internal_panic"
)

// IsError identifies infrastructure and protocol failures, excluding abstentions.
func (f FailureClass) IsError() bool {
	switch f {
	case "", ReviewerRefusal, ProtectedTarget, DestructiveCommand, ReasonCategoryDenied, ViolationVeto, CriticalRisk, BelowThreshold:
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
	Deny      *float64 `json:"deny_probability,omitempty"`
	Allow     float64  `json:"allow_probability"`
	Violation float64  `json:"violation_probability"`
	Risk      float64  `json:"risk_level"`
	Category  string   `json:"reason_category"`
}

// Diagnostics separates the final route from cumulative request history.
type Diagnostics struct {
	PrimaryProvider           string       `json:"provider,omitempty"`
	PrimaryMode               string       `json:"mode,omitempty"`
	EffectiveRoute            string       `json:"effective_route,omitempty"`
	DecisionSource            string       `json:"decision_source,omitempty"`
	PrimarySent               bool         `json:"primary_sent,omitempty"`
	EscalationSendCount       int          `json:"escalation_send_count,omitempty"`
	PrimaryLatencyMS          int64        `json:"primary_latency_ms,omitempty"`
	EscalationLatencyMS       int64        `json:"escalation_latency_ms,omitempty"`
	EscalationTriggered       bool         `json:"escalation_triggered,omitempty"`
	EscalationSent            bool         `json:"escalation_sent,omitempty"`
	EscalationProvider        string       `json:"escalation_provider,omitempty"`
	EscalationFailureClass    FailureClass `json:"escalation_failure_class,omitempty"`
	EscalationHTTPStatusClass string       `json:"escalation_http_status_class,omitempty"`
	VerdictCategory           string       `json:"verdict_reason_category,omitempty"`
	VerdictRisk               string       `json:"verdict_risk_level,omitempty"`
}

// IncludePrior preserves the last triggered escalation even when freshness
// revalidation replaces the verdict with a local or single-provider decision.
func (r *Result) IncludePrior(prior Result) {
	// Keep earlier subtotals if the later counters overflow.
	totals := prior.Accounting
	totals.Add(r.Accounting)
	r.Accounting = totals
	r.PrimarySent = r.PrimarySent || prior.PrimarySent
	r.EscalationSendCount += prior.EscalationSendCount
	r.PrimaryLatencyMS += prior.PrimaryLatencyMS
	r.EscalationLatencyMS += prior.EscalationLatencyMS
	r.EscalationSent = r.EscalationSent || prior.EscalationSent
	if !r.EscalationTriggered && prior.EscalationTriggered {
		r.EscalationTriggered = true
		r.EscalationProvider = prior.EscalationProvider
		r.EscalationFailureClass = prior.EscalationFailureClass
		r.EscalationHTTPStatusClass = prior.EscalationHTTPStatusClass
	}
}

type Result struct {
	AuditFailed     bool
	Reason          string
	FailureClass    FailureClass
	Stage           string
	ToolFamily      ToolFamily
	SandboxState    SandboxState
	SandboxSource   SandboxSource
	HTTPStatusClass string
	ValidScores     *Scores
	EffectiveFloor  *float64
	Accounting
	Diagnostics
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
	if raw, ok := call.Args["BypassSandbox"]; ok && r.ToolFamily == RunCommand {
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

// Plan binds a single evaluation to the exact validated input files and targets.
// Only Result may leave the process.
type Plan struct {
	Result     Result
	assessment policy.PolicyOutcome
	files      []evidence.FileEvidence
	logs       []os.FileInfo
	turns      []transcript.Turn
}

// A different target requires a new proposal, especially if sending the
// original scratch contents would now violate the redaction boundary.
func (p Plan) SameTarget(next Plan) bool {
	return p.assessment.TargetScope == next.assessment.TargetScope &&
		p.assessment.LiteralInspection == next.assessment.LiteralInspection &&
		p.assessment.Grant == next.assessment.Grant &&
		slices.Equal(p.assessment.Targets, next.assessment.Targets)
}

func (p Plan) SameEvidence(next Plan) bool {
	return next.Result.FailureClass == "" && p.assessment.Result == next.assessment.Result &&
		p.SameTarget(next) && slices.Equal(p.turns, next.turns) && p.HistoryPreserved(next) &&
		slices.Equal(p.files, next.files) && p.Result.SandboxState == next.Result.SandboxState && p.Result.SandboxSource == next.Result.SandboxSource
}

// Root turns precede child turns, so a root append may insert before
// the first subagent task. Neither role can lose or rewrite its prefix.
func (p Plan) HistoryPreserved(next Plan) bool {
	if len(p.logs) != len(next.logs) {
		return false
	}
	for i, log := range p.logs {
		if !os.SameFile(log, next.logs[i]) || next.logs[i].Size() < log.Size() {
			return false
		}
	}
	for _, role := range []string{"human-user", "subagent-task"} {
		j := 0
		for _, turn := range p.turns {
			if turn.Role != role {
				continue
			}
			for j < len(next.turns) && next.turns[j].Role != role {
				j++
			}
			if j == len(next.turns) || next.turns[j] != turn {
				return false
			}
			j++
		}
	}
	return true
}

func Prepare(home, exe string, c config.Config, in policy.Input) Plan {
	p := Plan{assessment: policy.Check(home, exe, c, in), files: slices.Clone(c.Files)}
	p.Result = p.prepare(home, c, in)
	return p
}

func (p *Plan) prepare(home string, c config.Config, in policy.Input) Result {
	const blocked = "Protected target or invalid tool call."
	r := newResult(in.ToolCall)
	r.PrimaryProvider = c.API.ProviderName()
	r.PrimaryMode = c.API.EffectiveMode()
	r.EffectiveRoute = "single"
	if c.Escalation != nil && c.Escalation.Enabled {
		r.EffectiveRoute = "cascade"
	}
	r.DecisionSource = "local"
	r.PolicyVersion, r.PromptVersion = Versions(r.PrimaryMode, r.EffectiveRoute == "cascade")
	switch p.assessment.Result {
	case policy.Allow:
		return r
	case policy.InvalidInput:
		return r.Deny(InvalidInput, blocked)
	case policy.DestructiveCommand:
		return r.Deny(DestructiveCommand, blocked)
	case policy.Deny:
		return r.Deny(ProtectedTarget, blocked)
	}
	turns, err := transcript.ReadEvidence(home, in.Session, c.Policy, &p.logs)
	if err != nil {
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
	p.turns = turns
	r.Stage = "review"
	r.historyBuckets(turns)
	switch r.SandboxState {
	case Invalid:
		return r.Deny(InvalidSandboxFlag, "Invalid sandbox flag.")
	case Omitted:
		enabled, file := hostSandbox(home)
		p.files = append(p.files, file)
		if enabled {
			r.SandboxState, r.SandboxSource = Sandboxed, HostDefault
		}
	}
	return r
}
