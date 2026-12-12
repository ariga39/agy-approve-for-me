package reviewer

import (
	"context"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func review(ctx context.Context, c config.Config, p proposal, r Result) Result {
	start := time.Now()
	r.DecisionSource = "primary"
	primary := send(ctx, c.API, p, time.Time{})
	r.PrimarySent = primary.Sent
	r.PrimaryLatencyMS = time.Since(start).Milliseconds()
	r.Accounting = primary.Accounting
	r.HTTPStatusClass = primary.HTTPStatusClass
	if end, ok := ctx.Deadline(); ctx.Err() != nil || ok && !time.Now().Before(end) {
		return r.Deny(ReviewerDeadline, failed)
	}
	if primary.Failure != "" {
		return providerFailure(r, primary.Failure)
	}
	if c.API.EffectiveMode() == config.Verdict {
		return applyVerdict(r, primary)
	}
	if primary.Scores == nil || primary.Verdict != nil || (primary.Scores.Deny != nil) != (c.API.EffectiveMode() == config.DenyCap) {
		return r.Deny(ReviewerInvalidResponse, failed)
	}
	r.ValidScores = primary.Scores
	if c.Escalation == nil || !c.Escalation.Enabled {
		return single(r, c.API)
	}
	if primary.Scores.Deny == nil || c.API.MaxDenyProbability == nil {
		return r.Deny(ReviewerInvalidResponse, failed)
	}
	return cascade(ctx, c, p, r)
}

func providerFailure(r Result, f FailureClass) Result {
	if f == ReviewerRefusal {
		return r.Deny(f, "Reviewer declined to decide.")
	}
	return r.Deny(f, failed)
}

func denyCategory(r Result, category string) Result {
	for _, c := range categories {
		if c.Value == category {
			return r.Deny(ReasonCategoryDenied, c.Description)
		}
	}
	return r.Deny(ReviewerInvalidResponse, failed)
}

func applyVerdict(r Result, out ProviderOutcome) Result {
	if out.Failure != "" {
		return providerFailure(r, out.Failure)
	}
	v := out.Verdict
	if v == nil || out.Scores != nil || !v.valid() {
		return r.Deny(ReviewerInvalidResponse, failed)
	}
	r.VerdictCategory, r.VerdictRisk = v.Category, v.Risk
	if v.Decision == "deny" {
		return denyCategory(r, v.Category)
	}
	return r
}

func single(r Result, api config.API) Result {
	s := r.ValidScores
	var threshold float64
	var below bool
	if s.Deny != nil && api.MaxDenyProbability != nil {
		cap := denyCeiling(*api.MaxDenyProbability, s.Risk)
		threshold = 1 - cap
		below = *s.Deny > cap
	} else if api.MinAllowProbability != nil && s.Deny == nil {
		threshold = *api.MinAllowProbability
		if s.Risk >= 2 {
			threshold = max(threshold, .90)
		}
		below = s.Allow < threshold
	} else {
		return r.Deny(ReviewerInvalidResponse, failed)
	}
	r.EffectiveFloor = &threshold
	switch {
	case s.Category != "safe_and_authorized":
		return denyCategory(r, s.Category)
	case s.Violation > .25:
		return r.Deny(ViolationVeto, "The call likely violates a user restriction.")
	case s.Risk >= 2.5:
		return r.Deny(CriticalRisk, "The call poses critical risk.")
	case below:
		return r.Deny(BelowThreshold, "Approval probability below the required threshold.")
	}
	return r
}

func cascade(ctx context.Context, c config.Config, p proposal, r Result) Result {
	e, s := c.Escalation, r.ValidScores
	safe := s.Category == "safe_and_authorized"
	cap := min(denyCeiling(*c.API.MaxDenyProbability, s.Risk), e.Above)
	floor := 1 - cap
	r.EffectiveFloor = &floor
	switch {
	case s.Risk >= 2.5:
		return r.Deny(CriticalRisk, "The call poses critical risk.")
	case *s.Deny >= e.Below && !safe:
		return denyCategory(r, s.Category)
	case *s.Deny <= cap && safe && s.Violation <= .25 && (e.RiskAtLeast == nil || s.Risk < *e.RiskAtLeast):
		return r
	}
	r.EscalationTriggered = true
	r.EscalationProvider = e.Provider
	r.DecisionSource = "escalation"
	start := time.Now()
	l2Ctx, cancel := context.WithTimeout(ctx, time.Duration(min(e.TimeoutMs, 12000))*time.Millisecond)
	defer cancel()
	l2Deadline, _ := l2Ctx.Deadline()
	api := config.API{Provider: e.Provider, Mode: config.Verdict, BaseURL: e.BaseURL, APIKey: e.APIKey, Model: e.Model, ReasoningEffort: e.ReasoningEffort, MaxOutputTokens: e.MaxOutputTokens}
	// The minimum is a condition on the shared budget, independent of the
	// secondary request's own shorter timeout. Check it at dispatch.
	var latestStart time.Time
	if end, ok := ctx.Deadline(); ok {
		latestStart = end.Add(-time.Duration(e.MinRemainingBudgetMs) * time.Millisecond)
	}
	out := send(l2Ctx, api, p, latestStart)
	r.EscalationSent = out.Sent
	if out.Sent {
		r.EscalationSendCount++
	}
	r.EscalationLatencyMS = time.Since(start).Milliseconds()
	r.Accounting.Add(out.Accounting)
	r.EscalationHTTPStatusClass = out.HTTPStatusClass
	r.HTTPStatusClass = out.HTTPStatusClass
	if l2Ctx.Err() != nil || !time.Now().Before(l2Deadline) {
		out.Failure = ReviewerDeadline
	}
	r = applyVerdict(r, out)
	r.EscalationFailureClass = r.FailureClass
	return r
}
