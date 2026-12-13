package hook

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/audit"
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

const Budget = config.DefaultBudgetMS * time.Millisecond
const minimumRetryTime = 1500 * time.Millisecond
const auditReserve = 50 * time.Millisecond

type Options struct {
	// Zero uses the production threshold. Tests may use a shorter budget.
	MinimumRetryTime time.Duration
}

func (o Options) canRetry(remaining time.Duration) bool {
	minimum := o.MinimumRetryTime
	if minimum <= 0 {
		minimum = minimumRetryTime
	}
	return remaining >= minimum
}

type Decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

func deny(f reviewer.FailureClass, reason string) reviewer.Result {
	return reviewer.Result{Diagnostics: reviewer.Diagnostics{DecisionSource: "local"}}.Deny(f, reason)
}

type Loader func(string) (config.Config, error)

func Run(start time.Time, limit time.Duration, input io.Reader, load Loader, home func() string) reviewer.Result {
	return RunUntil(start.Add(limit), func(deadline time.Time) reviewer.Result {
		return EvaluateInput(start, deadline, input, load, home)
	})
}

func EvaluateInput(start, deadline time.Time, input io.Reader, load Loader, home func() string) reviewer.Result {
	var in policy.Input
	dec := json.NewDecoder(input)
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		return deny(reviewer.InvalidInput, "Invalid hook input.")
	}
	return Evaluate(start, deadline, home(), in, load)
}

// RunConfigured bounds host lookup by the default clock. Only a validated
// config can extend the deadline, always relative to the original start.
func RunConfigured(start time.Time, home func() string, work func(time.Time, string) reviewer.Result) reviewer.Result {
	updated := make(chan time.Time, 1)
	return runUntil(start.Add(Budget), updated, func(end time.Time) reviewer.Result {
		dir := home()
		if dir == "" {
			return deny(reviewer.InvalidConfig, "Missing home directory.")
		}
		cfg, err := config.Load(dir)
		if err != nil {
			return deny(reviewer.InvalidConfig, "Missing or unsafe host configuration.")
		}
		if cfg.Inspect() {
			end = start.Add(time.Duration(cfg.ReviewerCapMS()) * time.Millisecond)
			updated <- end
		}
		return work(end, dir)
	})
}

// RunUntil keeps stdin, local IPC, and evaluation inside one wall clock.
func RunUntil(deadline time.Time, work func(time.Time) reviewer.Result) reviewer.Result {
	return runUntil(deadline, nil, work)
}

func runUntil(initial time.Time, updated <-chan time.Time, work func(time.Time) reviewer.Result) reviewer.Result {
	deadline := initial
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	done := make(chan reviewer.Result, 1)
	go func() {
		d := deny(reviewer.InternalPanic, "Internal approval error.")
		defer func() {
			if recover() != nil {
				d = deny(reviewer.InternalPanic, "Internal approval error.")
			}
			done <- d
		}()
		d = work(initial)
	}()
	d := deny(reviewer.OuterDeadline, "Approval deadline exceeded.")
wait:
	for {
		select {
		case deadline = <-updated:
			timer.Reset(time.Until(deadline))
		case result := <-done:
			if time.Now().Before(deadline) {
				d = result
			}
			break wait
		case <-timer.C:
			break wait
		}
	}
	json.NewEncoder(os.Stdout).Encode(Decision{d.Decision(), d.Reason})
	return d
}

func Evaluate(start, deadline time.Time, home string, in policy.Input, load Loader) reviewer.Result {
	return (Options{}).Evaluate(start, deadline, home, in, load)
}

func (o Options) Evaluate(start, deadline time.Time, home string, in policy.Input, load Loader) reviewer.Result {
	return o.EvaluateContext(context.Background(), start, deadline, home, in, load)
}

func (o Options) EvaluateContext(parent context.Context, start, deadline time.Time, home string, in policy.Input, load Loader) reviewer.Result {
	if home == "" {
		return deny(reviewer.InvalidConfig, "Missing home directory.")
	}
	c, e := load(home)
	if e != nil {
		return deny(reviewer.InvalidConfig, "Missing or unsafe host configuration.")
	}
	return o.EvaluateLoaded(parent, start, deadline, home, in, c, load)
}

// EvaluateLoaded uses the same initial config that determined the IPC deadline.
func (o Options) EvaluateLoaded(parent context.Context, start, deadline time.Time, home string, in policy.Input, c config.Config, load Loader) reviewer.Result {
	// A refreshed configuration may shorten the budget but cannot restart it.
	apiDeadline := func(c config.Config) time.Time {
		return start.Add(time.Duration(min(c.API.TimeoutMs, c.ReviewerCapMS())) * time.Millisecond)
	}
	ioDeadline := apiDeadline(c)
	if deadline.Before(ioDeadline) {
		ioDeadline = deadline
	}
	plan := reviewer.Prepare(home, c, in)
	var prior reviewer.Result
	var r reviewer.Result
	for attempt := 0; ; attempt++ {
		end := ioDeadline
		if attempt > 0 || c.Inspect() && end.Equal(deadline) {
			// Leave time for the final audit and denial before the outer timer.
			end = end.Add(-auditReserve)
		}
		ctx, cancel := context.WithDeadline(parent, end)
		r = plan.Review(ctx, c, in)
		cancel()
		r.IncludePrior(prior)
		if r.FailureClass != "" {
			if attempt > 0 && r.FailureClass == reviewer.ReviewerDeadline {
				r = changed(r)
			}
			break
		}

		if r.Stage != "review" {
			break
		}
		// Re-run the same validators. The new snapshot doubles as the input
		// for the sole permitted reevaluation when any evidence differs.
		next, err := load(home)
		if err != nil {
			if attempt > 0 {
				r = changed(r)
				break
			}
			prior = r
			r = plan.Result.Deny(reviewer.InvalidConfig, "Missing or unsafe host configuration.")
			r.Stage = "policy"
			r.IncludePrior(prior)
			break
		}
		fresh := reviewer.Prepare(home, next, in)
		if !r.InspectionFresh() {
			r = changed(r)
			break
		}
		if plan.SameEvidence(fresh) {
			if !time.Now().Before(deadline) {
				r = changed(r)
			}
			break
		}
		if attempt > 0 {
			r = changed(r)
			break
		}
		if fresh.Result.FailureClass != "" {
			fresh.Result.IncludePrior(r)
			r = fresh.Result
			break
		}
		if end := apiDeadline(next); end.Before(ioDeadline) {
			ioDeadline = end
		}
		// Never restart the inspection disclosure budget on a freshness retry.
		if r.InspectionCalls > 0 || !plan.HistoryPreserved(fresh) || !o.canRetry(time.Until(ioDeadline)) {
			r = changed(r)
			break
		}
		prior = r
		c, plan = next, fresh
	}
	if c.Audit.Enabled && audit.Append(c.Audit.Path, start, r) != nil {
		r.AuditFailed = true
	}
	return r
}

func changed(r reviewer.Result) reviewer.Result {
	r.DecisionSource = "local"
	r.VerdictCategory, r.VerdictRisk = "", ""
	return r.Deny(reviewer.AuthorizationChanged, "Authorization changed during review.")
}
