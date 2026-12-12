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

const Budget = 12 * time.Second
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
	return reviewer.Result{}.Deny(f, reason)
}

type Loader func(string) (config.Config, error)

func Run(start time.Time, limit time.Duration, input io.Reader, load Loader, home func() string) reviewer.Result {
	deadline := start.Add(limit)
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
		var in policy.Input
		dec := json.NewDecoder(input)
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			d = deny(reviewer.InvalidInput, "Invalid hook input.")
			return
		}
		d = Evaluate(start, deadline, home(), in, load)
	}()
	d := deny(reviewer.OuterDeadline, "Approval deadline exceeded.")
	select {
	case result := <-done:
		if time.Now().Before(deadline) {
			d = result
		}
	case <-timer.C:
	}
	json.NewEncoder(os.Stdout).Encode(Decision{d.Decision(), d.Reason})
	return d
}

func Evaluate(start, deadline time.Time, home string, in policy.Input, load Loader) reviewer.Result {
	return (Options{}).Evaluate(start, deadline, home, in, load)
}

func (o Options) Evaluate(start, deadline time.Time, home string, in policy.Input, load Loader) reviewer.Result {
	if home == "" {
		return deny(reviewer.InvalidConfig, "Missing home directory.")
	}
	c, e := load(home)
	if e != nil {
		return deny(reviewer.InvalidConfig, "Missing or unsafe host configuration.")
	}
	exe, e := os.Executable()
	if e != nil {
		return deny(reviewer.InvalidConfig, "Cannot identify hook executable.")
	}
	// A refreshed configuration may shorten the budget but cannot restart it.
	apiDeadline := func(c config.Config) time.Time {
		return start.Add(time.Duration(min(c.API.TimeoutMs, 12000)) * time.Millisecond)
	}
	if end := apiDeadline(c); end.Before(deadline) {
		deadline = end
	}
	plan := reviewer.Prepare(home, exe, c, in)
	var usage reviewer.Usage
	incomplete := false
	var r reviewer.Result
	for attempt := 0; ; attempt++ {
		end := deadline
		if attempt > 0 {
			// Leave time for the final audit and denial before the outer timer.
			end = end.Add(-auditReserve)
		}
		ctx, cancel := context.WithDeadline(context.Background(), end)
		r = plan.Review(ctx, c, in)
		cancel()
		if r.Stage == "review" && !r.Usage.Valid() {
			incomplete = true
		}
		usage.Input += r.Usage.Input
		usage.Cached += r.Usage.Cached
		usage.Written += r.Usage.Written
		if r.FailureClass != "" {
			if attempt > 0 && r.FailureClass == reviewer.ReviewerDeadline {
				r = changed(r)
			}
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
			r = plan.Result.Deny(reviewer.InvalidConfig, "Missing or unsafe host configuration.")
			r.Stage = "policy"
			break
		}
		fresh := reviewer.Prepare(home, exe, next, in)
		if plan.SameEvidence(fresh) {
			if r.Stage == "review" && !time.Now().Before(deadline) {
				r = changed(r)
			}
			break
		}
		if attempt > 0 {
			r = changed(r)
			break
		}
		if fresh.Result.FailureClass != "" {
			r = fresh.Result
			break
		}
		if end := apiDeadline(next); end.Before(deadline) {
			deadline = end
		}
		if !plan.SameTarget(fresh) || !o.canRetry(time.Until(deadline)) {
			r = changed(r)
			break
		}
		c, plan = next, fresh
	}
	r.Usage = usage
	r.UsageIncomplete = incomplete
	if c.Audit.Enabled && audit.Append(c.Audit.Path, start, c.API.Model, r) != nil {
		return r.Deny(reviewer.AuditFailure, "Audit append failed.")
	}
	return r
}

func changed(r reviewer.Result) reviewer.Result {
	return r.Deny(reviewer.AuthorizationChanged, "Authorization changed during review.")
}
