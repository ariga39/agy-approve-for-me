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
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	r := reviewer.Evaluate(ctx, start, home, home, exe, c, in)
	if c.Audit.Enabled && audit.Append(c.Audit.Path, start, c.API.Model, r) != nil {
		return r.Deny(reviewer.AuditFailure, "Audit append failed.")
	}
	return r
}
