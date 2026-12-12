package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/user"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/audit"
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const budget = 12 * time.Second

func main() {
	start := time.Now()
	run(start, budget, func() string {
		u, e := user.Current()
		if e != nil {
			return ""
		}
		return u.HomeDir
	})
	os.Exit(0)
}

type decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

func deny(reason string) decision { return decision{"deny", reason} }

func run(start time.Time, limit time.Duration, home func() string) {
	deadline := start.Add(limit)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	done := make(chan decision, 1)
	go func() {
		d := deny("Internal approval error.")
		defer func() {
			if recover() != nil {
				d = deny("Internal approval error.")
			}
			done <- d
		}()
		var in policy.Input
		dec := json.NewDecoder(os.Stdin)
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			d = deny("Invalid hook input.")
			return
		}
		d = evaluate(start, deadline, home(), in)
	}()
	d := deny("Approval deadline exceeded.")
	select {
	case result := <-done:
		if time.Now().Before(deadline) {
			d = result
		}
	case <-timer.C:
	}
	json.NewEncoder(os.Stdout).Encode(d)
}

func evaluate(start, deadline time.Time, home string, in policy.Input) decision {
	if home == "" {
		return deny("Missing home directory.")
	}
	c, e := config.Load(home)
	if e != nil {
		return deny("Missing or unsafe host configuration.")
	}
	exe, e := os.Executable()
	if e != nil {
		return deny("Cannot identify hook executable.")
	}
	var usage *audit.Usage
	stage := "policy"
	d := deny("Protected target or invalid tool call.")
	switch policy.Check(home, exe, c, in) {
	case policy.Allow:
		d = decision{Decision: "allow"}
	case policy.Review:
		stage = "history"
		d = deny("Incomplete conversation history.")
		turns, e := transcript.Read(home, in.Session, c.Policy)
		if e == nil {
			stage = "review"
			if c.API.TimeoutMs < budget.Milliseconds() {
				deadline = minTime(deadline, start.Add(time.Duration(c.API.TimeoutMs)*time.Millisecond))
			}
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			usage = new(audit.Usage)
			reason := reviewer.Review(ctx, home, c, in, turns, usage, nil)
			if reason == "" {
				d = decision{Decision: "allow"}
			} else {
				d = deny(reason)
			}
		}
	}
	if c.Audit.Enabled && audit.Append(c.Audit.Path, stage, d.Decision, start, c.API.Model, usage) != nil {
		return deny("Audit append failed.")
	}
	return d
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
