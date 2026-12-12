package hook

import (
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func TestRetryBudget(t *testing.T) {
	var production Options
	if production.canRetry(1499*time.Millisecond) || !production.canRetry(1500*time.Millisecond) {
		t.Fatal("retry must require at least 1.5 seconds")
	}
	fast := Options{MinimumRetryTime: 100 * time.Millisecond}
	if !fast.canRetry(100*time.Millisecond) || fast.canRetry(99*time.Millisecond) {
		t.Fatal("retry option ignored")
	}
}

func TestEarlyDenialsAreLocal(t *testing.T) {
	now := time.Now()
	for input, want := range map[string]reviewer.FailureClass{"{": reviewer.InvalidInput, "{}": reviewer.InvalidConfig} {
		r := Run(now, Budget, strings.NewReader(input), nil, func() string { return "" })
		if r.DecisionSource != "local" || r.FailureClass != want || r.PrimarySent {
			t.Fatal(r)
		}
	}
}
