package hook

import (
	"testing"
	"time"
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
