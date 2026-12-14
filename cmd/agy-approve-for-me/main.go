package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/daemon"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func home() string {
	dir, _ := os.UserHomeDir()
	return dir
}

func main() {
	start := time.Now()
	switch {
	case len(os.Args) == 1 || len(os.Args) == 2 && os.Args[1] == "--no-daemon":
		emit(hook.RunConfigured(start, home, func(end time.Time, dir string) reviewer.Result {
			if len(os.Args) == 2 {
				return hook.EvaluateInput(start, end, os.Stdin, config.Load, func() string { return dir })
			}
			return daemon.Call(start, end, dir, os.Stdin)
		}), os.Stderr)
	case len(os.Args) == 2 && os.Args[1] == "--daemon":
		if err := daemon.Serve(home()); err != nil && !errors.Is(err, daemon.ErrAlreadyRunning) {
			fmt.Fprintln(os.Stderr, "Unable to start approval daemon.")
			os.Exit(1)
		}
	default:
		emit(reviewer.Result{}.Deny(reviewer.InvalidInput, "Invalid hook options."), os.Stderr)
	}
}

func run(start time.Time, limit time.Duration, home func() string, stderr io.Writer) {
	emit(hook.Run(start, limit, os.Stdin, config.Load, home), stderr)
}

func emit(r reviewer.Result, stderr io.Writer) {
	if err := hook.WriteDecision(os.Stdout, r); err != nil {
		fmt.Fprintln(stderr, "Unable to write approval decision.")
		os.Exit(1)
	}
	if r.AuditFailed {
		fmt.Fprintln(stderr, "Warning: audit append failed.")
	}
}
