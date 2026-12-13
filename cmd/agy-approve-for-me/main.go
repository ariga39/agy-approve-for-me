package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/daemon"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func main() {
	start := time.Now()
	home := func() string {
		u, e := user.Current()
		if e != nil {
			return ""
		}
		return u.HomeDir
	}
	switch {
	case len(os.Args) == 1:
		warn(hook.RunUntil(start.Add(hook.Budget), func(end time.Time) reviewer.Result {
			return daemon.Call(start, end, home(), os.Stdin)
		}), os.Stderr)
	case len(os.Args) == 2 && os.Args[1] == "--daemon":
		if err := daemon.Serve(home()); err != nil && !errors.Is(err, daemon.ErrAlreadyRunning) {
			fmt.Fprintln(os.Stderr, "Unable to start approval daemon.")
			os.Exit(1)
		}
	case len(os.Args) == 2 && os.Args[1] == "--no-daemon":
		run(start, hook.Budget, home, os.Stderr)
	default:
		fmt.Println(`{"decision":"deny","reason":"Invalid hook options."}`)
	}
}

func run(start time.Time, limit time.Duration, home func() string, stderr io.Writer) {
	warn(hook.Run(start, limit, os.Stdin, config.Load, home), stderr)
}

func warn(r reviewer.Result, stderr io.Writer) {
	if r.AuditFailed {
		fmt.Fprintln(stderr, "Warning: audit append failed.")
	}
}
