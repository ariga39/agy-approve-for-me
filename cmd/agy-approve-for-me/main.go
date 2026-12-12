package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
)

func main() {
	start := time.Now()
	run(start, hook.Budget, func() string {
		u, e := user.Current()
		if e != nil {
			return ""
		}
		return u.HomeDir
	}, os.Stderr)
	os.Exit(0)
}

func run(start time.Time, limit time.Duration, home func() string, stderr io.Writer) {
	r := hook.Run(start, limit, os.Stdin, config.Load, home)
	if r.AuditFailed {
		fmt.Fprintln(stderr, "Warning: audit append failed.")
	}
}
