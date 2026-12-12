package main

import (
	"os"
	"os/user"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
)

func main() {
	start := time.Now()
	hook.Run(start, hook.Budget, os.Stdin, config.Load, func() string {
		u, e := user.Current()
		if e != nil {
			return ""
		}
		return u.HomeDir
	})
	os.Exit(0)
}
