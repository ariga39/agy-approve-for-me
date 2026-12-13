package policy

import (
	"path/filepath"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func absolute(home, cwd, path string) string {
	path = config.Expand(home, path)
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(cwd, path)
}

// PowerShell commands stay opaque until a native command policy is available.
func (a *PolicyOutcome) command(home, cmd string, c config.Config, in Input, brain, canonical string, paths []string, protected func(string) bool) Result {
	if strings.IndexByte(cmd, 0) >= 0 {
		return Deny
	}
	dir, _ := resolve(in.Cwd)
	a.Targets = append(a.Targets, dir)
	return Review
}
