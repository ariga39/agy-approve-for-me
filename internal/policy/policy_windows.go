package policy

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

// Preserve the target spelling until the native walk rejects drive-relative
// names, parent traversal, devices, streams, and redirected components.
func absolute(home, cwd, path string) string {
	path = config.Expand(home, path)
	if filepath.IsAbs(path) {
		return path
	}
	if filepath.VolumeName(path) != "" || strings.HasPrefix(path, "\\") || strings.HasPrefix(path, "~") {
		return ""
	}
	return strings.TrimSuffix(filepath.FromSlash(cwd), "\\") + "\\" + path
}

func resolve(path string) (string, bool) {
	if evidence.ValidatePath(path) != nil {
		return "", false
	}
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return "", false
	}
	return filepath.Clean(path), err == nil
}

// Neither PowerShell nor cmd has Bash literal semantics. Preserve the
// proposal for semantic review without deriving local file permissions.
func (a *PolicyOutcome) command(home, brain, canonical string, paths []string, protected func(string) bool, c config.Config, in Input, cmd string) Result {
	return Review
}
