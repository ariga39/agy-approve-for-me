//go:build !windows

package policy

import (
	"path/filepath"
	"strings"
)

func absolute(home, cwd, path string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return home + path[1:]
	}
	if filepath.IsAbs(path) {
		return path
	}
	return cwd + "/" + path
}
