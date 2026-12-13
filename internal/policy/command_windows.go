package policy

import (
	"path/filepath"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func absolute(home, cwd, path string) string {
	path = config.Expand(home, path)
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(cwd, path)
}
