package config

import (
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func checkModes(t *testing.T, home, dir, path string, must func(error), _ func()) {
	t.Helper()
	for _, name := range []string{path, dir} {
		must(testhost.Share(name, false))
		_, err := Load(home)
		must(err)
		_, err = LoadAPI(home)
		must(err)
	}
}
