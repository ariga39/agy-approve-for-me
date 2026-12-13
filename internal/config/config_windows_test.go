package config

import (
	"os"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func checkModes(t *testing.T, home, dir, path string, must func(error), reject func()) {
	t.Helper()
	for _, name := range []string{path, dir} {
		must(testhost.Share(name, false))
		reject()
		if _, err := LoadAPI(home); err == nil {
			t.Fatal("projection accepted readable config")
		}
		if name == path {
			data, err := os.ReadFile(path)
			must(err)
			must(os.Remove(path))
			must(os.WriteFile(path, data, 0600))
			_, err = Load(home)
			must(err)
		}
	}
}
