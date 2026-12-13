//go:build !windows

package config

import (
	"os"
	"syscall"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

func checkModes(t *testing.T, home, dir, path string, must func(error), reject func()) {
	t.Helper()
	for _, dm := range []os.FileMode{0500, os.ModeSetgid | 0700, 0700} {
		must(os.Chmod(dir, dm))
		for _, fm := range []os.FileMode{0400, 0700, 0640, 0600} {
			must(os.Chmod(path, fm))
			_, err := Load(home)
			_, apiErr := LoadAPI(home)
			want := fm == 0400 || fm == 0600
			if (err == nil) != want || (apiErr == nil) != want {
				t.Fatal(dm, fm, err, apiErr)
			}
		}
	}
	info, e := os.Stat(path)
	must(e)
	info.Sys().(*syscall.Stat_t).Uid++
	if evidence.Trusted(info) {
		t.Fatal("wrong owner accepted")
	}
	must(os.Chmod(dir, 0755))
	reject()
	must(os.Chmod(dir, 0700))
	must(os.Chmod(path, 0644))
	reject()
	must(os.Chmod(path, 0600))
}
