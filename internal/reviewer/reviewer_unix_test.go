//go:build !windows

package reviewer

import (
	"os"
	"syscall"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

func checkSandboxPermissions(t *testing.T, home, p string, must func(error)) {
	t.Helper()
	info, err := os.Lstat(p)
	must(err)
	info.Sys().(*syscall.Stat_t).Uid++
	if evidence.Trusted(info) {
		t.Error("foreign owner accepted", p)
	}
	for _, extra := range []os.FileMode{0020, 0002} {
		must(os.Chmod(p, info.Mode().Perm()|extra))
		if ok, _ := hostSandbox(home); ok != (extra == 0020) {
			t.Error("incorrect trust", p, extra)
		}
		if extra == 0020 {
			group, err := os.Stat(p)
			must(err)
			group.Sys().(*syscall.Stat_t).Gid = uint32(os.Getgid() + 1)
			if evidence.Trusted(group) {
				t.Fatal("shared writable group")
			}
		}
		must(os.Chmod(p, info.Mode().Perm()))
	}
}
