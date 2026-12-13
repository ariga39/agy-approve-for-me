//go:build !windows

package reviewer

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

func TestSandboxEvidenceIntegrity(t *testing.T) {
	home := t.TempDir()
	gemini := filepath.Join(home, ".gemini")
	dir := filepath.Join(gemini, "antigravity-cli")
	path := filepath.Join(dir, "settings.json")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(dir, 0700))
	data := []byte(`{"enableTerminalSandbox":true}`)
	must(os.WriteFile(path, data, 0600))
	ok, v := hostSandbox(home)
	if !ok || v.Path != path || v.SHA256 != sha256.Sum256(data) || v.Size != int64(len(data)) || v.Mode != 0600 || v.UID != uint32(os.Getuid()) || v.Ino == 0 {
		t.Fatal(v)
	}
	for _, p := range []string{gemini, dir, path} {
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
		must(os.Rename(p, p+".real"))
		must(os.Symlink(p+".real", p))
		if ok, _ := hostSandbox(home); ok {
			t.Error("link accepted", p)
		}
		must(os.Remove(p))
		must(os.Rename(p+".real", p))
	}
	alias := filepath.Join(t.TempDir(), "home")
	must(os.Symlink(home, alias))
	if ok, _ := hostSandbox(alias); !ok {
		t.Fatal("rejected OS ancestor alias")
	}
}
